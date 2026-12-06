"""Tests for OpenAPI 3.x ingestion, $ref resolution, validation, and SSRF protection."""

from __future__ import annotations

import json

import httpx
import pytest

from core.config import Settings
from core.exceptions import OpenAPIIngestionError, SSRFBlockedError
from services.openapi_service import build_endpoint_url, fetch_and_parse_openapi, parse_openapi_spec
from tests.conftest import fake_public_dns_resolver


SAMPLE_SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "Sample API", "version": "2.1.0"},
    "components": {
        "securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}},
        "schemas": {
            "Item": {
                "type": "object",
                "required": ["id", "name"],
                "properties": {"id": {"type": "integer"}, "name": {"type": "string"}},
            },
            "Node": {
                "type": "object",
                "properties": {"child": {"$ref": "#/components/schemas/Node"}},
            },
        },
    },
    "paths": {
        "/items/{item_id}": {
            "parameters": [{"name": "item_id", "in": "path", "required": True, "schema": {"type": "integer"}}],
            "get": {
                "summary": "Get item",
                "responses": {
                    "200": {
                        "description": "OK",
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Item"}}},
                    }
                },
            },
        },
        "/nodes": {
            "post": {
                "security": [{"BearerAuth": []}],
                "requestBody": {
                    "required": True,
                    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Node"}}},
                },
                "responses": {"201": {"description": "Created"}},
            }
        },
    },
}


def test_parse_openapi_resolves_refs_and_cycles() -> None:
    inv = parse_openapi_spec(SAMPLE_SPEC)
    assert inv.title == "Sample API"
    assert inv.api_version == "2.1.0"
    assert len(inv.endpoints) == 2

    get_ep = next(ep for ep in inv.endpoints if ep.method == "GET")
    assert get_ep.parameters[0].name == "item_id"
    assert get_ep.response_schemas["200"]["required"] == ["id", "name"]
    assert not get_ep.requires_auth

    post_ep = next(ep for ep in inv.endpoints if ep.method == "POST")
    assert post_ep.requires_auth is True
    assert post_ep.request_body_schema is not None


def test_parse_openapi_rejects_invalid_or_empty() -> None:
    with pytest.raises(OpenAPIIngestionError):
        parse_openapi_spec({"openapi": "1.0", "paths": {"/a": {}}})
    with pytest.raises(OpenAPIIngestionError):
        parse_openapi_spec("")


def test_parse_swagger2_normalizes_to_openapi3() -> None:
    swagger2 = {
        "swagger": "2.0",
        "info": {"title": "Legacy Petstore", "version": "1.0.0"},
        "host": "petstore.swagger.io",
        "basePath": "/v2",
        "schemes": ["https"],
        "definitions": {
            "Pet": {"type": "object", "required": ["id", "name"], "properties": {"id": {"type": "integer"}, "name": {"type": "string"}}}
        },
        "paths": {
            "/pet/{petId}": {
                "get": {
                    "parameters": [{"name": "petId", "in": "path", "required": True, "type": "integer"}],
                    "responses": {"200": {"description": "OK", "schema": {"$ref": "#/definitions/Pet"}}},
                }
            }
        },
    }
    inv = parse_openapi_spec(swagger2)
    assert inv.title == "Legacy Petstore"
    assert inv.endpoints[0].path == "/v2/pet/{petId}"
    assert inv.endpoints[0].response_schemas["200"]["required"] == ["id", "name"]


def test_parse_openapi31_list_type_schemas() -> None:
    spec_31 = {
        "openapi": "3.1.0",
        "info": {"title": "Modern 3.1 API", "version": "1.0.0"},
        "paths": {
            "/users/{id}": {
                "get": {
                    "parameters": [
                        {"name": "id", "in": "path", "required": True, "schema": {"type": ["integer", "null"]}},
                        {"name": "limit", "in": "query", "required": True, "schema": {"type": ["integer", "null"]}},
                    ],
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    inv = parse_openapi_spec(spec_31)
    assert len(inv.endpoints) == 1


@pytest.mark.asyncio
async def test_fetch_openapi_auto_discovers_from_html_docs(test_settings: Settings) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/docs":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text="<html><script>SwaggerUIBundle({ url: '/openapi.json' })</script></html>",
            )
        if request.url.path == "/openapi.json":
            return httpx.Response(200, text=json.dumps(SAMPLE_SPEC))
        return httpx.Response(404)

    inv = await fetch_and_parse_openapi(
        "https://api.example.com/docs",
        settings=test_settings,
        transport=httpx.MockTransport(handler),
        resolver=fake_public_dns_resolver,
    )
    assert inv.title == "Sample API"


@pytest.mark.asyncio
async def test_fetch_openapi_with_ssrf_and_size_limit(test_settings: Settings) -> None:
    with pytest.raises(SSRFBlockedError):
        await fetch_and_parse_openapi("http://10.0.0.1/openapi.json", settings=test_settings)

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=json.dumps(SAMPLE_SPEC))

    inv = await fetch_and_parse_openapi(
        "https://api.example.com/openapi.json",
        settings=test_settings,
        transport=httpx.MockTransport(handler),
        resolver=fake_public_dns_resolver,
    )
    assert inv.title == "Sample API"
    assert len(inv.endpoints) == 2


def test_parse_google_discovery_rest_description() -> None:
    discovery_doc = {
        "kind": "discovery#restDescription",
        "discoveryVersion": "v1",
        "title": "Books API",
        "version": "v1",
        "rootUrl": "https://books.googleapis.com/",
        "servicePath": "",
        "schemas": {
            "Volumes": {
                "type": "object",
                "properties": {"totalItems": {"type": "integer"}},
            }
        },
        "resources": {
            "volumes": {
                "methods": {
                    "list": {
                        "id": "books.volumes.list",
                        "path": "books/v1/volumes",
                        "httpMethod": "GET",
                        "parameters": {
                            "q": {"type": "string", "location": "query", "required": True}
                        },
                        "response": {"$ref": "Volumes"},
                    }
                }
            }
        },
    }
    inv = parse_openapi_spec(discovery_doc)
    assert inv.title == "Books API"
    assert inv.api_version == "v1"
    assert len(inv.endpoints) == 1
    assert inv.endpoints[0].path == "/books/v1/volumes"
    assert inv.endpoints[0].parameters[0].name == "q"
    assert inv.endpoints[0].parameters[0].required is True
    assert (
        build_endpoint_url("https://www.googleapis.com/books/v1", "/books/v1/volumes")
        == "https://www.googleapis.com/books/v1/volumes"
    )
    assert (
        build_endpoint_url("http://127.0.0.1:8001", "/api/v1/orders/101")
        == "http://127.0.0.1:8001/api/v1/orders/101"
    )
