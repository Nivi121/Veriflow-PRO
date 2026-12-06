"""OpenAPI 3.x ingestion, validation, reference resolution, and normalization."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from typing import Any, Callable, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse

import httpx
import yaml

from core.config import Settings, get_settings
from core.exceptions import OpenAPIIngestionError
from core.security import (
    build_ssrf_safe_async_client,
    request_with_validated_redirects,
    validate_http_method,
    validate_target_url,
)
from models.schemas import EndpointSpec, OpenAPIInventory, ParameterSpec

_HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")


def resolve_local_ref(
    root: Dict[str, Any],
    obj: Any,
    *,
    visited: Optional[Set[str]] = None,
    depth: int = 0,
) -> Any:
    """Recursively resolve local JSON Pointer ($ref: '#/...') references safely."""
    if depth > 12:
        return obj
    if isinstance(obj, list):
        return [resolve_local_ref(root, item, visited=visited, depth=depth + 1) for item in obj]
    if not isinstance(obj, dict):
        return obj

    if "$ref" in obj and isinstance(obj["$ref"], str):
        ref = obj["$ref"]
        if not ref.startswith("#/"):
            # External $ref is intentionally not fetched to prevent SSRF via schema refs
            return {k: v for k, v in obj.items() if k != "$ref"}
        seen = set(visited or set())
        if ref in seen:
            return {"type": "object", "description": f"Circular reference to {ref}"}
        seen.add(ref)

        target: Any = root
        for part in ref[2:].split("/"):
            unescaped = part.replace("~1", "/").replace("~0", "~")
            if isinstance(target, dict) and unescaped in target:
                target = target[unescaped]
            else:
                return obj
        resolved = resolve_local_ref(root, copy.deepcopy(target), visited=seen, depth=depth + 1)
        if isinstance(resolved, dict):
            siblings = {
                k: resolve_local_ref(root, v, visited=seen, depth=depth + 1)
                for k, v in obj.items()
                if k != "$ref"
            }
            return {**resolved, **siblings}
        return resolved

    return {
        k: resolve_local_ref(root, v, visited=visited, depth=depth + 1)
        for k, v in obj.items()
    }


def _rewrite_discovery_refs(obj: Any) -> Any:
    """Convert Google Discovery bare '$ref': 'SchemaName' into OpenAPI '#/components/schemas/SchemaName'."""
    if isinstance(obj, list):
        return [_rewrite_discovery_refs(item) for item in obj]
    if not isinstance(obj, dict):
        return obj
    out: Dict[str, Any] = {}
    for k, v in obj.items():
        if k == "$ref" and isinstance(v, str) and not v.startswith("#/"):
            out[k] = f"#/components/schemas/{v}"
        else:
            out[k] = _rewrite_discovery_refs(v)
    return out


def _collect_discovery_methods(
    node: Dict[str, Any],
    collected: List[Dict[str, Any]],
) -> None:
    """Recursively collect method definitions from Google Discovery resources."""
    methods = node.get("methods")
    if isinstance(methods, dict):
        for method_name, method_def in methods.items():
            if isinstance(method_def, dict) and method_def.get("path"):
                collected.append({"name": method_name, **method_def})
    resources = node.get("resources")
    if isinstance(resources, dict):
        for res_def in resources.values():
            if isinstance(res_def, dict):
                _collect_discovery_methods(res_def, collected)


def _convert_google_discovery_to_openapi(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize a Google API Discovery document (discovery#restDescription) into OpenAPI 3.0.3."""
    root_url = str(doc.get("rootUrl") or "").strip()
    service_path = str(doc.get("servicePath") or "").strip("/")
    raw_schemas = doc.get("schemas") if isinstance(doc.get("schemas"), dict) else {}
    converted_schemas = _rewrite_discovery_refs(copy.deepcopy(raw_schemas))

    methods: List[Dict[str, Any]] = []
    _collect_discovery_methods(doc, methods)

    paths: Dict[str, Dict[str, Any]] = {}
    for m in methods:
        http_method = str(m.get("httpMethod") or "GET").lower()
        raw_path = str(m.get("path") or "").lstrip("/")
        if service_path and not raw_path.startswith(service_path + "/") and raw_path != service_path:
            raw_path = f"{service_path}/{raw_path}"
        # Normalize RFC 6570 {+var} expressions to OpenAPI {var}
        norm_path = "/" + re.sub(r"\{\+?([^}]+)\}", r"{\1}", raw_path)

        params_list: List[Dict[str, Any]] = []
        raw_params = m.get("parameters")
        if isinstance(raw_params, dict):
            for p_name, p_def in raw_params.items():
                if not isinstance(p_def, dict):
                    continue
                loc = str(p_def.get("location") or "query")
                if loc not in {"query", "path", "header"}:
                    continue
                schema_obj: Dict[str, Any] = {"type": p_def.get("type", "string")}
                if isinstance(p_def.get("enum"), list):
                    schema_obj["enum"] = p_def["enum"]
                if p_def.get("format"):
                    schema_obj["format"] = p_def["format"]
                params_list.append(
                    {
                        "name": p_name,
                        "in": loc,
                        "required": bool(p_def.get("required", loc == "path")),
                        "description": p_def.get("description"),
                        "schema": schema_obj,
                    }
                )

        op: Dict[str, Any] = {
            "summary": m.get("id") or m.get("name"),
            "description": m.get("description"),
            "parameters": params_list,
            "responses": {"200": {"description": "Successful response"}},
        }

        req_ref = m.get("request", {}).get("$ref") if isinstance(m.get("request"), dict) else None
        if req_ref:
            op["requestBody"] = {
                "required": True,
                "content": {
                    "application/json": {
                        "schema": {"$ref": f"#/components/schemas/{req_ref}"}
                    }
                },
            }

        resp_ref = m.get("response", {}).get("$ref") if isinstance(m.get("response"), dict) else None
        if resp_ref:
            op["responses"]["200"] = {
                "description": "Successful response",
                "content": {
                    "application/json": {
                        "schema": {"$ref": f"#/components/schemas/{resp_ref}"}
                    }
                },
            }

        scopes = m.get("scopes")
        if isinstance(scopes, list) and scopes:
            op["security"] = [{"OAuth2": scopes}]

        paths.setdefault(norm_path, {})[http_method] = op

    if not paths:
        raise OpenAPIIngestionError("Google Discovery document contains no API methods.")

    servers = [{"url": urljoin(root_url, service_path)}] if root_url else []
    auth_schemes: Dict[str, Any] = {}
    auth_obj = doc.get("auth")
    if isinstance(auth_obj, dict) and "oauth2" in auth_obj:
        auth_schemes["OAuth2"] = {"type": "oauth2", "flows": auth_obj["oauth2"]}

    return {
        "openapi": "3.0.3",
        "info": {
            "title": str(doc.get("title") or doc.get("name") or "Google Discovery API"),
            "version": str(doc.get("version") or "v1"),
            "description": doc.get("description"),
        },
        "servers": servers,
        "components": {
            "schemas": converted_schemas,
            "securitySchemes": auth_schemes,
        },
        "paths": paths,
    }


def _rewrite_swagger2_refs(obj: Any) -> Any:
    """Rewrite Swagger 2.0 '#/definitions/...' and '#/parameters/...' refs to OpenAPI 3.0 components."""
    if isinstance(obj, list):
        return [_rewrite_swagger2_refs(item) for item in obj]
    if not isinstance(obj, dict):
        return obj
    out: Dict[str, Any] = {}
    for k, v in obj.items():
        if k == "$ref" and isinstance(v, str):
            if v.startswith("#/definitions/"):
                out[k] = "#/components/schemas/" + v[len("#/definitions/"):]
            elif v.startswith("#/parameters/"):
                out[k] = "#/components/parameters/" + v[len("#/parameters/"):]
            elif v.startswith("#/responses/"):
                out[k] = "#/components/responses/" + v[len("#/responses/"):]
            else:
                out[k] = v
        else:
            out[k] = _rewrite_swagger2_refs(v)
    return out


def _convert_swagger2_to_openapi(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize a Swagger 2.0 specification into OpenAPI 3.0.3."""
    base_path = str(doc.get("basePath") or "").rstrip("/")
    host = str(doc.get("host") or "").strip()
    schemes = doc.get("schemes") if isinstance(doc.get("schemes"), list) else ["https"]
    scheme = str(schemes[0]) if schemes else "https"
    servers = [{"url": f"{scheme}://{host}{base_path}"}] if host else ([{"url": base_path}] if base_path else [])

    definitions = _rewrite_swagger2_refs(copy.deepcopy(doc.get("definitions") or {}))
    sec_defs = copy.deepcopy(doc.get("securityDefinitions") or {})
    converted_sec: Dict[str, Any] = {}
    for s_name, s_def in sec_defs.items():
        if not isinstance(s_def, dict):
            continue
        stype = s_def.get("type")
        if stype == "basic":
            converted_sec[s_name] = {"type": "http", "scheme": "basic"}
        elif stype == "apiKey":
            converted_sec[s_name] = {
                "type": "apiKey",
                "in": s_def.get("in", "header"),
                "name": s_def.get("name", "Authorization"),
            }
        else:
            converted_sec[s_name] = s_def

    raw_paths = doc.get("paths") if isinstance(doc.get("paths"), dict) else {}
    new_paths: Dict[str, Any] = {}
    for raw_p, p_item in raw_paths.items():
        if not isinstance(p_item, dict):
            continue
        full_path = f"{base_path}/{raw_p.lstrip('/')}" if base_path else ("/" + raw_p.lstrip("/"))
        new_item: Dict[str, Any] = {}
        for method_key, op_val in p_item.items():
            if method_key.lower() not in _HTTP_METHODS or not isinstance(op_val, dict):
                if method_key == "parameters" and isinstance(op_val, list):
                    new_item["parameters"] = _rewrite_swagger2_refs(copy.deepcopy(op_val))
                continue
            op_copy = _rewrite_swagger2_refs(copy.deepcopy(op_val))
            params = op_copy.get("parameters") or []
            non_body_params = []
            body_param = None
            for prm in params:
                if isinstance(prm, dict) and prm.get("in") == "body":
                    body_param = prm
                elif isinstance(prm, dict):
                    if "schema" not in prm and "type" in prm:
                        prm["schema"] = {
                            k: prm[k]
                            for k in ("type", "format", "enum", "items", "default")
                            if k in prm
                        }
                    non_body_params.append(prm)
            op_copy["parameters"] = non_body_params
            if body_param and isinstance(body_param.get("schema"), dict):
                op_copy["requestBody"] = {
                    "required": bool(body_param.get("required", False)),
                    "content": {"application/json": {"schema": body_param["schema"]}},
                }
            # Normalize responses.<code >.schema -> content.application/json.schema
            responses = op_copy.get("responses")
            if isinstance(responses, dict):
                for code, r_obj in responses.items():
                    if isinstance(r_obj, dict) and isinstance(r_obj.get("schema"), dict):
                        r_obj["content"] = {"application/json": {"schema": r_obj.pop("schema")}}
            new_item[method_key.lower()] = op_copy
        new_paths[full_path] = new_item

    return {
        "openapi": "3.0.3",
        "info": copy.deepcopy(doc.get("info") or {"title": "Swagger 2.0 API", "version": "1.0.0"}),
        "servers": servers,
        "security": copy.deepcopy(doc.get("security") or []),
        "components": {
            "schemas": definitions,
            "securitySchemes": converted_sec,
        },
        "paths": new_paths,
    }


def parse_openapi_spec(raw_spec: str | Dict[str, Any]) -> OpenAPIInventory:
    """Parse and normalize an OpenAPI 3.x, Swagger 2.0, or Google Discovery v1 document."""
    if isinstance(raw_spec, str):
        stripped = raw_spec.lstrip("\ufeff").strip()
        if not stripped:
            raise OpenAPIIngestionError("OpenAPI specification document is empty.")
        if stripped.startswith("<"):
            raise OpenAPIIngestionError("Received HTML/XML instead of an OpenAPI JSON/YAML specification.")
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError:
            try:
                doc = yaml.safe_load(stripped)
            except yaml.YAMLError as exc:
                raise OpenAPIIngestionError(f"Failed to parse OpenAPI document as JSON or YAML: {exc}") from exc
    elif isinstance(raw_spec, dict):
        doc = copy.deepcopy(raw_spec)
    else:
        raise OpenAPIIngestionError("Unsupported OpenAPI specification type.")

    if not isinstance(doc, dict):
        raise OpenAPIIngestionError("OpenAPI document root must be a JSON/YAML object.")

    if doc.get("kind") == "discovery#restDescription":
        doc = _convert_google_discovery_to_openapi(doc)
    elif str(doc.get("swagger", "")).strip().startswith("2."):
        doc = _convert_swagger2_to_openapi(doc)

    openapi_ver = str(doc.get("openapi", "")).strip()
    if not openapi_ver.startswith("3."):
        raise OpenAPIIngestionError(
            f"Unsupported specification format (openapi='{openapi_ver or 'unknown'}'). "
            "Provide an OpenAPI 3.x, Swagger 2.0, or Google API Discovery v1 specification URL."
        )

    paths = doc.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise OpenAPIIngestionError("OpenAPI specification contains no 'paths' definitions.")

    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    title = str(info.get("title") or "Untitled API")
    api_version = str(info.get("version") or "1.0.0")
    description = info.get("description")

    servers: List[str] = []
    for srv in doc.get("servers", []) or []:
        if isinstance(srv, dict) and isinstance(srv.get("url"), str):
            servers.append(srv["url"])

    components = doc.get("components") if isinstance(doc.get("components"), dict) else {}
    security_schemes = components.get("securitySchemes")
    if not isinstance(security_schemes, dict):
        security_schemes = {}

    global_security = doc.get("security")
    if not isinstance(global_security, list):
        global_security = []

    endpoints: List[EndpointSpec] = []
    for raw_path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        resolved_path_item = resolve_local_ref(doc, path_item)
        path_params_raw = resolved_path_item.get("parameters", [])
        if not isinstance(path_params_raw, list):
            path_params_raw = []

        for method_lower in _HTTP_METHODS:
            op = resolved_path_item.get(method_lower)
            if not isinstance(op, dict):
                continue

            method_upper = validate_http_method(method_lower)
            op_params_raw = op.get("parameters", [])
            if not isinstance(op_params_raw, list):
                op_params_raw = []

            # Merge path-level and operation-level parameters (operation overrides path)
            merged_params: Dict[tuple[str, str], ParameterSpec] = {}
            for p_raw in [*path_params_raw, *op_params_raw]:
                p_resolved = resolve_local_ref(doc, p_raw)
                if not isinstance(p_resolved, dict) or "name" not in p_resolved:
                    continue
                loc = str(p_resolved.get("in", "query"))
                name = str(p_resolved["name"])
                schema_def = p_resolved.get("schema")
                if not isinstance(schema_def, dict):
                    schema_def = {}
                merged_params[(name, loc)] = ParameterSpec(
                    name=name,
                    **{"in": loc},
                    required=bool(p_resolved.get("required", loc == "path")),
                    schema_def=schema_def,
                    description=p_resolved.get("description"),
                )

            # Extract request body schema
            req_body_schema: Optional[Dict[str, Any]] = None
            req_body_required = False
            req_body_raw = op.get("requestBody")
            if isinstance(req_body_raw, dict):
                req_body = resolve_local_ref(doc, req_body_raw)
                req_body_required = bool(req_body.get("required", False))
                content = req_body.get("content")
                if isinstance(content, dict):
                    json_media = content.get("application/json") or next(iter(content.values()), None)
                    if isinstance(json_media, dict) and isinstance(json_media.get("schema"), dict):
                        req_body_schema = resolve_local_ref(doc, json_media["schema"])

            # Extract response schemas per status code
            response_schemas: Dict[str, Dict[str, Any]] = {}
            responses_raw = op.get("responses")
            if isinstance(responses_raw, dict):
                for status_key, resp_obj in responses_raw.items():
                    resp_resolved = resolve_local_ref(doc, resp_obj)
                    if not isinstance(resp_resolved, dict):
                        continue
                    content = resp_resolved.get("content")
                    if isinstance(content, dict):
                        json_media = content.get("application/json") or next(iter(content.values()), None)
                        if isinstance(json_media, dict) and isinstance(json_media.get("schema"), dict):
                            response_schemas[str(status_key)] = resolve_local_ref(
                                doc, json_media["schema"]
                            )

            sec_reqs = op.get("security")
            if sec_reqs is None:
                sec_reqs = global_security
            if not isinstance(sec_reqs, list):
                sec_reqs = []
            requires_auth = any(bool(item) for item in sec_reqs if isinstance(item, dict))

            endpoints.append(
                EndpointSpec(
                    endpoint_key=f"{method_upper} {raw_path}",
                    method=method_upper,
                    path=raw_path,
                    summary=op.get("summary"),
                    description=op.get("description"),
                    tags=[str(t) for t in (op.get("tags") or [])],
                    parameters=list(merged_params.values()),
                    request_body_schema=req_body_schema,
                    request_body_required=req_body_required,
                    response_schemas=response_schemas,
                    security_requirements=sec_reqs,
                    requires_auth=requires_auth,
                )
            )

    if not endpoints:
        raise OpenAPIIngestionError("No supported HTTP operations discovered in OpenAPI paths.")

    canonical = json.dumps(doc, sort_keys=True, default=str)
    spec_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    return OpenAPIInventory(
        title=title,
        api_version=api_version,
        description=description,
        spec_version=openapi_ver,
        spec_hash=spec_hash,
        servers=servers,
        security_schemes=security_schemes,
        global_security=global_security,
        endpoints=endpoints,
    )


def _extract_spec_urls_from_html(html_text: str, base_page_url: str) -> List[str]:
    """Extract embedded OpenAPI/Swagger JSON URLs from SwaggerUI / ReDoc HTML pages."""
    candidates: List[str] = []
    patterns = (
        re.compile(r"""url\s*:\s*['"]([^'"]+\.(?:json|yaml|yml)[^'"]*|/[^'"]*openapi[^'"]*|/[^'"]*api-docs[^'"]*)['"]""", re.IGNORECASE),
        re.compile(r"""spec-url\s*=\s*['"]([^'"]+)['"]""", re.IGNORECASE),
    )
    for pat in patterns:
        for match in pat.finditer(html_text):
            resolved = urljoin(base_page_url, match.group(1).strip())
            if resolved not in candidates:
                candidates.append(resolved)
    return candidates


def _candidate_spec_urls(initial_url: str) -> List[str]:
    """Build safe fallback OpenAPI/Swagger candidate URLs on the same origin."""
    parsed = urlparse(initial_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    base_no_slash = initial_url.rstrip("/")
    candidates = [
        f"{base_no_slash}/openapi.json",
        f"{base_no_slash}/swagger.json",
        f"{origin}/openapi.json",
        f"{origin}/swagger.json",
        f"{origin}/v3/api-docs",
        f"{origin}/openapi.yaml",
    ]
    deduped: List[str] = []
    for c in candidates:
        if c != initial_url and c not in deduped:
            deduped.append(c)
    return deduped


async def fetch_and_parse_openapi(
    openapi_url: str,
    *,
    allow_demo_origin: bool = False,
    settings: Optional[Settings] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
    resolver: Optional[Callable[..., List[Any]]] = None,
) -> OpenAPIInventory:
    """Safely download and parse an OpenAPI/Swagger/Discovery spec with SSRF protection and smart URL fallback."""
    cfg = settings or get_settings()
    validate_target_url(
        openapi_url,
        settings=cfg,
        allow_demo_origin=allow_demo_origin,
        resolver=resolver,
    )

    async def _try_fetch(target: str) -> tuple[int, str, str]:
        async with build_ssrf_safe_async_client(
            timeout_seconds=cfg.openapi_timeout_seconds,
            allow_demo_origin=allow_demo_origin,
            settings=cfg,
            transport=transport,
        ) as client:
            resp, body_bytes, truncated = await request_with_validated_redirects(
                client,
                "GET",
                target,
                headers={"Accept": "application/json, application/yaml, text/yaml, text/html"},
                max_redirects=cfg.max_redirects,
                max_bytes=cfg.max_openapi_bytes,
                allow_demo_origin=allow_demo_origin,
                settings=cfg,
                resolver=resolver,
            )
        if truncated:
            raise OpenAPIIngestionError(
                f"OpenAPI specification exceeded maximum allowed size ({cfg.max_openapi_bytes} bytes)."
            )
        ctype = resp.headers.get("content-type", "").lower()
        return resp.status_code, ctype, body_bytes.decode("utf-8", errors="replace")

    try:
        status_code, ctype, raw_text = await _try_fetch(openapi_url)
    except httpx.TimeoutException as exc:
        raise OpenAPIIngestionError(
            f"Timed out fetching OpenAPI specification after {cfg.openapi_timeout_seconds}s."
        ) from exc
    except httpx.HTTPError as exc:
        raise OpenAPIIngestionError(f"HTTP error fetching OpenAPI specification: {exc}") from exc

    # Direct success path
    if status_code < 400 and "html" not in ctype and not raw_text.lstrip().startswith("<"):
        return parse_openapi_spec(raw_text)

    # Smart auto-discovery when user pasted a SwaggerUI/ReDoc HTML page or base API URL
    fallback_urls: List[str] = []
    if status_code < 400 and ("html" in ctype or raw_text.lstrip().startswith("<")):
        fallback_urls.extend(_extract_spec_urls_from_html(raw_text, openapi_url))
    fallback_urls.extend(_candidate_spec_urls(openapi_url))

    # Only probe auto-discovered URLs on the exact same origin
    initial_origin = f"{urlparse(openapi_url).scheme}://{urlparse(openapi_url).netloc}".lower()
    for candidate in fallback_urls:
        cand_origin = f"{urlparse(candidate).scheme}://{urlparse(candidate).netloc}".lower()
        if cand_origin != initial_origin:
            continue
        try:
            c_status, c_ctype, c_text = await _try_fetch(candidate)
            if c_status < 400 and "html" not in c_ctype and not c_text.lstrip().startswith("<"):
                return parse_openapi_spec(c_text)
        except Exception:
            continue

    if status_code >= 400:
        raise OpenAPIIngestionError(
            f"OpenAPI URL returned HTTP {status_code} and no specification was found at common spec paths."
        )
    return parse_openapi_spec(raw_text)


def build_endpoint_url(base_url: str, path: str) -> str:
    """Safely join base_url and endpoint path without duplicating overlapping path prefixes."""
    parsed_base = urlparse(base_url)
    base_path = parsed_base.path.rstrip("/")
    rel_path = "/" + path.lstrip("/")
    if base_path and (rel_path == base_path or rel_path.startswith(base_path + "/")):
        rel_path = rel_path[len(base_path):] or "/"
    base = base_url.rstrip("/") + "/"
    return urljoin(base, rel_path.lstrip("/"))
