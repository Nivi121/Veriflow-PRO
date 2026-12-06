"""Agent 1 — Architect Agent: Analyzes OpenAPI inventory and plans 6 diverse test scenarios."""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Dict, List, Optional, Tuple

from google import genai
from google.genai import types

from core.config import Settings, get_settings
from core.security import validate_http_method
from models.schemas import (
    ArchitectPlan,
    EndpointSpec,
    KeyValuePair,
    OpenAPIInventory,
    ParameterSpec,
    ScenarioCategory,
    TestScenario,
)

logger = logging.getLogger(__name__)

_REQUIRED_CATEGORIES: Tuple[ScenarioCategory, ...] = (
    ScenarioCategory.HAPPY_PATH,
    ScenarioCategory.BOUNDARY,
    ScenarioCategory.INVALID_INPUT,
    ScenarioCategory.SAFE_FUZZ,
    ScenarioCategory.AUTHENTICATION,
    ScenarioCategory.SECURITY,
)


def _primary_schema_type(schema: Dict[str, Any]) -> str:
    """Extract primary scalar/container type even from OpenAPI 3.1 list types like ['integer', 'null']."""
    raw = schema.get("type", "string")
    if isinstance(raw, list):
        non_null = [str(t) for t in raw if t != "null"]
        return non_null[0] if non_null else "string"
    return str(raw)


def _substitute_path_params(path: str, params: List[ParameterSpec], value_override: Optional[str] = None) -> str:
    """Replace OpenAPI {param} placeholders with safe typed values."""
    param_map = {p.name: p for p in params if p.location == "path"}

    def _repl(match: re.Match[str]) -> str:
        name = match.group(1)
        if value_override is not None:
            return value_override
        spec = param_map.get(name)
        schema = spec.schema_def if spec else {}
        ptype = _primary_schema_type(schema)
        if ptype == "integer":
            return "42" if "user" in name.lower() else "101"
        if ptype == "number":
            return "10.5"
        return "sample-101"

    return re.sub(r"\{([^}]+)\}", _repl, path)


def _sample_value_for_schema(schema: Dict[str, Any], *, invalid: bool = False) -> Any:
    """Produce a benign sample value (or intentionally invalid value) for a JSON schema."""
    stype = _primary_schema_type(schema)
    if invalid:
        if stype in {"integer", "number"}:
            return -999
        if stype == "boolean":
            return "not-a-bool"
        return ""
    if "example" in schema:
        return schema["example"]
    if "enum" in schema and isinstance(schema["enum"], list) and schema["enum"]:
        return schema["enum"][0]
    if stype == "integer":
        return 100
    if stype == "number":
        return 25.5
    if stype == "boolean":
        return True
    if stype == "array":
        return []
    if stype == "object":
        props = schema.get("properties") or {}
        return {k: _sample_value_for_schema(v) for k, v in props.items() if isinstance(v, dict)}
    return "veriflow-sample"


def _build_query_params_for_endpoint(
    ep: EndpointSpec, *, boundary: bool = False
) -> List[KeyValuePair]:
    pairs: List[KeyValuePair] = []
    for p in ep.parameters:
        if p.location != "query":
            continue
        stype = _primary_schema_type(p.schema_def)
        lname = p.name.lower()
        is_numeric = stype in {"integer", "number"}
        # Include required params, plus numeric params when running boundary checks
        if not p.required and not (boundary and is_numeric):
            continue
        enum_vals = p.schema_def.get("enum")
        if isinstance(enum_vals, list) and enum_vals:
            valid_enums = [str(v) for v in enum_vals if not str(v).endswith("_UNDEFINED")]
            val = valid_enums[0] if valid_enums else str(enum_vals[0])
        elif boundary and is_numeric:
            if any(k in lname for k in ("count", "divisor", "denom", "limit", "size", "page", "index", "max")):
                val = "0"
            else:
                val = "100"
        elif is_numeric:
            val = "10" if any(k in lname for k in ("count", "divisor", "limit")) else "100"
        elif stype == "boolean":
            val = "true"
        else:
            val = "python" if lname == "q" else "sample"
        pairs.append(KeyValuePair(key=p.name, value=val))
    return pairs


def _pick_endpoint(
    endpoints: List[EndpointSpec],
    predicate,
    used_keys: set[str],
    allow_reuse: bool = True,
) -> EndpointSpec:
    for ep in endpoints:
        if predicate(ep) and ep.endpoint_key not in used_keys:
            return ep
    if allow_reuse:
        for ep in endpoints:
            if predicate(ep):
                return ep
    for ep in endpoints:
        if ep.endpoint_key not in used_keys:
            return ep
    return endpoints[0]


def build_deterministic_plan(
    inventory: OpenAPIInventory, *, auth_configured: bool = False
) -> ArchitectPlan:
    """Specification-driven fallback planner producing exactly 6 diverse safe scenarios."""
    endpoints = [
        ep
        for ep in inventory.endpoints
        if ep.path.strip("/") != "" and not ep.path.rstrip("/").endswith("/health")
    ] or list(inventory.endpoints)
    used_keys: set[str] = set()

    # 1. Happy Path: healthy GET endpoint with valid params
    happy_ep = _pick_endpoint(
        endpoints,
        lambda e: e.method == "GET"
        and not e.requires_auth
        and not any(k in e.path.lower() for k in ("debug", "config", "ratio", "mylibrary", "myconfig")),
        used_keys,
        allow_reuse=False,
    )
    if happy_ep.method != "GET":
        happy_ep = _pick_endpoint(
            endpoints,
            lambda e: e.method == "GET"
            and not any(k in e.path.lower() for k in ("debug", "config", "ratio", "mylibrary", "myconfig")),
            used_keys,
        )
    used_keys.add(happy_ep.endpoint_key)
    happy_scenario = TestScenario(
        scenario_id="sc_01_happy_path",
        name=f"Happy Path - {happy_ep.endpoint_key}",
        category=ScenarioCategory.HAPPY_PATH,
        target_endpoint_key=happy_ep.endpoint_key,
        method=validate_http_method(happy_ep.method),  # type: ignore[arg-type]
        path=_substitute_path_params(happy_ep.path, happy_ep.parameters),
        query_params=_build_query_params_for_endpoint(happy_ep, boundary=False),
        headers=[],
        body_json=(
            json.dumps(_sample_value_for_schema(happy_ep.request_body_schema))
            if happy_ep.request_body_schema and happy_ep.method in {"POST", "PUT", "PATCH"}
            else None
        ),
        include_auth=auth_configured and happy_ep.requires_auth,
        rationale="Verify baseline contract compliance and 2xx response on primary read/business endpoint.",
        expected_status_codes=[200, 201],
        expected_behavior="Returns 2xx status code with response payload matching declared OpenAPI schema.",
    )

    # 2. Boundary: numeric zero / edge query or path value
    boundary_ep = _pick_endpoint(
        endpoints,
        lambda e: any(
            p.schema_def.get("type") in {"integer", "number"}
            and p.location == "query"
            for p in e.parameters
        )
        or "ratio" in e.path.lower()
        or "divide" in e.path.lower(),
        used_keys,
    )
    used_keys.add(boundary_ep.endpoint_key)
    boundary_q = _build_query_params_for_endpoint(boundary_ep, boundary=True)
    boundary_path = _substitute_path_params(
        boundary_ep.path,
        boundary_ep.parameters,
        value_override="0" if not boundary_q and any(p.location == "path" and p.schema_def.get("type") == "integer" for p in boundary_ep.parameters) else None,
    )
    boundary_scenario = TestScenario(
        scenario_id="sc_02_boundary",
        name=f"Boundary Zero/Edge Value - {boundary_ep.endpoint_key}",
        category=ScenarioCategory.BOUNDARY,
        target_endpoint_key=boundary_ep.endpoint_key,
        method=validate_http_method(boundary_ep.method),  # type: ignore[arg-type]
        path=boundary_path,
        query_params=boundary_q,
        headers=[],
        body_json=None,
        include_auth=auth_configured and boundary_ep.requires_auth,
        rationale="Probe boundary numeric handling (e.g., zero denominator or lower bound) for graceful validation vs unhandled 500.",
        expected_status_codes=[200, 400, 422],
        expected_behavior="Endpoint should validate boundary input gracefully (200 or 400/422) without triggering 500 error.",
    )

    # 3. Invalid Input: malformed types / negative values (prefer write endpoints with body schemas first)
    invalid_ep = _pick_endpoint(
        endpoints,
        lambda e: e.method in {"POST", "PUT", "PATCH"} and bool(e.request_body_schema),
        used_keys,
        allow_reuse=False,
    )
    if invalid_ep.endpoint_key in used_keys or invalid_ep.method not in {"POST", "PUT", "PATCH"}:
        invalid_ep = _pick_endpoint(
            endpoints,
            lambda e: e.method in {"POST", "PUT", "PATCH"}
            or any(p.schema_def.get("type") == "integer" for p in e.parameters),
            used_keys,
        )
    used_keys.add(invalid_ep.endpoint_key)
    if invalid_ep.method in {"POST", "PUT", "PATCH"} and invalid_ep.request_body_schema:
        invalid_body = json.dumps(_sample_value_for_schema(invalid_ep.request_body_schema, invalid=True))
        invalid_path = _substitute_path_params(invalid_ep.path, invalid_ep.parameters)
    else:
        invalid_body = None
        invalid_path = _substitute_path_params(
            invalid_ep.path, invalid_ep.parameters, value_override="not-an-integer"
        )
    invalid_scenario = TestScenario(
        scenario_id="sc_03_invalid_input",
        name=f"Invalid Input Validation - {invalid_ep.endpoint_key}",
        category=ScenarioCategory.INVALID_INPUT,
        target_endpoint_key=invalid_ep.endpoint_key,
        method=validate_http_method(invalid_ep.method),  # type: ignore[arg-type]
        path=invalid_path,
        query_params=[],
        headers=[KeyValuePair(key="Content-Type", value="application/json")] if invalid_body else [],
        body_json=invalid_body,
        include_auth=auth_configured and invalid_ep.requires_auth,
        rationale="Send type-mismatched or negative input to verify strict schema validation (400/422) without crashes.",
        expected_status_codes=[400, 401, 403, 422],
        expected_behavior="Rejects malformed or out-of-domain input cleanly with 4xx client error.",
    )

    # 4. Safe Fuzz: benign non-destructive probe on another endpoint (ideally with rich response schema)
    fuzz_ep = _pick_endpoint(
        endpoints,
        lambda e: e.method == "GET"
        and not any(k in e.path.lower() for k in ("debug", "config", "secret", "admin"))
        and ("profile" in e.path.lower() or "user" in e.path.lower() or bool(e.response_schemas)),
        used_keys,
    )
    used_keys.add(fuzz_ep.endpoint_key)
    fuzz_q = _build_query_params_for_endpoint(fuzz_ep, boundary=False)
    fuzz_q.append(KeyValuePair(key="probe", value="veriflow_safe_fuzz_123"))
    fuzz_scenario = TestScenario(
        scenario_id="sc_04_safe_fuzz",
        name=f"Safe Fuzz & Schema Probe - {fuzz_ep.endpoint_key}",
        category=ScenarioCategory.SAFE_FUZZ,
        target_endpoint_key=fuzz_ep.endpoint_key,
        method=validate_http_method(fuzz_ep.method),  # type: ignore[arg-type]
        path=_substitute_path_params(fuzz_ep.path, fuzz_ep.parameters),
        query_params=fuzz_q,
        headers=[KeyValuePair(key="X-Veriflow-Probe", value="safe-fuzz-check")],
        body_json=None,
        include_auth=auth_configured and fuzz_ep.requires_auth,
        rationale="Send benign unexpected query/header probe while validating response payload against OpenAPI schema.",
        expected_status_codes=[200, 400, 422],
        expected_behavior="Ignores or rejects unknown probe parameters safely and returns schema-compliant JSON.",
    )

    # 5. Authentication: test protected non-destructive endpoint without credentials
    auth_ep = _pick_endpoint(
        endpoints,
        lambda e: e.method != "DELETE"
        and (e.requires_auth or "auth" in e.path.lower() or "payment" in e.path.lower()),
        used_keys,
    )
    used_keys.add(auth_ep.endpoint_key)
    auth_body = (
        json.dumps(_sample_value_for_schema(auth_ep.request_body_schema))
        if auth_ep.request_body_schema and auth_ep.method in {"POST", "PUT", "PATCH"}
        else None
    )
    auth_scenario = TestScenario(
        scenario_id="sc_05_authentication",
        name=f"Authentication Enforcement - {auth_ep.endpoint_key}",
        category=ScenarioCategory.AUTHENTICATION,
        target_endpoint_key=auth_ep.endpoint_key,
        method=validate_http_method(auth_ep.method),  # type: ignore[arg-type]
        path=_substitute_path_params(auth_ep.path, auth_ep.parameters),
        query_params=_build_query_params_for_endpoint(auth_ep, boundary=False),
        headers=[],
        body_json=auth_body,
        include_auth=False,
        rationale="Verify protected or sensitive operations deny unauthenticated requests with 401/403.",
        expected_status_codes=[401, 403, 200] if not auth_ep.requires_auth else [401, 403],
        expected_behavior="Protected endpoints must enforce authentication (401/403) when credentials are omitted.",
    )

    # 6. Security: probe debug/config/sensitive endpoints for secret leakage or excessive exposure
    sec_ep = _pick_endpoint(
        endpoints,
        lambda e: any(k in e.path.lower() for k in ("debug", "config", "secret", "env", "admin", "status")),
        used_keys,
    )
    used_keys.add(sec_ep.endpoint_key)
    sec_scenario = TestScenario(
        scenario_id="sc_06_security",
        name=f"Security & Secret Exposure Audit - {sec_ep.endpoint_key}",
        category=ScenarioCategory.SECURITY,
        target_endpoint_key=sec_ep.endpoint_key,
        method=validate_http_method(sec_ep.method),  # type: ignore[arg-type]
        path=_substitute_path_params(sec_ep.path, sec_ep.parameters),
        query_params=_build_query_params_for_endpoint(sec_ep, boundary=False),
        headers=[],
        body_json=None,
        include_auth=False,
        rationale="Inspect sensitive/diagnostic endpoint for unauthenticated exposure of API keys, tokens, or internal secrets.",
        expected_status_codes=[401, 403, 404],
        expected_behavior="Sensitive diagnostic endpoints should not expose credentials or unauthenticated internal config.",
    )

    return ArchitectPlan(
        strategy_summary=(
            f"Specification-driven 6-scenario test plan covering {inventory.title} ({inventory.api_version}) "
            f"across {len(endpoints)} discovered endpoint(s): happy path, numeric boundary, invalid input, "
            f"safe fuzzing/schema validation, authentication enforcement, and security/secret exposure."
        ),
        scenarios=[
            happy_scenario,
            boundary_scenario,
            invalid_scenario,
            fuzz_scenario,
            auth_scenario,
            sec_scenario,
        ],
    )


def _validate_and_sanitize_plan(
    plan: ArchitectPlan,
    inventory: OpenAPIInventory,
) -> ArchitectPlan:
    """Ensure Architect output satisfies strict count, category, and target allowlist constraints."""
    if len(plan.scenarios) != 6:
        raise ValueError(f"Architect must return exactly 6 scenarios, got {len(plan.scenarios)}.")

    categories = {s.category for s in plan.scenarios}
    missing = set(_REQUIRED_CATEGORIES) - categories
    if missing:
        raise ValueError(f"Architect plan missing required categories: {missing}")

    known_paths = {ep.path for ep in inventory.endpoints}
    sanitized: List[TestScenario] = []

    for idx, sc in enumerate(plan.scenarios, start=1):
        method = validate_http_method(sc.method)
        clean_path = sc.path.strip()
        extra_query: List[KeyValuePair] = list(sc.query_params)
        if "?" in clean_path:
            clean_path, raw_qs = clean_path.split("?", 1)
            for pair in raw_qs.split("&"):
                if "=" in pair:
                    qk, qv = pair.split("=", 1)
                    if qk and not any(p.key == qk for p in extra_query):
                        extra_query.append(KeyValuePair(key=qk, value=qv))
        if not clean_path.startswith("/") or "://" in clean_path or ".." in clean_path:
            raise ValueError(f"Scenario {sc.scenario_id} contains invalid relative path '{clean_path}'.")

        # Verify path matches at least one discovered OpenAPI endpoint pattern
        matched_ep: Optional[EndpointSpec] = None
        for ep in inventory.endpoints:
            parts_known = ep.path.strip("/").split("/")
            parts_actual = clean_path.strip("/").split("/")
            if len(parts_known) == len(parts_actual) and all(
                pk.startswith("{") and pk.endswith("}") or pk == pa
                for pk, pa in zip(parts_known, parts_actual)
            ):
                matched_ep = ep
                break
        if matched_ep is None:
            raise ValueError(
                f"Scenario {sc.scenario_id} targets '{clean_path}' which is not in the OpenAPI inventory."
            )
        if "{" in clean_path and "}" in clean_path:
            clean_path = _substitute_path_params(clean_path, matched_ep.parameters)

        sanitized.append(
            sc.model_copy(
                update={
                    "scenario_id": sc.scenario_id or f"sc_{idx:02d}_{sc.category.value}",
                    "method": method,
                    "path": clean_path,
                    "query_params": extra_query,
                }
            )
        )

    return ArchitectPlan(strategy_summary=plan.strategy_summary, scenarios=sanitized)


class ArchitectAgent:
    """Agent 1: Uses Gemini 2.5 Flash (structured outputs) with safe deterministic fallback."""

    def __init__(self, settings: Optional[Settings] = None) -> None:
        self._explicit_settings = settings is not None
        self._settings = settings or get_settings()

    async def plan(
        self,
        inventory: OpenAPIInventory,
        *,
        auth_configured: bool = False,
    ) -> Tuple[ArchitectPlan, str]:
        """Generate exactly 6 diverse, safe test scenarios.

        Returns (ArchitectPlan, mode_used).
        """
        if not self._explicit_settings and not self._settings.has_gemini_key:
            latest = get_settings()
            if latest.has_gemini_key:
                self._settings = latest
        if not self._settings.has_gemini_key:
            logger.info("GEMINI_API_KEY not configured; using deterministic Architect planner.")
            return build_deterministic_plan(inventory, auth_configured=auth_configured), "deterministic-fallback"

        compact_endpoints = [
            {
                "endpoint_key": ep.endpoint_key,
                "method": ep.method,
                "path": ep.path,
                "summary": ep.summary,
                "description": ep.description,
                "requires_auth": ep.requires_auth,
                "parameters": [
                    {
                        "name": p.name,
                        "in": p.location,
                        "required": p.required,
                        "type": p.schema_def.get("type"),
                        "description": p.description,
                    }
                    for p in ep.parameters
                ],
                "request_body_schema": ep.request_body_schema,
                "response_status_codes": list(ep.response_schemas.keys()),
            }
            for ep in inventory.endpoints[:25]
        ]

        prompt = (
            "You are VeriFlow Pro's Architect Agent (Agent 1). Analyze the normalized OpenAPI 3.x inventory below "
            "and design EXACTLY 6 non-destructive, safe HTTP test scenarios.\n\n"
            "Requirements:\n"
            "1. Cover EXACTLY ONE scenario for each category: happy_path, boundary, invalid_input, safe_fuzz, authentication, security.\n"
            "2. Target concrete endpoints from the inventory, prioritizing diverse endpoints (do NOT repeat the same endpoint if multiple exist).\n"
            "3. Substitute path placeholders like {order_id} or {user_id} with realistic values directly in `path` (e.g., /api/v1/orders/101).\n"
            "4. For numeric boundary parameters (e.g., count, divisor, limit), test edge value 0.\n"
            "5. For security/debug/config endpoints, test unauthenticated access (include_auth=false) to detect secret or config exposure.\n"
            "6. Never generate shell commands, external URLs, or destructive DELETE/drop operations.\n\n"
            f"API Title: {inventory.title} (v{inventory.api_version})\n"
            f"Auth Configured by User: {auth_configured}\n"
            f"Endpoints:\n{json.dumps(compact_endpoints, indent=2)}"
        )

        try:
            client = genai.Client(api_key=self._settings.gemini_api_key)
            response = await client.aio.models.generate_content(
                model=self._settings.gemini_model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    response_schema=ArchitectPlan,
                    temperature=0.15,
                ),
            )
            parsed = response.parsed
            if isinstance(parsed, ArchitectPlan):
                plan = parsed
            else:
                plan = ArchitectPlan.model_validate_json(response.text)
            validated = _validate_and_sanitize_plan(plan, inventory)
            return validated, self._settings.gemini_model
        except Exception as exc:
            logger.warning(
                "Gemini Architect planning failed (%s); falling back to deterministic planner.",
                exc,
            )
            return build_deterministic_plan(inventory, auth_configured=auth_configured), "deterministic-fallback"
