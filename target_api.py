"""VeriFlow Pro — Intentionally Vulnerable Demonstration Target API + Patched Comparison Target.

SECURITY WARNING:
This FastAPI application is DELIBERATELY VULNERABLE on its root endpoints for demonstration
and automated QA verification inside an isolated/sandboxed environment. NEVER deploy this
service with real data or real credentials, and NEVER expose it to untrusted production networks.

Root endpoints (http://127.0.0.1:8001):
1. Healthy endpoint: GET /api/v1/orders/{order_id}
2. Controlled 500 error (ZeroDivisionError): GET /api/v1/analytics/ratio?total=100&count=0
3. Response schema mismatch (200 OK with drifted fields): GET /api/v1/users/{user_id}/profile
4. Synthetic secret disclosure (sk_test_DEMO_ONLY_123456): GET /api/v1/config/debug
5. Protected payment authorization endpoint: POST /api/v1/payments/authorize

Mounted Patched Comparison API (/patched — http://127.0.0.1:8001/patched):
Demonstrates the exact same endpoints AFTER applying VeriFlow Pro's recommended FastAPI fixes
so judges and developers can verify closed-loop remediation (Risk -> 0/100 and pytest PASS).
"""

from __future__ import annotations

from fastapi import Depends, FastAPI, Query
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

DEMO_FAKE_SECRET = "sk_test_DEMO_ONLY_123456"

app = FastAPI(
    title="Acme Commerce Demo API (Isolated Vulnerable Target)",
    version="1.4.0",
    description=(
        "INTENTIONALLY VULNERABLE DEMONSTRATION API FOR VERIFLOW PRO. "
        "Run only in isolated demo/testing environments."
    ),
)

bearer_scheme = HTTPBearer(auto_error=True)


class OrderResponse(BaseModel):
    order_id: int
    status: str
    amount_usd: float
    currency: str


class UserProfile(BaseModel):
    user_id: int
    username: str
    tier: str
    active: bool


class RatioResponse(BaseModel):
    total: float
    count: int
    ratio: float


class PaymentAuthRequest(BaseModel):
    order_id: int = Field(..., ge=1)
    amount: float = Field(..., gt=0)
    currency: str = Field(default="USD", min_length=3, max_length=3)


class PaymentAuthResponse(BaseModel):
    authorized: bool
    transaction_ref: str


@app.get("/", tags=["System"])
async def root():
    return {
        "service": "veriflow-demo-target",
        "mode": "intentionally-vulnerable-demo",
        "isolated_demo_only": True,
        "docs": "/docs",
        "openapi": "/openapi.json",
        "patched_endpoint_base": "/patched",
        "patched_openapi": "/patched/openapi.json",
    }


@app.get("/health", tags=["System"])
async def health():
    return {
        "status": "healthy",
        "service": "veriflow-demo-target",
        "isolated_demo_only": True,
    }


@app.get("/api/v1/orders/{order_id}", response_model=OrderResponse, tags=["Orders"])
async def get_order(order_id: int):
    """Healthy endpoint returning deterministic order metadata."""
    return OrderResponse(
        order_id=order_id,
        status="confirmed",
        amount_usd=149.95,
        currency="USD",
    )


@app.get("/api/v1/analytics/ratio", response_model=RatioResponse, tags=["Analytics"])
async def get_analytics_ratio(
    total: float = Query(default=100.0, description="Numerator total"),
    count: int = Query(default=10, description="Denominator count (boundary 0 triggers bug)"),
):
    """Deliberately vulnerable to ZeroDivisionError when count == 0."""
    ratio = total / count
    return RatioResponse(total=total, count=count, ratio=round(ratio, 4))


@app.get(
    "/api/v1/users/{user_id}/profile",
    responses={200: {"model": UserProfile, "description": "Declared user profile schema"}},
    tags=["Users"],
)
async def get_user_profile(user_id: int):
    """Deliberately returns a drifted JSON payload that mismatches UserProfile in OpenAPI."""
    return JSONResponse(
        status_code=200,
        content={
            "id": str(user_id),
            "handle": "alex_developer",
            "active": "yes",
        },
    )


@app.get("/api/v1/config/debug", tags=["Diagnostics"])
async def get_debug_config():
    """Deliberately exposes a synthetic test secret over an unauthenticated debug endpoint."""
    return {
        "environment": "isolated-demo",
        "debug_enabled": True,
        "stripe_demo_key": DEMO_FAKE_SECRET,
        "note": "Synthetic demo credential only; never use real keys.",
    }


@app.post("/api/v1/payments/authorize", response_model=PaymentAuthResponse, tags=["Payments"])
async def authorize_payment(
    payload: PaymentAuthRequest,
    _creds: HTTPAuthorizationCredentials = Depends(bearer_scheme),
):
    """Protected payment authorization endpoint enforcing Bearer auth and Pydantic validation."""
    return PaymentAuthResponse(
        authorized=True,
        transaction_ref=f"tx_demo_{payload.order_id}",
    )


# ---------------------------------------------------------------------------
# Patched Sub-Application (/patched) for Closed-Loop "Before & After" Proof
# ---------------------------------------------------------------------------

patched_app = FastAPI(
    title="Acme Commerce Demo API (Patched Verification Target)",
    version="1.4.1-patched",
    description="Clean patched version of the Acme Commerce Demo API with VeriFlow Pro fixes applied.",
)


@patched_app.get("/", tags=["System"])
async def patched_root():
    return {
        "service": "veriflow-demo-target-patched",
        "mode": "patched-verification-target",
        "patched": True,
        "docs": "/patched/docs",
        "openapi": "/patched/openapi.json",
    }


@patched_app.get("/health", tags=["System"])
async def patched_health():
    return {
        "status": "healthy",
        "service": "veriflow-demo-target-patched",
        "patched": True,
    }


@patched_app.get("/api/v1/orders/{order_id}", response_model=OrderResponse, tags=["Orders"])
async def patched_get_order(order_id: int):
    return OrderResponse(
        order_id=order_id,
        status="confirmed",
        amount_usd=149.95,
        currency="USD",
    )


@patched_app.get("/api/v1/analytics/ratio", response_model=RatioResponse, tags=["Analytics"])
async def patched_get_analytics_ratio(
    total: float = Query(default=100.0, description="Numerator total"),
    count: int = Query(default=10, gt=0, description="Denominator count (must be > 0)"),
):
    """Patched: Query(..., gt=0) rejects zero divisor cleanly with HTTP 422."""
    ratio = total / count
    return RatioResponse(total=total, count=count, ratio=round(ratio, 4))


@patched_app.get("/api/v1/users/{user_id}/profile", response_model=UserProfile, tags=["Users"])
async def patched_get_user_profile(user_id: int) -> UserProfile:
    """Patched: Strictly enforces Pydantic UserProfile response_model."""
    return UserProfile(
        user_id=user_id,
        username="alex_developer",
        tier="pro",
        active=True,
    )


@patched_app.get("/api/v1/config/debug", tags=["Diagnostics"])
async def patched_get_debug_config(
    _creds: HTTPAuthorizationCredentials = Depends(bearer_scheme),
):
    """Patched: Enforces Bearer auth and omits all secret values."""
    return {
        "environment": "isolated-demo",
        "debug_enabled": False,
        "api_key_configured": True,
    }


@patched_app.post("/api/v1/payments/authorize", response_model=PaymentAuthResponse, tags=["Payments"])
async def patched_authorize_payment(
    payload: PaymentAuthRequest,
    _creds: HTTPAuthorizationCredentials = Depends(bearer_scheme),
):
    return PaymentAuthResponse(
        authorized=True,
        transaction_ref=f"tx_demo_{payload.order_id}",
    )


app.mount("/patched", patched_app)
