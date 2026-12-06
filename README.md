# VeriFlow Pro — Autonomous Multi-Agent API QA & Self-Healing Platform

> **Live Demo:** `[Deploy via render.yaml and paste your Render URL here]` · **Demo Video (3 min):** `[Add your YouTube/Loom demo link here]`

**VeriFlow Pro** is an autonomous AI engineering platform that ingests OpenAPI 3.x / Swagger 2.0 / Google Discovery specifications, plans 6 non-destructive test scenarios with **Gemini 2.5 Flash**, executes real async HTTP probes, diagnoses root causes strictly from observed execution evidence, calculates deterministic `0–100` risk scores, and generates advisory FastAPI patches alongside downloadable `pytest` regression suites and sanitized cURL reproductions.

---

## Architecture (6-Stage Autonomous Pipeline)

```mermaid
flowchart LR
    A["1. DISCOVER<br/>OpenAPI / Swagger / Discovery<br/>SSRF & DNS Rebinding Guard"] --> B["2. PLAN (Agent 1)<br/>Architect Agent<br/>Gemini 2.5 Flash (Pydantic v2)"]
    B --> C["3. EXECUTE (Agent 2)<br/>Executor Agent<br/>Async httpx (Sem=3, 5s, Backoff)"]
    C --> D["4. DIAGNOSE (Agent 3)<br/>Diagnostician Agent<br/>Evidence-Grounded RCA + Risk Engine"]
    D --> E["5. RECOMMEND<br/>Advisory FastAPI Patches<br/>Sanitized cURL Reproductions"]
    E --> F["6. VERIFY<br/>Downloadable pytest Suite<br/>Markdown & JSON Reports + Compare"]
```

---

## Production Guardrails

- **Pydantic v2 Structured Outputs:** Both **Architect Agent** (`ArchitectPlan`) and **Diagnostician Agent** (`DiagnosticianReport`) use schema-constrained Gemini 2.5 Flash outputs validated against strict Pydantic v2 models, plus post-validation allowlisting so AI never emits arbitrary commands or out-of-scope URLs.
- **Async `httpx` Execution Controls:** **Executor Agent** enforces `asyncio.Semaphore(3)`, a `5.0s` request timeout, `1 MB` response caps, and bounded exponential backoff for `429` and `503` responses.
- **SSRF, DNS Rebinding & Secret Redaction:** Validates every target and redirect URL against loopback, private, link-local (`169.254.169.254`), CGNAT, and reserved ranges at connection time (`SSRFSafeNetworkBackend`), unwraps RFC 6052 NAT64 safely, and redacts detected secrets (e.g., `sk_test_DEMO_ONLY_123456` → `sk_test_****3456`) and user tokens before persistence or SSE broadcast.
- **SQLite / PostgreSQL Persistence:** Async SQLAlchemy 2.x (`aiosqlite` by default, `postgresql+asyncpg` compatible) persists audits, inventories, scenarios, redacted results, findings, risk assessments, SSE event logs (with `Last-Event-ID` replay), and generated artifacts.
- **Intentional `deterministic-fallback` Circuit-Breaker:** When `GEMINI_API_KEY` is unset or an upstream LLM outage/quota error occurs, VeriFlow Pro transparently switches to a specification-driven deterministic circuit-breaker and surfaces the exact engine mode (`gemini-2.5-flash` vs `deterministic-fallback`) on `/health` and in the UI. Never hides or fabricates LLM reasoning.

---

## Quick Start (Local Development)

### 1. Install Dependencies
```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Enable Live Gemini 2.5 Flash (`GEMINI_API_KEY`)
```bash
cp .env.example .env
# Set GEMINI_API_KEY=<your-real-key> in .env so Architect & Diagnostician run on gemini-2.5-flash
```
Check `/health` or the sidebar **AI Mode** indicator (`gemini-2.5-flash (LIVE)`).

### 3. Run Both Services
```bash
# Terminal 1 — Isolated vulnerable demo API (+ /patched verification sub-app)
uvicorn target_api:app --host 127.0.0.1 --port 8001

# Terminal 2 — VeriFlow Pro platform
uvicorn main:app --host 127.0.0.1 --port 8000
```
Open **http://127.0.0.1:8000**.

---

## Closed-Loop Verification ("Before & After")

1. Click **Load Demo Vulnerable API** (`http://127.0.0.1:8001`) → **Start Autonomous Audit**.
   - Catches `500` ZeroDivisionError (`/api/v1/analytics/ratio?count=0`), JSON schema drift (`/api/v1/users/42/profile`), and synthetic secret leak (`sk_test_DEMO_ONLY_123456` on `/api/v1/config/debug`).
2. Download `regression_suite.py` from **Pytest Suite & Exports** and run it against the vulnerable target:
   ```bash
   VERIFLOW_TARGET_URL=http://127.0.0.1:8001 pytest regression_suite.py
   # Fails on the real planted bugs!
   ```
3. Click **Load Patched Demo API** (`http://127.0.0.1:8001/patched`) → **Start Autonomous Audit**, and re-run the same generated regression suite:
   ```bash
   VERIFLOW_TARGET_URL=http://127.0.0.1:8001/patched pytest regression_suite.py
   # Passes with Risk 0.0/100!
   ```
4. Open **Audit History & Compare** and compare the two audits side-by-side to view the risk score drop and resolved findings.

---

## Automated Test Suite

```bash
pytest -v
```

---

## Zero-Friction Deployment on Render (`render.yaml`)

1. Push this repository to GitHub.
2. In Render, click **New → Blueprint** and select this repository.
3. Render automatically provisions:
   - `veriflow-pro` (main dashboard + orchestrator)
   - `veriflow-demo-api` (isolated demo target + `/patched` target, wired via `DEMO_TARGET_URL`)
4. Add your `GEMINI_API_KEY` in the Render environment variables for `veriflow-pro`.
5. Open your Render URL in an Incognito browser, click **Load Demo Vulnerable API**, and run an end-to-end audit.
