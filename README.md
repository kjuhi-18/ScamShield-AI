# ScamShield AI

AI-powered financial scam, SMS spam, and phishing URL detection platform with a **bounded autonomous URL investigation agent**.

## Key Capabilities

- **SMS Spam Detection**: Frozen Linear SVM, BiLSTM, and DistilBERT models (`POST /predict/text`).
- **URL Phishing Detection**: Frozen Random Forest model (`POST /predict/url`) combined with local PostgreSQL threat intelligence.
- **Combined Smart Scanner**: Analyzes message text and extracted URLs together (`POST /predict/combined`).
- **Bounded Autonomous URL Investigation Agent**: Evidence-driven iterative investigation loop (`POST /investigate/url`) that selects registered tools, executes safely under strict budgets, reconciles evidence, records a decision trace, and stops cleanly.

> **Important Distinction:** Machine-learning probabilities are statistical estimates, **not** proof that a URL is safe or malicious. Only verified exact threat-intelligence matches establish `confirmed_malicious`.

## Bounded Autonomous Investigation Loop (Milestone 7.x)

1. Validate the submitted URL (without modifying the original URL passed to the frozen ML model).
2. Execute minimal deterministic baseline checks: `url_structure_inspector` and `threat_intelligence_lookup`.
3. Run the frozen URL ML model on the original URL string.
4. Reconcile evidence. Stop immediately (`confirmed_threat_early_stop`) if a verified exact threat-intelligence match is found.
5. Iteratively **observe evidence -> choose one registered tool -> execute safely -> reassess -> continue or stop**.
6. Return an explainable report containing `assessment`, `evidence`, `decision_trace`, `stop_reason`, `planner_mode`, `budget_summary`, `duration_ms`, and `limitations`.

### Registered Tools & Data Sources

| Tool | Purpose | Network / DB |
| --- | --- | --- |
| `url_structure_inspector` | Inspects scheme, hostname, path, IP literal, and embedded credentials. | Local only |
| `threat_intelligence_lookup` | Queries local PostgreSQL URLhaus/OpenPhish indicators (exact hash + domain). | PostgreSQL |
| `dns_investigator` | Resolves A/AAAA records and classifies public vs. non-public IP addresses. | DNS only |
| `tls_investigator` | Bounded TLS handshake on port 443 to a validated pinned public IP with SNI/hostname verification. | TLS handshake only |
| `domain_intelligence` | Authoritative RDAP registration metadata via IANA RDAP DNS bootstrap (offline PSL via `tldextract`). | HTTPS RDAP only |
| `reputation_enrichment` | Optional official VirusTotal v3 / Google Safe Browsing v4 APIs with privacy sanitization. Returns `deferred` when keys are unset. | Opt-in HTTPS APIs |

See [`docs/REPUTATION_ENRICHMENT.md`](docs/REPUTATION_ENRICHMENT.md) for the reputation enrichment policy and deferral rationale.

## Security Boundaries

- Never fetches, downloads, or renders the investigated website.
- Never executes arbitrary code, shell commands, imports, or unregistered tools.
- DNS rebinding protection: resolves once, rejects any non-public IP (private, loopback, link-local, multicast, unspecified, reserved), pins TLS connection to the validated IP with original hostname SNI.
- HTTPS-only RDAP and reputation requests with redirects disabled (`allow_redirects=False`), strict connect/read timeouts, and hard response-size limits.
- Query parameters and fragments are stripped before calling optional third-party reputation APIs.
- Raw exception details, stack traces, and credentials are never returned to clients.
- External service outages, timeouts, rate limits, or missing/redacted RDAP fields are reported as **limitations**, never proof of malice or safety.

## Investigation Budgets & Planner Fallback

Configurable via environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `SCAMSHIELD_MAX_ITERATIONS` | `7` | Maximum tool selection iterations |
| `SCAMSHIELD_MAX_WALL_SECONDS` | `20.0` | Total wall-clock deadline |
| `SCAMSHIELD_PER_TOOL_TIMEOUT` | `8.0` | Per-tool execution timeout |
| `SCAMSHIELD_MAX_EXTERNAL_REQUESTS` | `6` | Maximum external metadata lookups |
| `SCAMSHIELD_MAX_EVIDENCE_RECORDS` | `12` | Maximum collected evidence items |
| `SCAMSHIELD_NEW_DOMAIN_DAYS` | `30` | Threshold for newly registered domain supporting signal |
| `GEMINI_API_KEY` | unset | Optional LLM planner (validated against strict `InvestigationDecision` schema) |
| `GEMINI_PLANNER_MODEL` | `gemini-2.5-flash` | Gemini model used when `GEMINI_API_KEY` is configured |
| `VIRUSTOTAL_API_KEY` | unset | Optional VirusTotal v3 domain lookup |
| `GOOGLE_SAFE_BROWSING_API_KEY` | unset | Optional Google Safe Browsing v4 lookup |

When `GEMINI_API_KEY` is not set, or if an LLM response fails schema/allowlist validation, the agent automatically uses deterministic evidence-gap planning and reports `planner_mode: "deterministic_fallback"`.

If a budget is exhausted before relevant checks complete, the agent reports `investigation_status: "budget_exhausted"` and never presents the result as a confident low-risk verdict.

## Evidence Hierarchy

1. **Verified exact threat-intelligence match** -> `confirmed_malicious` (`high`)
2. **Unverified exact match** -> `suspicious` (`moderate`)
3. **URL ML phishing prediction** -> `suspicious` (`moderate`, probabilistic)
4. **Supporting signals** (non-public DNS, invalid TLS, HTTP/IP/credentials, newly registered/expired domain, unverified reputation hit) -> `needs_review` (`moderate`)
5. **Budget exhausted with no strong threat signal** -> `inconclusive` (`unknown`)
6. **Legitimate ML prediction with no supporting risk signals** -> `no_known_threat_detected` (`low` — not proof of safety)
7. **Insufficient evidence** -> `inconclusive` (`unknown`)

## Running & Testing

```powershell
# Compile check
python -m compileall backend src

# Start FastAPI backend
uvicorn backend.main:app --reload

# Run investigation test suites
python -m src.risk_engine.test_investigation_tools
python -m src.risk_engine.test_domain_intelligence
python -m src.risk_engine.test_reputation_enrichment
python -m src.risk_engine.test_investigation_planner
python -m src.risk_engine.test_evidence_reconciler
python -m src.risk_engine.test_investigation_orchestrator
```

API docs (Swagger UI): `http://127.0.0.1:8000/docs`

### Example Request

```powershell
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/investigate/url" `
  -ContentType "application/json" `
  -Body '{"url":"https://www.google.com"}'
```

### Example Response Shape

```json
{
  "url": "https://www.google.com",
  "investigation_status": "completed",
  "stop_reason": "all_relevant_checks_completed",
  "planner_mode": "deterministic_fallback",
  "duration_ms": 1420.5,
  "execution_summary": {
    "planned_tool_count": 6,
    "successful_tool_count": 6,
    "failed_tool_count": 0,
    "total_evidence_count": 7,
    "iterations_used": 6,
    "external_requests_used": 4
  },
  "decision_trace": [],
  "assessment": {
    "verdict": "no_known_threat_detected",
    "risk_level": "low",
    "confirmed_threat": false
  },
  "limitations": []
}
```
