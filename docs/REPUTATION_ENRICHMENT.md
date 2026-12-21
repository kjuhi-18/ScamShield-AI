# Reputation Enrichment Policy (Milestone 7.9)

## Design Decision

ScamShield AI uses **only official, documented HTTPS APIs** and **never** scrapes third-party reputation websites or invents composite reputation scores.

## Active Local Threat Intelligence

By default (no extra API keys required), `threat_intelligence_lookup` queries the local PostgreSQL database populated by:
- **URLhaus** (`URLHAUS_AUTH_KEY`)
- **OpenPhish**

Verified exact matches in local threat intelligence take precedence over unverified third-party reputation signals.

## Optional External Providers

| Provider | Environment Variable | Endpoint | Indicator Sent | Privacy Boundary |
| --- | --- | --- | --- | --- |
| VirusTotal API v3 | `VIRUSTOTAL_API_KEY` | `https://www.virustotal.com/api/v3/domains/{domain}` | Registrable domain only | Query parameters, fragments, and paths are never sent. |
| Google Safe Browsing v4 | `GOOGLE_SAFE_BROWSING_API_KEY` | `https://safebrowsing.googleapis.com/v4/threatMatches:find` | Scheme + host (+ non-default port) + `/` | Query parameters and fragments are stripped by default (`SCAMSHIELD_REPUTATION_SEND_PATH=false`). |

## Deferral Behavior

When neither `VIRUSTOTAL_API_KEY` nor `GOOGLE_SAFE_BROWSING_API_KEY` is configured, `reputation_enrichment` returns `status: "deferred"` with an explicit limitation message rather than failing silently or treating absence of data as a clean bill of health.

## Security & Operational Controls

- HTTPS only with redirects disabled (`allow_redirects=False`).
- Connect/read timeouts: 3s connect / 5s read.
- Hard response size limit: 512 KB.
- In-memory TTL cache (default 600s, configurable via `SCAMSHIELD_REPUTATION_CACHE_TTL`).
- Per-minute outbound rate limit (default 20/min, configurable via `SCAMSHIELD_REPUTATION_RPM`).
- Source outputs are kept **strictly separate** — incomparable vendor counts/flags are never averaged.
- Third-party hits are marked `verification_status: "third_party_unverified"` and treated as supporting signals only; they never override verified exact threat intelligence.
