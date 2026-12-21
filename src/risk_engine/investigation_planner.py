from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass
import json
import os
import threading
import time

from pydantic import ValidationError

from src.risk_engine.investigation_schemas import InvestigationDecision
from src.risk_engine.investigation_tools import (
    get_available_tools,
    run_investigation_tool,
)

# --------------------------------------------------
# BOUNDED INVESTIGATION BUDGET
# --------------------------------------------------

@dataclass(frozen=True)
class InvestigationBudget:
    max_iterations: int = int(os.getenv("SCAMSHIELD_MAX_ITERATIONS", "7"))
    max_wall_clock_seconds: float = float(
        os.getenv("SCAMSHIELD_MAX_WALL_SECONDS", "20.0")
    )
    per_tool_timeout_seconds: float = float(
        os.getenv("SCAMSHIELD_PER_TOOL_TIMEOUT", "8.0")
    )
    max_external_requests: int = int(
        os.getenv("SCAMSHIELD_MAX_EXTERNAL_REQUESTS", "6")
    )
    max_evidence_records: int = int(
        os.getenv("SCAMSHIELD_MAX_EVIDENCE_RECORDS", "12")
    )
    planner_timeout_seconds: float = float(
        os.getenv("SCAMSHIELD_PLANNER_TIMEOUT", "1.0")
    )


# Cached Gemini client to avoid recreating SDK clients on every loop iteration.
_llm_client_lock = threading.Lock()
_llm_client_cache = {"api_key": None, "client": None}

# Minimum remaining wall-clock budget required before attempting an LLM call.
MIN_BUDGET_FOR_LLM_SECONDS = 6.0


# Initial deterministic baseline tools (always local/fast, never visit target).
INITIAL_DETERMINISTIC_TOOLS = (
    "url_structure_inspector",
    "threat_intelligence_lookup",
)

# Tools that count against the external network/metadata request budget.
EXTERNAL_TOOLS = frozenset({
    "dns_investigator",
    "tls_investigator",
    "domain_intelligence",
    "reputation_enrichment",
})


# --------------------------------------------------
# EVIDENCE & GAP SUMMARIZATION
# --------------------------------------------------

def summarize_evidence_and_gaps(
    evidence: list[dict],
    executed_tools: set[str],
    assessment: dict | None = None,
) -> dict:
    """
    Build a structured, privacy-safe summary of current evidence and
    unresolved questions for the autonomous planner.
    """
    structure_result = {}
    threat_intel_result = {}
    dns_result = {}
    tls_result = {}
    domain_result = {}
    reputation_result = {}

    for item in evidence:
        if not isinstance(item, dict):
            continue
        tool = item.get("tool")
        res = item.get("result") if item.get("status") == "success" else {}
        if not isinstance(res, dict):
            res = {}

        if tool == "url_structure_inspector":
            structure_result = res
        elif tool == "threat_intelligence_lookup":
            threat_intel_result = res
        elif tool == "dns_investigator":
            dns_result = res
        elif tool == "tls_investigator":
            tls_result = res
        elif tool == "domain_intelligence":
            domain_result = res
        elif tool == "reputation_enrichment":
            reputation_result = res

    is_ip = bool(structure_result.get("is_ip_address"))
    uses_https = bool(structure_result.get("uses_https"))
    has_creds = bool(structure_result.get("contains_credentials"))
    confirmed_match = bool(threat_intel_result.get("confirmed_match"))
    has_non_public_dns = bool(dns_result.get("non_public_ip_count", 0) > 0)

    gaps: list[str] = []

    if confirmed_match:
        return {
            "confirmed_threat": True,
            "current_verdict": (
                assessment.get("verdict") if assessment else "confirmed_malicious"
            ),
            "executed_tools": sorted(executed_tools),
            "is_ip_address": is_ip,
            "uses_https": uses_https,
            "contains_credentials": has_creds,
            "has_non_public_dns": has_non_public_dns,
            "unresolved_gaps": [],
        }

    if "dns_investigator" not in executed_tools and not is_ip:
        gaps.append("DNS resolution and IP classification have not been checked.")

    if (
        "tls_investigator" not in executed_tools
        and uses_https
        and not has_creds
        and not has_non_public_dns
    ):
        gaps.append("HTTPS TLS certificate chain and hostname have not been verified.")

    if "domain_intelligence" not in executed_tools and not is_ip:
        gaps.append("Domain registration age and RDAP status have not been checked.")

    if "reputation_enrichment" not in executed_tools:
        gaps.append("Optional third-party reputation status has not been checked.")

    return {
        "confirmed_threat": False,
        "current_verdict": assessment.get("verdict") if assessment else "unknown",
        "executed_tools": sorted(executed_tools),
        "is_ip_address": is_ip,
        "uses_https": uses_https,
        "contains_credentials": has_creds,
        "has_non_public_dns": has_non_public_dns,
        "dns_resolved": dns_result.get("dns_resolved"),
        "tls_status": tls_result.get("status"),
        "domain_status": domain_result.get("status"),
        "reputation_status": reputation_result.get("status"),
        "unresolved_gaps": gaps,
    }


def _get_eligible_tools(
    summary: dict,
    executed_tools: set[str],
    registered_tools: set[str],
) -> list[str]:
    """Return unrun registered tools that are safe and relevant to run."""
    if summary.get("confirmed_threat"):
        return []

    eligible: list[str] = []

    if (
        "dns_investigator" in registered_tools
        and "dns_investigator" not in executed_tools
        and not summary.get("is_ip_address")
    ):
        eligible.append("dns_investigator")

    if (
        "tls_investigator" in registered_tools
        and "tls_investigator" not in executed_tools
        and summary.get("uses_https")
        and not summary.get("contains_credentials")
        and not summary.get("has_non_public_dns")
    ):
        eligible.append("tls_investigator")

    if (
        "domain_intelligence" in registered_tools
        and "domain_intelligence" not in executed_tools
        and not summary.get("is_ip_address")
    ):
        eligible.append("domain_intelligence")

    if (
        "reputation_enrichment" in registered_tools
        and "reputation_enrichment" not in executed_tools
    ):
        eligible.append("reputation_enrichment")

    return eligible


# --------------------------------------------------
# DETERMINISTIC & OPTIONAL LLM PLANNER
# --------------------------------------------------

def select_next_action_deterministic(
    summary: dict,
    executed_tools: set[str],
    registered_tools: set[str],
) -> InvestigationDecision:
    """
    Evidence-gap-driven deterministic fallback planner.
    """
    if summary.get("confirmed_threat"):
        return InvestigationDecision(
            action="finish",
            tool_name=None,
            reason="Verified exact threat-intelligence match confirmed the threat.",
            evidence_gap=None,
            expected_value="Early stop prevents unnecessary external requests.",
        )

    eligible = _get_eligible_tools(summary, executed_tools, registered_tools)

    if not eligible:
        return InvestigationDecision(
            action="finish",
            tool_name=None,
            reason="All relevant and safe registered investigation tools have completed.",
            evidence_gap=None,
            expected_value="Complete explainable report ready.",
        )

    next_tool = eligible[0]
    reasons = {
        "dns_investigator": (
            "Resolve DNS A/AAAA records to verify whether the host points to "
            "public or non-public IP addresses.",
            "Unresolved DNS and IP classification",
            "Identifies non-public IP risks and pins IP eligibility for TLS.",
        ),
        "tls_investigator": (
            "Inspect HTTPS certificate validity, chain, and hostname using a "
            "validated pinned public IP.",
            "Unverified HTTPS certificate metadata",
            "Detects expired, invalid, or mismatched certificates without fetching content.",
        ),
        "domain_intelligence": (
            "Query authoritative RDAP registration metadata for domain age, "
            "expiration, and registrar status.",
            "Unknown domain registration age and status",
            "Provides newly-registered or expired domain supporting signals.",
        ),
        "reputation_enrichment": (
            "Check approved opt-in third-party reputation APIs or explicitly "
            "record deferral if API keys are unconfigured.",
            "External third-party reputation status not checked",
            "Adds separated third-party threat signals or documents deferral.",
        ),
    }

    reason, gap, value = reasons.get(
        next_tool,
        (
            f"Run eligible registered tool '{next_tool}'.",
            f"Evidence from '{next_tool}' is missing.",
            "Adds structured investigation evidence.",
        ),
    )

    return InvestigationDecision(
        action="run_tool",
        tool_name=next_tool,
        reason=reason,
        evidence_gap=gap,
        expected_value=value,
    )


def _get_cached_genai_client(api_key: str):
    """Reuse a single google.genai Client instance per API key."""
    with _llm_client_lock:
        if (
            _llm_client_cache["client"] is not None
            and _llm_client_cache["api_key"] == api_key
        ):
            return _llm_client_cache["client"]

        from google import genai
        client = genai.Client(api_key=api_key)
        _llm_client_cache["api_key"] = api_key
        _llm_client_cache["client"] = client
        return client


def _call_llm_planner(
    summary: dict,
    eligible_tools: list[str],
    api_key: str,
) -> InvestigationDecision | None:
    """Invoke Gemini planner and strictly validate the JSON decision."""
    from google.genai import types

    model_name = os.getenv("GEMINI_PLANNER_MODEL", "gemini-2.5-flash")
    client = _get_cached_genai_client(api_key)

    prompt = (
        "You are the bounded planner for ScamShield AI's URL investigation agent.\n"
        "Choose ONLY ONE next action based on the evidence summary below.\n"
        "Allowed actions: 'run_tool' (must pick one tool from eligible_tools) "
        "or 'finish' (tool_name must be null).\n"
        "Do NOT invent tools, URLs, arguments, or code.\n\n"
        f"eligible_tools: {json.dumps(eligible_tools)}\n"
        f"evidence_summary: {json.dumps(summary)}\n\n"
        "Respond strictly as JSON matching keys: "
        "action, tool_name, reason, evidence_gap, expected_value."
    )

    response = client.models.generate_content(
        model=model_name,
        contents=prompt,
        config=types.GenerateContentConfig(
            response_mime_type="application/json",
            temperature=0.0,
        ),
    )

    raw_text = getattr(response, "text", None)
    if not raw_text:
        return None

    parsed = json.loads(raw_text)
    decision = InvestigationDecision.model_validate(parsed)

    if decision.action == "run_tool":
        if decision.tool_name not in eligible_tools:
            return None

    return decision


def _select_next_action_llm(
    summary: dict,
    eligible_tools: list[str],
    api_key: str,
    timeout_seconds: float = 2.0,
) -> InvestigationDecision | None:
    """
    Optional Gemini LLM planner with a strict non-blocking timeout.

    Returns a strictly validated InvestigationDecision only if the LLM
    responds within `timeout_seconds` and selects 'finish' or an eligible
    unrun registered tool. Otherwise returns None immediately so the caller
    falls back to deterministic gap-driven planning.
    """
    if timeout_seconds <= 0.1:
        return None

    executor = ThreadPoolExecutor(
        max_workers=1,
        thread_name_prefix="scamshield-planner",
    )
    future = None
    try:
        future = executor.submit(
            _call_llm_planner,
            summary,
            eligible_tools,
            api_key,
        )
        return future.result(timeout=timeout_seconds)

    except (
        FuturesTimeoutError,
        ValidationError,
        ValueError,
        TypeError,
        json.JSONDecodeError,
    ):
        if future is not None:
            future.cancel()
        return None
    except Exception:
        return None
    finally:
        # Never block on a slow/stalled LLM call.
        executor.shutdown(wait=False, cancel_futures=True)


def choose_next_action(
    summary: dict,
    executed_tools: set[str],
    registered_tools: set[str] | None = None,
    deadline: float | None = None,
    planner_timeout_seconds: float = 2.0,
) -> tuple[InvestigationDecision, str]:
    """
    Choose the next bounded investigation action.

    Uses the LLM planner only when:
    - GEMINI_API_KEY is configured,
    - sufficient wall-clock budget remains (`>= MIN_BUDGET_FOR_LLM_SECONDS`),
    - the call completes within `planner_timeout_seconds` (non-blocking), and
    - the returned decision passes strict schema and allowlist validation.

    Always falls back immediately to deterministic gap-driven planning when
    the LLM planner is unavailable, slow, or returns malformed output.

    Returns (InvestigationDecision, planner_mode).
    """
    if registered_tools is None:
        registered_tools = {tool["name"] for tool in get_available_tools()}

    eligible_tools = _get_eligible_tools(
        summary, executed_tools, registered_tools
    )

    if summary.get("confirmed_threat") or not eligible_tools:
        return (
            select_next_action_deterministic(
                summary, executed_tools, registered_tools
            ),
            "deterministic",
        )

    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not gemini_key:
        return (
            select_next_action_deterministic(
                summary, executed_tools, registered_tools
            ),
            "deterministic_fallback",
        )

    effective_timeout = planner_timeout_seconds
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining < MIN_BUDGET_FOR_LLM_SECONDS:
            # Preserve remaining wall-clock budget for tool execution.
            return (
                select_next_action_deterministic(
                    summary, executed_tools, registered_tools
                ),
                "deterministic_fallback",
            )
        effective_timeout = min(planner_timeout_seconds, max(0.25, remaining * 0.25))

    llm_decision = _select_next_action_llm(
        summary,
        eligible_tools,
        gemini_key,
        timeout_seconds=effective_timeout,
    )
    if llm_decision is not None:
        return llm_decision, "llm_validated"

    return (
        select_next_action_deterministic(
            summary, executed_tools, registered_tools
        ),
        "deterministic_fallback",
    )


# --------------------------------------------------
# BACKWARD-COMPATIBLE PLAN HELPERS
# --------------------------------------------------

def create_investigation_plan(url: str) -> dict:
    """
    Create a controlled baseline investigation plan for a URL.

    Only registered tools can be selected.
    """

    if not isinstance(url, str) or not url.strip():
        raise ValueError("A valid URL is required.")

    available_tools = {
        tool["name"]: tool
        for tool in get_available_tools()
    }

    planned_tools = [
        {
            "tool": "url_structure_inspector",
            "reason": "Inspect URL structure and identify potential structural risks."
        },
        {
            "tool": "threat_intelligence_lookup",
            "reason": "Check exact URL and domain indicators against known threat feeds."
        },
        {
            "tool": "dns_investigator",
            "reason": "Resolve DNS records and identify public or non-public IP addresses."
        },
        {
            "tool": "tls_investigator",
            "reason": "Inspect HTTPS certificate validity, issuer, expiration and hostname verification."
        },
        {
            "tool": "domain_intelligence",
            "reason": "Query authoritative RDAP registration age, expiration, and status metadata."
        },
        {
            "tool": "reputation_enrichment",
            "reason": "Check approved opt-in third-party reputation APIs or record explicit deferral."
        },
    ]

    for item in planned_tools:
        if item["tool"] not in available_tools:
            raise ValueError(
                f"Planned tool is not registered: {item['tool']}"
            )

    return {
        "url": url,
        "plan": planned_tools,
        "planned_tool_count": len(planned_tools),
        "status": "plan_created"
    }


def execute_investigation_plan(
    db,
    url: str,
    plan: dict | None = None
) -> dict:
    """
    Execute a validated investigation plan.

    Each tool runs independently. A failure in one tool
    does not discard evidence returned by another tool.
    """

    if plan is None:
        plan = create_investigation_plan(url)

    if plan.get("url") != url:
        raise ValueError("Investigation plan URL mismatch.")

    planned_items = plan.get("plan")

    if not isinstance(planned_items, list):
        raise ValueError("Invalid investigation plan.")

    available_tools = {
        tool["name"]
        for tool in get_available_tools()
    }

    evidence = []

    for item in planned_items:
        if not isinstance(item, dict):
            raise ValueError("Invalid plan item.")

        tool_name = item.get("tool")

        if tool_name not in available_tools:
            raise ValueError(
                f"Unregistered tool rejected: {tool_name}"
            )

        try:
            result = run_investigation_tool(
                tool_name=tool_name,
                arguments={"url": url},
                db=db
            )

            evidence.append({
                "tool": tool_name,
                "reason": item.get("reason"),
                "status": "success",
                "result": result
            })

        except Exception as error:
            evidence.append({
                "tool": tool_name,
                "reason": item.get("reason"),
                "status": "failed",
                "error": str(error)
            })

    successful = sum(
        item["status"] == "success"
        for item in evidence
    )

    return {
        "url": url,
        "plan_status": "executed",
        "planned_tool_count": len(planned_items),
        "successful_tool_count": successful,
        "failed_tool_count": len(evidence) - successful,
        "evidence": evidence
    }
