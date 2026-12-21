from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
import threading
import time

from src.risk_engine.evidence_reconciler import (
    reconcile_investigation_evidence,
)
from src.risk_engine.investigation_planner import (
    EXTERNAL_TOOLS,
    INITIAL_DETERMINISTIC_TOOLS,
    InvestigationBudget,
    choose_next_action,
    summarize_evidence_and_gaps,
)
from src.risk_engine.investigation_tools import (
    get_available_tools,
    run_investigation_tool,
)
from src.url_detection.predict import predict_url

# Reserve a small margin so reconciliation & response serialization finish
# reliably inside the configured wall-clock budget.
DEADLINE_CLEANUP_MARGIN_SECONDS = 0.75

# Minimum remaining wall-clock time required before starting each external tool.
# Prevents starting RDAP (or other network tools) when it cannot realistically complete.
MIN_TIME_FOR_TOOL_SECONDS = {
    "dns_investigator": 1.0,
    "tls_investigator": 1.0,
    "domain_intelligence": 2.0,
    "reputation_enrichment": 1.0,
}

# Hard upper bound on concurrently running non-DB tool worker threads so
# timed-out network calls cannot accumulate unboundedly under burst load.
MAX_CONCURRENT_TOOL_THREADS = 8
_tool_worker_semaphore = threading.BoundedSemaphore(MAX_CONCURRENT_TOOL_THREADS)


def _count_external_requests(
    tool_name: str,
    status: str,
    result: dict | None,
) -> int:
    """
    Audit actual external requests performed by a tool execution.

    Falls back to conservative estimates when a tool timed out or did not
    report an explicit count.
    """
    if tool_name not in EXTERNAL_TOOLS:
        return 0

    if isinstance(result, dict):
        reported = result.get("external_requests_made")
        if isinstance(reported, int) and reported >= 0:
            return reported

        inner_status = result.get("status")
        if inner_status in ("skipped", "blocked", "deferred"):
            return 0
        if result.get("cache_hit") is True:
            return 0

        if tool_name == "dns_investigator":
            if result.get("is_ip_address") is True:
                return 0
            return 2  # A + AAAA queries

        if tool_name == "tls_investigator":
            return 1

    if status == "failed":
        return 1

    return 1


def _execute_tool_with_timeout(
    tool_name: str,
    url: str,
    db,
    timeout_seconds: float,
    tool_deadline: float | None = None,
    remaining_requests: int | None = None,
    resolved_ips: list[dict] | None = None,
) -> tuple[str, dict | None, str | None]:
    """
    Execute a single registered tool with a strict non-blocking timeout guard.

    Key reliability fix:
    - Does NOT use `with ThreadPoolExecutor(...)` because `__exit__` calls
      `shutdown(wait=True)`, which blocks the response until a timed-out
      worker finishes.
    - Uses `shutdown(wait=False, cancel_futures=True)` and a bounded semaphore
      to prevent unbounded thread accumulation.
    - Passes cooperative `deadline` and `max_requests` to `domain_intelligence`
      when executing the real tool function so I/O stops cooperatively.
    """
    if timeout_seconds <= 0.1:
        return "failed", None, "Tool execution timed out."

    # DB-backed tools execute on the calling thread to keep SQLAlchemy
    # sessions strictly scoped to the request thread.
    if tool_name == "threat_intelligence_lookup":
        try:
            result = run_investigation_tool(
                tool_name=tool_name,
                arguments={"url": url},
                db=db,
            )
            return "success", result, None
        except ValueError:
            return "failed", None, "Tool input validation failed."
        except Exception:
            return "failed", None, "Tool execution failed."

    if not _tool_worker_semaphore.acquire(blocking=False):
        return "failed", None, "Tool worker capacity temporarily exhausted."

    def _invoke():
        try:
            # For real domain_intelligence execution, pass cooperative
            # deadline & request cap without altering run_investigation_tool's
            # strict {"url"} argument contract.
            if (
                tool_name == "domain_intelligence"
                and run_investigation_tool.__module__ == "src.risk_engine.investigation_tools"
                and tool_deadline is not None
            ):
                from src.risk_engine.domain_intelligence import (
                    investigate_domain_intelligence,
                )
                return investigate_domain_intelligence(
                    url,
                    deadline=tool_deadline,
                    max_requests=remaining_requests,
                )

            # For real tls_investigator execution, reuse already-resolved DNS
            # IPs from the same investigation (investigate_tls always re-validates
            # every IP is global/public and keeps SNI + hostname verification).
            if (
                tool_name == "tls_investigator"
                and run_investigation_tool.__module__ == "src.risk_engine.investigation_tools"
                and isinstance(resolved_ips, list)
                and resolved_ips
            ):
                from src.risk_engine.tls_investigator import investigate_tls
                return investigate_tls(
                    url,
                    resolved_ips=resolved_ips,
                    timeout=timeout_seconds,
                )

            return run_investigation_tool(
                tool_name,
                {"url": url},
                None,
            )
        finally:
            _tool_worker_semaphore.release()

    executor = ThreadPoolExecutor(
        max_workers=1,
        thread_name_prefix="scamshield-tool",
    )
    future = None
    try:
        future = executor.submit(_invoke)
        result = future.result(timeout=timeout_seconds)
        return "success", result, None

    except FuturesTimeoutError:
        if future is not None:
            future.cancel()
        return "failed", None, "Tool execution timed out."
    except ValueError:
        return "failed", None, "Tool input validation failed."
    except Exception:
        return "failed", None, "Tool execution failed."
    finally:
        # Never block on timed-out worker cleanup inside the request path.
        executor.shutdown(wait=False, cancel_futures=True)


def _assessment_signature(assessment: dict) -> tuple:
    return (
        assessment.get("verdict"),
        assessment.get("risk_level"),
        tuple(assessment.get("supporting_signals", [])),
        bool(assessment.get("confirmed_threat")),
    )


def investigate_url(
    db,
    url: str,
    budget: InvestigationBudget | None = None,
) -> dict:
    """
    Run a bounded, evidence-driven autonomous URL investigation.

    Loop:
    1. Validate the submitted URL (without modifying it for the frozen ML model).
    2. Run minimal deterministic initial checks (structure + local threat intel).
    3. Run the frozen URL ML model on the original URL.
    4. Reconcile evidence; stop early if verified exact threat intel confirms.
    5. Iteratively observe evidence -> choose one registered tool -> execute
       safely under budget/timeout -> reassess -> continue or stop.
    6. Return an explainable report with decision trace, limitations, and stop reason.

    Never visits, downloads, or renders the investigated website.
    """

    if not isinstance(url, str) or not url.strip():
        raise ValueError("A valid URL is required.")

    url = url.strip()
    if budget is None:
        budget = InvestigationBudget()

    start_time = time.monotonic()
    deadline = start_time + budget.max_wall_clock_seconds
    tool_start_deadline = deadline - min(
        DEADLINE_CLEANUP_MARGIN_SECONDS,
        budget.max_wall_clock_seconds * 0.25,
    )
    registered_tools = {tool["name"] for tool in get_available_tools()}

    evidence: list[dict] = []
    decision_trace: list[dict] = []
    executed_tools: set[str] = set()
    planned_entries: list[dict] = []

    external_requests_used = 0
    iterations_used = 0
    budget_exhausted = False
    stop_reason = "all_relevant_checks_completed"
    overall_planner_mode = "deterministic"

    model_result = None
    model_prediction = None
    phishing_probability = None
    previous_signature = None

    # --------------------------------------------------
    # STEP 1: MINIMAL DETERMINISTIC INITIAL CHECKS
    # --------------------------------------------------
    for tool_name in INITIAL_DETERMINISTIC_TOOLS:
        if tool_name not in registered_tools:
            continue

        iterations_used += 1
        reason = (
            "Initial baseline check: inspect URL structure without network access."
            if tool_name == "url_structure_inspector"
            else "Initial baseline check: search local threat intelligence database."
        )
        planned_entries.append({"tool": tool_name, "reason": reason})

        status, result, error = _execute_tool_with_timeout(
            tool_name=tool_name,
            url=url,
            db=db,
            timeout_seconds=budget.per_tool_timeout_seconds,
        )
        executed_tools.add(tool_name)

        if status == "success":
            evidence.append({
                "tool": tool_name,
                "reason": reason,
                "status": "success",
                "result": result,
            })
        else:
            evidence.append({
                "tool": tool_name,
                "reason": reason,
                "status": "failed",
                "error": error,
            })

        current_assessment = reconcile_investigation_evidence(
            url=url,
            evidence=evidence,
            model_prediction=model_prediction,
            phishing_probability=phishing_probability,
        )
        sig = _assessment_signature(current_assessment)
        changed = previous_signature is not None and sig != previous_signature
        previous_signature = sig

        trace_stop = (
            "confirmed_threat_early_stop"
            if current_assessment.get("confirmed_threat")
            else None
        )
        decision_trace.append({
            "iteration": iterations_used,
            "selected_tool": tool_name,
            "planner_mode": "deterministic_initial",
            "reason": reason,
            "evidence_gap": f"Initial baseline evidence missing for {tool_name}.",
            "execution_status": status,
            "assessment_changed": changed,
            "stop_reason": trace_stop,
        })

        if current_assessment.get("confirmed_threat"):
            stop_reason = "confirmed_threat_early_stop"
            break

    # --------------------------------------------------
    # STEP 2: RUN EXISTING FROZEN URL ML MODEL
    # (Preserves original URL string; never normalized.)
    # --------------------------------------------------
    if len(evidence) < budget.max_evidence_records:
        try:
            model_result = predict_url(url)
            model_prediction = model_result.get("prediction")
            phishing_probability = model_result.get("phishing_probability")

            evidence.append({
                "tool": "url_ml_model",
                "status": "success",
                "result": {
                    "prediction": model_prediction,
                    "phishing_probability": phishing_probability,
                    "threshold": model_result.get("threshold"),
                },
            })
        except Exception:
            evidence.append({
                "tool": "url_ml_model",
                "status": "failed",
                "error": "URL ML model execution failed.",
            })

    current_assessment = reconcile_investigation_evidence(
        url=url,
        evidence=evidence,
        model_prediction=model_prediction,
        phishing_probability=phishing_probability,
    )
    previous_signature = _assessment_signature(current_assessment)

    # --------------------------------------------------
    # STEP 3: BOUNDED AUTONOMOUS INVESTIGATION LOOP
    # --------------------------------------------------
    if stop_reason != "confirmed_threat_early_stop":
        while True:
            summary = summarize_evidence_and_gaps(
                evidence=evidence,
                executed_tools=executed_tools,
                assessment=current_assessment,
            )

            planner_t0 = time.monotonic()
            decision, planner_mode = choose_next_action(
                summary=summary,
                executed_tools=executed_tools,
                registered_tools=registered_tools,
                deadline=tool_start_deadline,
                planner_timeout_seconds=budget.planner_timeout_seconds,
            )
            planner_duration_ms = round((time.monotonic() - planner_t0) * 1000, 2)
            if planner_mode == "llm_validated":
                overall_planner_mode = "llm_validated"
            elif (
                planner_mode == "deterministic_fallback"
                and overall_planner_mode != "llm_validated"
            ):
                overall_planner_mode = "deterministic_fallback"

            if decision.action == "finish":
                stop_reason = (
                    "confirmed_threat_early_stop"
                    if current_assessment.get("confirmed_threat")
                    else "all_relevant_checks_completed"
                )
                decision_trace.append({
                    "iteration": iterations_used + 1,
                    "selected_tool": None,
                    "planner_mode": planner_mode,
                    "planner_duration_ms": planner_duration_ms,
                    "reason": decision.reason,
                    "evidence_gap": decision.evidence_gap,
                    "execution_status": "finished",
                    "assessment_changed": False,
                    "stop_reason": stop_reason,
                })
                break

            # Budget guards apply only when additional tool work is requested.
            if iterations_used >= budget.max_iterations:
                budget_exhausted = True
                stop_reason = "max_iterations_reached"
                break
            if time.monotonic() >= tool_start_deadline:
                budget_exhausted = True
                stop_reason = "time_budget_exhausted"
                break
            if len(evidence) >= budget.max_evidence_records:
                budget_exhausted = True
                stop_reason = "evidence_budget_exhausted"
                break

            selected_tool = decision.tool_name
            if (
                not selected_tool
                or selected_tool not in registered_tools
                or selected_tool in executed_tools
            ):
                stop_reason = "safety_policy_blocked_tool"
                break

            remaining_requests = (
                budget.max_external_requests - external_requests_used
            )
            if selected_tool in EXTERNAL_TOOLS and remaining_requests <= 0:
                budget_exhausted = True
                stop_reason = "external_request_budget_exhausted"
                break

            iterations_used += 1
            planned_entries.append({
                "tool": selected_tool,
                "reason": decision.reason,
            })

            remaining_for_tool = tool_start_deadline - time.monotonic()
            min_required = MIN_TIME_FOR_TOOL_SECONDS.get(selected_tool, 0.25)
            if remaining_for_tool < min_required:
                budget_exhausted = True
                stop_reason = "time_budget_exhausted"
                decision_trace.append({
                    "iteration": iterations_used,
                    "selected_tool": selected_tool,
                    "planner_mode": planner_mode,
                    "planner_duration_ms": planner_duration_ms,
                    "reason": (
                        f"Insufficient remaining wall-clock budget ({remaining_for_tool:.2f}s) "
                        f"to safely start '{selected_tool}' (minimum {min_required:.2f}s)."
                    ),
                    "evidence_gap": decision.evidence_gap,
                    "execution_status": "skipped_budget",
                    "external_requests_used": 0,
                    "assessment_changed": False,
                    "stop_reason": stop_reason,
                })
                break

            effective_timeout = min(
                budget.per_tool_timeout_seconds,
                remaining_for_tool,
            )
            effective_tool_deadline = time.monotonic() + effective_timeout

            # Extract validated DNS IP addresses from earlier evidence if available.
            validated_dns_ips = None
            if selected_tool == "tls_investigator":
                for ev in evidence:
                    if (
                        isinstance(ev, dict)
                        and ev.get("tool") == "dns_investigator"
                        and ev.get("status") == "success"
                        and isinstance(ev.get("result"), dict)
                        and ev["result"].get("dns_resolved") is True
                    ):
                        ips = ev["result"].get("ip_addresses")
                        if isinstance(ips, list) and ips:
                            validated_dns_ips = ips
                        break

            tool_t0 = time.monotonic()
            status, result, error = _execute_tool_with_timeout(
                tool_name=selected_tool,
                url=url,
                db=db,
                timeout_seconds=effective_timeout,
                tool_deadline=effective_tool_deadline,
                remaining_requests=(
                    remaining_requests
                    if selected_tool in EXTERNAL_TOOLS
                    else None
                ),
                resolved_ips=validated_dns_ips,
            )
            tool_duration_ms = round((time.monotonic() - tool_t0) * 1000, 2)
            executed_tools.add(selected_tool)

            # Audit actual external requests consumed by this tool.
            requests_delta = _count_external_requests(
                selected_tool,
                status,
                result,
            )
            external_requests_used += requests_delta

            if status == "success":
                evidence.append({
                    "tool": selected_tool,
                    "reason": decision.reason,
                    "status": "success",
                    "result": result,
                })
            else:
                evidence.append({
                    "tool": selected_tool,
                    "reason": decision.reason,
                    "status": "failed",
                    "error": error,
                })

            current_assessment = reconcile_investigation_evidence(
                url=url,
                evidence=evidence,
                model_prediction=model_prediction,
                phishing_probability=phishing_probability,
            )
            new_sig = _assessment_signature(current_assessment)
            changed = new_sig != previous_signature
            previous_signature = new_sig

            trace_stop = (
                "confirmed_threat_early_stop"
                if current_assessment.get("confirmed_threat")
                else None
            )
            decision_trace.append({
                "iteration": iterations_used,
                "selected_tool": selected_tool,
                "planner_mode": planner_mode,
                "planner_duration_ms": planner_duration_ms,
                "tool_duration_ms": tool_duration_ms,
                "reason": decision.reason,
                "evidence_gap": decision.evidence_gap,
                "execution_status": status,
                "external_requests_used": requests_delta,
                "assessment_changed": changed,
                "stop_reason": trace_stop,
            })

            if current_assessment.get("confirmed_threat"):
                stop_reason = "confirmed_threat_early_stop"
                break

    # --------------------------------------------------
    # STEP 4: FINAL RECONCILIATION & REPORT
    # --------------------------------------------------
    final_assessment = reconcile_investigation_evidence(
        url=url,
        evidence=evidence,
        model_prediction=model_prediction,
        phishing_probability=phishing_probability,
        budget_exhausted=budget_exhausted,
    )

    tool_evidence = [
        item for item in evidence
        if item.get("tool") != "url_ml_model"
    ]
    successful_tools = sum(
        1 for item in tool_evidence if item.get("status") == "success"
    )
    failed_tools = len(tool_evidence) - successful_tools

    duration_ms = round((time.monotonic() - start_time) * 1000, 2)

    if budget_exhausted:
        investigation_status = "budget_exhausted"
    elif stop_reason == "confirmed_threat_early_stop":
        investigation_status = "stopped_early"
    elif failed_tools > 0:
        investigation_status = "completed_with_limitations"
    else:
        investigation_status = "completed"

    return {
        "url": url,
        "investigation_status": investigation_status,
        "stop_reason": stop_reason,
        "planner_mode": overall_planner_mode,
        "duration_ms": duration_ms,
        "plan": {
            "url": url,
            "plan": planned_entries,
            "planned_tool_count": len(planned_entries),
            "status": "executed_dynamically",
        },
        "execution_summary": {
            "planned_tool_count": len(planned_entries),
            "successful_tool_count": successful_tools,
            "failed_tool_count": failed_tools,
            "total_evidence_count": len(evidence),
            "iterations_used": iterations_used,
            "external_requests_used": external_requests_used,
        },
        "budget_summary": {
            "max_iterations": budget.max_iterations,
            "iterations_used": iterations_used,
            "max_wall_clock_seconds": budget.max_wall_clock_seconds,
            "max_external_requests": budget.max_external_requests,
            "external_requests_used": external_requests_used,
            "max_evidence_records": budget.max_evidence_records,
            "evidence_records_used": len(evidence),
            "budget_exhausted": budget_exhausted,
        },
        "decision_trace": decision_trace,
        "model_analysis": model_result,
        "evidence": evidence,
        "assessment": final_assessment,
        "limitations": final_assessment["limitations"],
    }
