def reconcile_investigation_evidence(
    url: str,
    evidence: list,
    model_prediction: str = None,
    phishing_probability: float = None,
    budget_exhausted: bool = False
) -> dict:
    """
    Reconcile investigation evidence into an explainable verdict.

    Evidence hierarchy:
    1. Verified exact threat-intelligence match: confirmed threat.
    2. Unverified exact or domain-level match: supporting evidence.
    3. ML prediction: probabilistic signal, not confirmation.
    4. URL structure: supporting evidence, not proof.
    5. DNS findings: supporting evidence, not proof.
    6. TLS findings: supporting/informational, not proof of trust.
    7. Domain registration (RDAP): age/expiration supporting signal only.
    8. External reputation APIs: supporting unverified signals, kept separate.
    """

    if not isinstance(url, str) or not url.strip():
        raise ValueError("A valid URL is required.")

    if not isinstance(evidence, list):
        raise ValueError("Evidence must be a list.")

    if phishing_probability is not None:
        if not isinstance(phishing_probability, (int, float)):
            raise ValueError("Phishing probability must be numeric.")

        if not 0 <= phishing_probability <= 1:
            raise ValueError("Phishing probability must be between 0 and 1.")

    reasons = []
    supporting_signals = []
    limitations = []

    confirmed_threat = False
    threat_intel_match = False

    # 1. Inspect investigation tool evidence
    for item in evidence:
        if not isinstance(item, dict):
            continue

        tool_name = item.get("tool")

        if item.get("status") != "success":
            limitations.append(
                f"{tool_name or 'Unknown tool'} could not complete."
            )
            continue

        result = item.get("result", {})

        if not isinstance(result, dict):
            continue

        # Verified exact threat-intelligence match
        if tool_name == "threat_intelligence_lookup":

            if result.get("confirmed_match") is True:
                confirmed_threat = True
                threat_intel_match = True

                reasons.append(
                    "A verified exact threat-intelligence match was found."
                )

            elif result.get("exact_match") is True:
                threat_intel_match = True

                supporting_signals.append(
                    "An exact threat-intelligence match exists, "
                    "but it is not verified."
                )

            elif result.get("domain_match_count", 0) > 0:
                supporting_signals.append(
                    "Threat indicators were found for this domain, "
                    "but no confirmed exact URL match was established."
                )

        # URL structure evidence
        elif tool_name == "url_structure_inspector":

            if result.get("uses_https") is False:
                supporting_signals.append(
                    "The URL does not use HTTPS."
                )

            if result.get("contains_credentials") is True:
                supporting_signals.append(
                    "The URL contains embedded credentials."
                )

            if result.get("is_ip_address") is True:
                supporting_signals.append(
                    "The URL uses an IP address instead of a domain name."
                )

            if result.get("is_public_ip") is False:
                supporting_signals.append(
                    "The URL contains a non-public IP address."
                )

        # DNS investigation evidence
        elif tool_name == "dns_investigator":

            ip_addresses = result.get("ip_addresses", [])

            non_public_addresses = []

            if isinstance(ip_addresses, list):
                for ip_info in ip_addresses:

                    if not isinstance(ip_info, dict):
                        continue

                    if ip_info.get("is_global") is False:
                        non_public_addresses.append(
                            ip_info.get("address", "Unknown IP")
                        )

            if result.get("non_public_ip_count", 0) > 0 or non_public_addresses:
                supporting_signals.append(
                    "DNS resolution returned one or more non-public "
                    "IP addresses. This requires further investigation."
                )

                if non_public_addresses:
                    reasons.append(
                        "Non-public DNS addresses detected: "
                        + ", ".join(non_public_addresses)
                    )

            elif result.get("public_ip_count", 0) > 0:
                reasons.append(
                    "DNS resolved to public IP address(es). "
                    "This is informational and does not establish trust."
                )

            elif result.get("dns_resolved") is False:
                limitations.append(
                    "DNS did not return usable A or AAAA records."
                )

        # TLS certificate evidence
        elif tool_name == "tls_investigator":

            tls_status = result.get("status")

            if tls_status == "success":

                if (
                    result.get("certificate_valid") is False
                    or result.get("hostname_verified") is False
                    or result.get("chain_verified") is False
                ):
                    supporting_signals.append(
                        "TLS certificate validation failed or "
                        "hostname identity could not be verified."
                    )

                else:
                    reasons.append(
                        "The HTTPS certificate chain and hostname "
                        "were successfully verified."
                    )

            elif tls_status == "blocked":
                limitations.append(
                    "TLS investigation was blocked by security restrictions."
                )

            elif tls_status == "skipped":
                limitations.append(
                    "TLS investigation was skipped because HTTPS was not used."
                )

            else:
                limitations.append(
                    "TLS certificate investigation could not be completed."
                )

        # Domain registration intelligence (RDAP) evidence
        elif tool_name == "domain_intelligence":

            rdap_status = result.get("status")

            if rdap_status == "success":
                age_days = result.get("age_days")
                threshold_days = result.get("new_domain_threshold_days", 30)

                if result.get("is_newly_registered") is True:
                    supporting_signals.append(
                        f"The registrable domain appears newly registered "
                        f"({age_days} day(s) old; threshold: {threshold_days} days). "
                        f"Domain age alone does not confirm malicious intent."
                    )
                elif isinstance(age_days, int):
                    reasons.append(
                        f"The registrable domain has been registered for "
                        f"{age_days} day(s). This is informational and not proof of safety."
                    )

                if result.get("is_expired") is True:
                    supporting_signals.append(
                        "RDAP metadata indicates the domain is expired or in a "
                        "deletion/redemption period."
                    )

                if "registration_date" in result.get("missing_fields", []):
                    limitations.append(
                        "RDAP response did not include a domain creation date."
                    )

                redacted_fields = result.get("redacted_fields", [])
                if redacted_fields:
                    limitations.append(
                        "Some RDAP registration fields are redacted for privacy: "
                        + ", ".join(redacted_fields) + "."
                    )

            elif rdap_status == "skipped":
                limitations.append(
                    "Domain registration lookup was skipped (IP literal or non-registrable host)."
                )

            elif rdap_status == "not_found":
                limitations.append(
                    "Domain was not found in the authoritative RDAP registry."
                )

            elif rdap_status == "rate_limited":
                limitations.append(
                    "RDAP lookup was rate limited; outage is not evidence of risk."
                )

            elif rdap_status == "timeout":
                limitations.append(
                    "RDAP lookup timed out; timeout is not evidence of risk."
                )

            else:
                limitations.append(
                    "RDAP domain registration intelligence was unavailable."
                )

        # Optional external reputation enrichment evidence
        elif tool_name == "reputation_enrichment":

            rep_status = result.get("status")

            if rep_status == "success":
                sources = result.get("sources", [])
                flagged_sources = []
                clean_sources = []

                for src in sources:
                    if not isinstance(src, dict):
                        continue
                    src_name = src.get("source", "unknown_source")
                    if src.get("status") != "success":
                        limitations.append(
                            f"Reputation source '{src_name}' was unavailable ({src.get('status')})."
                        )
                        continue
                    if src.get("verdict_signal") == "flagged":
                        flagged_sources.append(src_name)
                        supporting_signals.append(
                            f"Unverified third-party reputation source '{src_name}' "
                            f"flagged this indicator. {src.get('summary', '')}".strip()
                        )
                    else:
                        clean_sources.append(src_name)
                        reasons.append(
                            f"Reputation source '{src_name}' reported no flags. "
                            "Absence of flags does not prove safety."
                        )

                if flagged_sources and clean_sources:
                    reasons.append(
                        "Conflicting third-party reputation results: flagged by "
                        + ", ".join(flagged_sources)
                        + " and not flagged by "
                        + ", ".join(clean_sources)
                        + "."
                    )

            elif rep_status == "deferred":
                limitations.append(
                    "Live third-party reputation APIs are deferred (no external API keys configured); "
                    "local threat-intelligence feeds remain active."
                )

            elif rep_status == "rate_limited":
                limitations.append(
                    "External reputation enrichment was rate limited."
                )

            else:
                limitations.append(
                    "External reputation enrichment was unavailable."
                )

    # 2. Evaluate the existing ML model signal
    if model_prediction == "phishing":
        supporting_signals.append(
            "The URL detection model classified this URL as phishing."
        )

    elif model_prediction == "legitimate":
        reasons.append(
            "The URL detection model classified this URL as legitimate."
        )

    if phishing_probability is not None:
        reasons.append(
            f"The model's phishing probability is "
            f"{phishing_probability:.4f}."
        )

    # Explain conflicting ML vs threat-intelligence signals explicitly
    if confirmed_threat and model_prediction == "legitimate":
        reasons.append(
            "Conflict explained: the ML model predicted legitimate, but a verified "
            "exact threat-intelligence match takes priority."
        )

    # 3. Reconcile all available evidence
    if confirmed_threat:
        verdict = "confirmed_malicious"
        risk_level = "high"

        reasons.append(
            "The verified exact threat-intelligence match takes priority "
            "over conflicting model predictions."
        )

    elif threat_intel_match:
        verdict = "suspicious"
        risk_level = "moderate"

        reasons.append(
            "An unverified exact threat-intelligence match requires review."
        )

    elif model_prediction == "phishing":
        verdict = "suspicious"
        risk_level = "moderate"

        reasons.append(
            "The ML model detected phishing indicators, "
            "but no verified exact threat-intelligence match was found."
        )

    elif supporting_signals:
        verdict = "needs_review"
        risk_level = "moderate"

        reasons.append(
            "Supporting security signals were found. "
            "Further investigation is recommended."
        )

    elif budget_exhausted:
        verdict = "inconclusive"
        risk_level = "unknown"

        reasons.append(
            "Investigation stopped early due to budget limits before all relevant "
            "checks could complete. Result is reported as inconclusive."
        )
        limitations.append(
            "Investigation budget was exhausted; this result is not a low-risk assessment."
        )

    elif model_prediction == "legitimate":
        verdict = "no_known_threat_detected"
        risk_level = "low"

    else:
        verdict = "inconclusive"
        risk_level = "unknown"

        reasons.append(
            "There is insufficient evidence to determine the URL's risk."
        )

    # 4. Limitations
    limitations.append(
        "No threat-intelligence match does not guarantee that a URL is safe."
    )

    limitations.append(
        "HTTPS does not establish that a website is trustworthy."
    )

    limitations.append(
        "The ML probability is a model estimate, not a verified probability "
        "that the website is malicious."
    )

    limitations.append(
        "DNS resolution alone cannot establish whether a website is safe."
    )

    return {
        "url": url,
        "verdict": verdict,
        "risk_level": risk_level,
        "confirmed_threat": confirmed_threat,
        "reasons": reasons,
        "supporting_signals": supporting_signals,
        "limitations": limitations,
        "evidence_count": len(evidence)
    }
