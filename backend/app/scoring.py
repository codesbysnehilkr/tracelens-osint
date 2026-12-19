from __future__ import annotations

import re
from typing import Tuple

from .models import (
    Finding,
    FindingCategory,
    FindingStatus,
    IdentifierType,
    ModuleResult,
    RemediationItem,
    ScoreBreakdownItem,
)

SENSITIVE_DATA_TERMS = {
    "password": ("Passwords", 12),
    "passwords": ("Passwords", 12),
    "password hash": ("Password hashes", 8),
    "hashed": ("Password hashes", 8),
    "credit card": ("Payment cards", 15),
    "card": ("Payment cards", 12),
    "ssn": ("Government IDs / SSN", 18),
    "social security": ("Government IDs / SSN", 18),
    "passport": ("Government IDs", 16),
    "bank": ("Financial data", 14),
    "phone": ("Phone numbers", 5),
    "address": ("Physical addresses", 6),
    "ip": ("IP addresses", 3),
    "dob": ("Dates of birth", 6),
    "birth": ("Dates of birth", 6),
}


def _dedupe_breach_key(finding: Finding) -> str:
    raw = str(finding.evidence.get("breach_name") or finding.title).lower().strip()
    return re.sub(r"[^a-z0-9]+", "", raw)


def compute_score_and_remediation(
    target_type: IdentifierType,
    findings: list[Finding],
    module_results: list[ModuleResult],
) -> Tuple[int, str, list[ScoreBreakdownItem], list[RemediationItem], dict[str, int]]:
    breakdown: list[ScoreBreakdownItem] = []
    remediations: list[RemediationItem] = []
    score = 0

    breach_findings = [
        f for f in findings if f.category == FindingCategory.BREACH and f.status == FindingStatus.FOUND
    ]
    unique_breaches: dict[str, Finding] = {}
    for bf in breach_findings:
        key = _dedupe_breach_key(bf)
        if key not in unique_breaches:
            unique_breaches[key] = bf
        else:
            existing = unique_breaches[key]
            merged = sorted(set(existing.data_classes) | set(bf.data_classes))
            existing.data_classes = merged

    breach_count = len(unique_breaches)

    infostealer_findings = [
        f
        for f in findings
        if f.category == FindingCategory.INFOSTEALER and f.status == FindingStatus.FOUND
    ]
    infostealer_count = len(infostealer_findings)

    account_findings = [
        f
        for f in findings
        if f.category in (FindingCategory.ACCOUNT, FindingCategory.PROFILE, FindingCategory.IDENTITY)
        and f.status == FindingStatus.FOUND
    ]
    account_count = len(account_findings)

    # 1. Infostealer exposure (highest severity)
    if infostealer_count > 0:
        pts = min(40, 28 + (infostealer_count - 1) * 6)
        score += pts
        breakdown.append(
            ScoreBreakdownItem(
                label="Infostealer Malware Logs",
                points=pts,
                reason=f"Identifier appeared in {infostealer_count} infostealer exposure report(s).",
                severity="critical",
            )
        )
        remediations.append(
            RemediationItem(
                priority="critical",
                title="Scan devices for malware & rotate all saved credentials",
                detail=(
                    "Infostealer logs typically capture saved browser passwords, cookies, and active sessions. "
                    "Run a full offline malware scan, revoke active sessions across email/banking/cloud accounts, "
                    "and change passwords from a clean device."
                ),
            )
        )

    # 2. Data breaches
    if breach_count > 0:
        pts = min(35, breach_count * 7)
        score += pts
        breakdown.append(
            ScoreBreakdownItem(
                label="Known Data Breaches",
                points=pts,
                reason=f"Matched {breach_count} unique breach source(s) across free breach indexes.",
                severity="high" if breach_count >= 2 else "medium",
            )
        )

        # Exposed data class weighting
        matched_sensitive: dict[str, int] = {}
        all_classes = " ".join(
            dc.lower() for bf in unique_breaches.values() for dc in bf.data_classes
        )
        for needle, (label, weight) in SENSITIVE_DATA_TERMS.items():
            if needle in all_classes:
                matched_sensitive[label] = max(matched_sensitive.get(label, 0), weight)

        if matched_sensitive:
            sens_pts = min(22, sum(matched_sensitive.values()))
            score += sens_pts
            breakdown.append(
                ScoreBreakdownItem(
                    label="Sensitive Data Classes Exposed",
                    points=sens_pts,
                    reason="Exposed categories include: " + ", ".join(sorted(matched_sensitive.keys())),
                    severity="high" if sens_pts >= 10 else "medium",
                )
            )

        remediations.append(
            RemediationItem(
                priority="high",
                title="Change passwords on affected services & eliminate reuse",
                detail=(
                    f"Rotate passwords immediately for the {breach_count} identified breach source(s) "
                    "and any account sharing the same password. Use a password manager with unique passphrases."
                ),
            )
        )
        remediations.append(
            RemediationItem(
                priority="high",
                title="Enable phishing-resistant MFA / Passkeys",
                detail=(
                    "Turn on passkeys or authenticator-app 2FA (TOTP/FIDO2) on your primary email and "
                    "financial accounts so exposed passwords alone cannot grant access."
                ),
            )
        )

    # 3. Reputation signals
    rep_hits = [
        f
        for f in findings
        if f.category == FindingCategory.REPUTATION and f.status == FindingStatus.FOUND
    ]
    for rf in rep_hits:
        ev = rf.evidence
        if ev.get("suspicious") or ev.get("blacklisted"):
            pts = 12
            score += pts
            breakdown.append(
                ScoreBreakdownItem(
                    label="Reputation Risk Flag",
                    points=pts,
                    reason=rf.summary,
                    severity="high",
                )
            )
        elif ev.get("credentials_leaked") and breach_count == 0:
            pts = 14
            score += pts
            breakdown.append(
                ScoreBreakdownItem(
                    label="EmailRep Credential Leak Flag",
                    points=pts,
                    reason="Reputation service reports historical credential leakage.",
                    severity="high",
                )
            )

    # 4. Linked public profiles / accounts footprint
    if account_count > 0:
        pts = min(15, 2 + account_count * 2)
        score += pts
        breakdown.append(
            ScoreBreakdownItem(
                label="Public Account & Identity Footprint",
                points=pts,
                reason=f"{account_count} public profile, key, commit, or registration signal(s) discovered.",
                severity="low" if account_count <= 4 else "medium",
            )
        )
        if target_type == IdentifierType.EMAIL:
            remediations.append(
                RemediationItem(
                    priority="medium",
                    title="Audit linked services and third-party app access",
                    detail=(
                        "Review services where this email is publicly visible or registered, close unused accounts, "
                        "and check Google/Microsoft Security → Third-party connections to revoke stale OAuth grants."
                    ),
                    action_url="https://myaccount.google.com/permissions",
                )
            )

    # 5. Email domain security posture (missing SPF / DMARC / disposable)
    if target_type == IdentifierType.EMAIL:
        weak_dns = [
            f
            for f in findings
            if f.category == FindingCategory.DOMAIN
            and f.severity in ("medium", "high")
            and f.status == FindingStatus.FOUND
        ]
        if weak_dns:
            pts = min(10, len(weak_dns) * 4)
            score += pts
            breakdown.append(
                ScoreBreakdownItem(
                    label="Domain / Disposable Risk Signals",
                    points=pts,
                    reason="; ".join(f.title for f in weak_dns[:3]),
                    severity="medium",
                )
            )
            if any("disposable" in f.title.lower() for f in weak_dns):
                remediations.append(
                    RemediationItem(
                        priority="low",
                        title="Avoid disposable addresses for important accounts",
                        detail="Disposable inboxes lack recovery protection and can be accessed by others.",
                    )
                )
            if any("dmarc" in f.title.lower() or "spf" in f.title.lower() for f in weak_dns):
                remediations.append(
                    RemediationItem(
                        priority="medium",
                        title="Strengthen custom domain SPF & DMARC records",
                        detail=(
                            "If you administer this domain, publish an SPF record ending in '-all' and a "
                            "DMARC policy of 'quarantine' or 'reject' to reduce spoofing risk."
                        ),
                    )
                )

    # 6. Phone VoIP / invalid flags
    if target_type == IdentifierType.PHONE:
        voip_hits = [
            f
            for f in findings
            if f.category == FindingCategory.TELECOM
            and "voip" in str(f.evidence.get("line_type", "")).lower()
        ]
        if voip_hits:
            pts = 8
            score += pts
            breakdown.append(
                ScoreBreakdownItem(
                    label="VoIP Line Classification",
                    points=pts,
                    reason="Number classifies as VoIP, which carries higher spam/account-recovery restrictions.",
                    severity="low",
                )
            )
        remediations.append(
            RemediationItem(
                priority="medium",
                title="Protect against SIM-swap & UPI/banking SMS hijacking",
                detail=(
                    "Enable carrier lock/SIM-swap alerts with Airtel, Jio, Vi, or BSNL and move "
                    "critical 2FA codes away from SMS to an authenticator app or passkey. Never "
                    "share OTPs received unexpectedly."
                ),
            )
        )
        remediations.append(
            RemediationItem(
                priority="medium",
                title="Audit mobile numbers linked to your ID (India — Sanchar Saathi)",
                detail=(
                    "If this is an Indian (+91) number, use the Government of India's Sanchar Saathi "
                    "(TAFCOP) portal to verify all SIMs issued in your name and report spam/fraud via Chakshu. "
                    "For active cyber fraud, call 1930 or report at cybercrime.gov.in."
                ),
                action_url="https://sancharsaathi.gov.in/",
            )
        )
        remediations.append(
            RemediationItem(
                priority="low",
                title="Review manual breach & spam references",
                detail=(
                    "Because free automated phone-breach APIs are limited, spot-check the Pivot Links tab "
                    "for public mentions or Truecaller/spam reports if you suspect exposure."
                ),
            )
        )

    score = max(0, min(100, score))

    if score >= 75:
        risk_level = "Critical"
    elif score >= 50:
        risk_level = "High"
    elif score >= 25:
        risk_level = "Moderate"
    elif score > 0:
        risk_level = "Low"
    else:
        risk_level = "Minimal"

    # Baseline recommendation when nothing critical was found
    if not remediations:
        remediations.append(
            RemediationItem(
                priority="low",
                title="Maintain proactive hygiene",
                detail=(
                    "No high-confidence exposures were detected by the free modules that completed. "
                    "Still enable app-based 2FA/passkeys, use unique passwords, and verify any "
                    "rate-limited or unconfigured modules explicitly."
                ),
            )
        )

    priority_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    remediations.sort(key=lambda r: priority_order.get(r.priority, 4))

    # Warn if any module was rate-limited or errored so users know coverage wasn't 100%
    incomplete = [
        m.module_name
        for m in module_results
        if m.status in (FindingStatus.RATE_LIMITED, FindingStatus.ERROR)
    ]
    if incomplete:
        remediations.append(
            RemediationItem(
                priority="low",
                title="Re-run incomplete collectors later",
                detail=(
                    "The following sources were rate-limited or unreachable during this scan: "
                    + ", ".join(incomplete)
                    + ". Results from those sources are unknown, not confirmed clean."
                ),
            )
        )

    counts = {
        "breach_count": breach_count,
        "infostealer_count": infostealer_count,
        "account_count": account_count,
    }
    return score, risk_level, breakdown, remediations, counts
