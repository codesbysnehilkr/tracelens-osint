from __future__ import annotations

import re

from ..base import BaseCollector, CollectorContext
from ..cli_utils import resolve_binary, run_safe_exec
from ...models import (
    AuthTier,
    Confidence,
    FindingCategory,
    FindingStatus,
    IdentifierType,
    ModuleResult,
    NormalizedTarget,
)

DOMAIN_SAFE_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")

WHOIS_PATTERNS: dict[str, re.Pattern] = {
    "registrar": re.compile(r"^\s*(?:Registrar|Sponsoring Registrar):\s*(.+)$", re.I | re.M),
    "created": re.compile(r"^\s*(?:Creation Date|Created On|Created|Registration Time):\s*(.+)$", re.I | re.M),
    "updated": re.compile(r"^\s*(?:Updated Date|Last Updated On|Last Modified):\s*(.+)$", re.I | re.M),
    "expires": re.compile(r"^\s*(?:Registry Expiry Date|Registrar Registration Expiration Date|Expiration Date|Expiry Date):\s*(.+)$", re.I | re.M),
    "org": re.compile(r"^\s*(?:Registrant Organization|OrgName|Organisation):\s*(.+)$", re.I | re.M),
    "country": re.compile(r"^\s*(?:Registrant Country|Country):\s*(.+)$", re.I | re.M),
    "dnssec": re.compile(r"^\s*DNSSEC:\s*(.+)$", re.I | re.M),
}
NS_RE = re.compile(r"^\s*(?:Name Server|nserver):\s*(\S+)", re.I | re.M)


class WhoisCliCollector(BaseCollector):
    id = "email_whois_cli"
    name = "Domain WHOIS (Linux/macOS whois CLI)"
    description = "Runs the open-source system whois utility on custom email domains to fill gaps where RDAP lacks ccTLD coverage."
    category = FindingCategory.DOMAIN
    target_types = [IdentifierType.EMAIL]
    auth_tier = AuthTier.FREE_KEYLESS
    default_enabled = True

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        domain = target.details["domain"]
        if target.details.get("is_known_consumer_provider"):
            return self.make_result(
                status=FindingStatus.SKIPPED,
                summary=f"Skipped WHOIS for major consumer webmail domain ({domain}).",
            )

        if not DOMAIN_SAFE_RE.match(domain):
            return self.make_result(
                status=FindingStatus.ERROR,
                summary="Domain failed safety validation for WHOIS lookup.",
            )

        binary = resolve_binary("whois")
        if not binary:
            return self.make_result(
                status=FindingStatus.SKIPPED,
                summary="System 'whois' binary not installed on this host.",
            )

        # Query NIXI directly for Indian .in / .ac.in / .co.in / .edu.in / .gov.in domains
        whois_args = ["-h", "whois.nixiregistry.in", domain] if domain.endswith(".in") else [domain]
        res = await run_safe_exec(binary, whois_args, timeout_s=min(12.0, float(ctx.settings.module_timeout_seconds)))
        if res.timed_out:
            return self.make_result(
                status=FindingStatus.ERROR,
                summary=f"whois timed out querying {domain}.",
                error_message="timeout",
            )
        if not res.stdout.strip():
            return self.make_result(
                status=FindingStatus.ERROR,
                summary=f"whois returned no output for {domain}.",
                error_message=res.stderr[:160] or "empty output",
            )

        extracted: dict = {"domain": domain}
        for key, pattern in WHOIS_PATTERNS.items():
            m = pattern.search(res.stdout)
            if m:
                val = m.group(1).strip()
                if val and val.lower() not in ("redacted", "redacted for privacy", "data redacted"):
                    extracted[key] = val[:120]
        ns_list = sorted({m.group(1).strip(".").lower() for m in NS_RE.finditer(res.stdout)})[:6]
        if ns_list:
            extracted["name_servers"] = ns_list

        summary_bits = []
        if extracted.get("registrar"):
            summary_bits.append(f"Registrar: {extracted['registrar']}")
        if extracted.get("created"):
            summary_bits.append(f"Created: {extracted['created'][:10]}")
        if extracted.get("org"):
            summary_bits.append(f"Org: {extracted['org']}")
        if ns_list:
            summary_bits.append(f"NS: {len(ns_list)}")

        summary = " · ".join(summary_bits) if summary_bits else f"WHOIS response retrieved for {domain} (most registrant fields privacy-redacted)."
        return self.make_result(
            status=FindingStatus.INFO,
            summary=summary,
            findings=[
                self.make_finding(
                    status=FindingStatus.INFO,
                    confidence=Confidence.HIGH,
                    severity="info",
                    title=f"WHOIS Record: {domain}",
                    summary=summary,
                    evidence={**extracted, "tool": "system whois CLI"},
                )
            ],
            stats={"fields_extracted": len(extracted) - 1, "name_servers": len(ns_list)},
        )
