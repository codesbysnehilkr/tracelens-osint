from __future__ import annotations

from urllib.parse import quote

from ..base import BaseCollector, CollectorContext
from ...models import (
    AuthTier,
    Confidence,
    FindingCategory,
    FindingStatus,
    IdentifierType,
    ModuleResult,
    NormalizedTarget,
)


class HudsonRockCollector(BaseCollector):
    id = "email_hudsonrock"
    name = "Hudson Rock Infostealer Logs"
    description = "Free keyless Cavalier OSINT check for infostealer malware exposure metadata (passwords/secrets strictly omitted)."
    category = FindingCategory.INFOSTEALER
    target_types = [IdentifierType.EMAIL]
    auth_tier = AuthTier.FREE_KEYLESS
    default_enabled = True

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        email = target.normalized
        url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={quote(email, safe='')}"
        resp = await ctx.client.get(url)

        if resp.status_code == 429:
            return self.make_result(
                status=FindingStatus.RATE_LIMITED,
                summary="Hudson Rock free OSINT endpoint rate-limited. Retry later.",
            )
        if resp.status_code == 400:
            msg = (resp.text or "").strip()[:180]
            if "reserved domain" in msg.lower():
                return self.make_result(
                    status=FindingStatus.SKIPPED,
                    summary="Hudson Rock skips RFC-reserved test domains (e.g., example.com). Test with a real domain you own.",
                )
            return self.make_result(
                status=FindingStatus.ERROR,
                summary=f"Hudson Rock rejected query: {msg or 'HTTP 400'}.",
                error_message=msg or "HTTP 400",
            )
        if resp.status_code != 200:
            return self.make_result(
                status=FindingStatus.ERROR,
                summary=f"Hudson Rock returned HTTP {resp.status_code}.",
                error_message=f"HTTP {resp.status_code}",
            )

        data = resp.json()
        stealers = data.get("stealers") or []
        if not stealers:
            return self.make_result(
                status=FindingStatus.NOT_FOUND,
                summary="No infostealer infections associated with this email.",
                findings=[
                    self.make_finding(
                        status=FindingStatus.NOT_FOUND,
                        confidence=Confidence.HIGH,
                        severity="info",
                        title="No Infostealer Logs Found",
                        summary="Email was not found in Hudson Rock's indexed infostealer logs.",
                        source_url="https://www.hudsonrock.com/",
                    )
                ],
                stats={"stealer_count": 0},
            )

        findings = []
        for idx, item in enumerate(stealers, start=1):
            if not isinstance(item, dict):
                continue
            # Strictly omit any passwords/top_passwords/login secrets
            date_comp = item.get("date_compromised") or "Unknown date"
            family = item.get("stealer_family") or "Unknown stealer family"
            os_name = item.get("operating_system") or "Unknown OS"
            corp_count = item.get("total_corporate_services")
            user_count = item.get("total_user_services")
            av_list = item.get("antiviruses") or []

            safe_evidence = {
                "date_compromised": date_comp,
                "stealer_family": family,
                "operating_system": os_name,
                "total_corporate_services": corp_count,
                "total_user_services": user_count,
                "antiviruses_detected": av_list[:5] if isinstance(av_list, list) else [],
                "credentials_redacted": True,
                "source": "Hudson Rock Cavalier",
            }
            findings.append(
                self.make_finding(
                    status=FindingStatus.FOUND,
                    confidence=Confidence.HIGH,
                    severity="critical",
                    title=f"Infostealer Exposure #{idx} ({family})",
                    summary=(
                        f"Email appeared in an infostealer log compromised on {date_comp} "
                        f"({os_name}). Credential values are intentionally excluded."
                    ),
                    evidence=safe_evidence,
                    data_classes=["Session/Saved Credential Logs (Redacted)"],
                    source_url="https://www.hudsonrock.com/",
                )
            )

        return self.make_result(
            status=FindingStatus.FOUND,
            summary=f"ALERT: Matched {len(findings)} infostealer exposure report(s).",
            findings=findings,
            stats={"stealer_count": len(findings)},
        )
