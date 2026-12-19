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


class XposedOrNotCollector(BaseCollector):
    id = "email_xposedornot"
    name = "XposedOrNot Breach Index"
    description = "Free keyless data-breach lookup returning matched breach names, dates, industries, and exposed data classes."
    category = FindingCategory.BREACH
    target_types = [IdentifierType.EMAIL]
    auth_tier = AuthTier.FREE_KEYLESS
    default_enabled = True

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        email = target.normalized
        check_url = f"https://api.xposedornot.com/v1/check-email/{quote(email, safe='')}"
        resp = await ctx.client.get(check_url)

        if resp.status_code == 429:
            return self.make_result(
                status=FindingStatus.RATE_LIMITED,
                summary="XposedOrNot free API rate limit reached. Try again shortly.",
            )
        if resp.status_code == 404:
            return self.make_result(
                status=FindingStatus.NOT_FOUND,
                summary="No breaches reported by XposedOrNot.",
                findings=[
                    self.make_finding(
                        status=FindingStatus.NOT_FOUND,
                        confidence=Confidence.HIGH,
                        severity="info",
                        title="No XposedOrNot Breaches Found",
                        summary="Email was not present in XposedOrNot's indexed breaches.",
                        source_url="https://xposedornot.com/",
                    )
                ],
                stats={"breach_count": 0},
            )
        if resp.status_code != 200:
            return self.make_result(
                status=FindingStatus.ERROR,
                summary=f"XposedOrNot returned HTTP {resp.status_code}.",
                error_message=f"HTTP {resp.status_code}",
            )

        data = resp.json()
        if data.get("Error") or not data.get("breaches"):
            return self.make_result(
                status=FindingStatus.NOT_FOUND,
                summary="No breaches reported by XposedOrNot.",
                findings=[
                    self.make_finding(
                        status=FindingStatus.NOT_FOUND,
                        confidence=Confidence.HIGH,
                        severity="info",
                        title="No XposedOrNot Breaches Found",
                        summary="Email was not present in XposedOrNot's indexed breaches.",
                        source_url="https://xposedornot.com/",
                    )
                ],
                stats={"breach_count": 0},
            )

        raw_breaches = data.get("breaches") or []
        names: list[str] = []
        if raw_breaches and isinstance(raw_breaches[0], list):
            names = [str(b) for b in raw_breaches[0]]
        else:
            names = [str(b) for b in raw_breaches if isinstance(b, str)]

        # Fetch enriched breach analytics metadata (free keyless)
        details_by_name: dict[str, dict] = {}
        try:
            analytics_url = f"https://api.xposedornot.com/v1/breach-analytics?email={quote(email, safe='')}"
            a_resp = await ctx.client.get(analytics_url, timeout=10.0)
            if a_resp.status_code == 200:
                a_data = a_resp.json()
                exposed = (a_data.get("ExposedBreaches") or {}).get("breaches_details") or []
                for item in exposed:
                    if isinstance(item, dict) and item.get("breach"):
                        details_by_name[str(item["breach"]).lower()] = item
        except Exception:
            pass

        findings = []
        for name in names:
            meta = details_by_name.get(name.lower(), {})
            xposed_data_raw = meta.get("xposed_data") or ""
            if isinstance(xposed_data_raw, str):
                data_classes = [x.strip() for x in xposed_data_raw.split(";") if x.strip()]
            elif isinstance(xposed_data_raw, list):
                data_classes = [str(x).strip() for x in xposed_data_raw if str(x).strip()]
            else:
                data_classes = []

            has_pw = any("password" in dc.lower() for dc in data_classes)
            pw_risk = str(meta.get("password_risk") or "").lower()
            severity = "critical" if (has_pw and pw_risk in ("plaintext", "easytocrack")) else ("high" if has_pw else "medium")

            date_str = str(meta.get("xposed_date") or "Unknown date")
            industry = meta.get("industry")
            records = meta.get("xposed_records")
            summary = meta.get("details") or f"Email appeared in the {name} breach ({date_str})."
            if len(summary) > 320:
                summary = summary[:317] + "..."

            findings.append(
                self.make_finding(
                    status=FindingStatus.FOUND,
                    confidence=Confidence.HIGH,
                    severity=severity,
                    title=name,
                    summary=summary,
                    data_classes=data_classes,
                    evidence={
                        "breach_name": name,
                        "breach_date": date_str,
                        "domain": meta.get("domain"),
                        "industry": industry,
                        "exposed_records": records,
                        "password_risk": meta.get("password_risk"),
                        "verified": meta.get("verified"),
                        "source": "XposedOrNot",
                    },
                    source_url="https://xposedornot.com/",
                )
            )

        return self.make_result(
            status=FindingStatus.FOUND,
            summary=f"Found in {len(findings)} breach(es) via XposedOrNot.",
            findings=findings,
            stats={"breach_count": len(findings)},
        )
