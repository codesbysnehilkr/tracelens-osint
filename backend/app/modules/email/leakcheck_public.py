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


class LeakCheckPublicCollector(BaseCollector):
    id = "email_leakcheck_public"
    name = "LeakCheck Public Breach API"
    description = "Free keyless breach index (1 req/sec) returning breach source names and exposed field categories only (no passwords)."
    category = FindingCategory.BREACH
    target_types = [IdentifierType.EMAIL]
    auth_tier = AuthTier.FREE_KEYLESS
    default_enabled = True

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        email = target.normalized
        url = f"https://leakcheck.io/api/public?check={quote(email, safe='')}"
        resp = await ctx.client.get(url)

        if resp.status_code == 429:
            return self.make_result(
                status=FindingStatus.RATE_LIMITED,
                summary="LeakCheck public API rate limit reached (1 req/sec). Retry in a few seconds.",
            )
        if resp.status_code == 404:
            return self.make_result(
                status=FindingStatus.NOT_FOUND,
                summary="No breaches reported by LeakCheck public index.",
                stats={"breach_count": 0},
            )
        if resp.status_code != 200:
            return self.make_result(
                status=FindingStatus.ERROR,
                summary=f"LeakCheck returned HTTP {resp.status_code}.",
                error_message=f"HTTP {resp.status_code}",
            )

        data = resp.json()
        if not data.get("success") or not data.get("found"):
            err_text = str(data.get("error") or "").lower()
            if "rate" in err_text or "limit" in err_text:
                return self.make_result(
                    status=FindingStatus.RATE_LIMITED,
                    summary="LeakCheck public API rate limit reached.",
                )
            return self.make_result(
                status=FindingStatus.NOT_FOUND,
                summary="No breaches reported by LeakCheck public index.",
                findings=[
                    self.make_finding(
                        status=FindingStatus.NOT_FOUND,
                        confidence=Confidence.HIGH,
                        severity="info",
                        title="No LeakCheck Public Breaches Found",
                        summary="Email did not match public breach records indexed by LeakCheck.",
                        source_url="https://leakcheck.io/",
                    )
                ],
                stats={"breach_count": 0},
            )

        fields = [str(f) for f in (data.get("fields") or [])]
        sources = data.get("sources") or []
        has_pw = any("password" in f.lower() for f in fields)

        findings = []
        if sources:
            for src in sources:
                name = str(src.get("name") or "Unknown Breach") if isinstance(src, dict) else str(src)
                date = str(src.get("date") or "Unknown date") if isinstance(src, dict) else "Unknown date"
                findings.append(
                    self.make_finding(
                        status=FindingStatus.FOUND,
                        confidence=Confidence.HIGH,
                        severity="high" if has_pw else "medium",
                        title=name,
                        summary=f"Indexed in LeakCheck breach source '{name}' ({date}).",
                        data_classes=fields,
                        evidence={
                            "breach_name": name,
                            "breach_date": date,
                            "source": "LeakCheck (Public)",
                            "total_hits_reported": data.get("found"),
                        },
                        source_url="https://leakcheck.io/",
                    )
                )
        else:
            findings.append(
                self.make_finding(
                    status=FindingStatus.FOUND,
                    confidence=Confidence.HIGH,
                    severity="high" if has_pw else "medium",
                    title=f"LeakCheck Match ({data.get('found')} record(s))",
                    summary=f"Found {data.get('found')} breach match(es) without named source metadata.",
                    data_classes=fields,
                    evidence={
                        "breach_name": "LeakCheck Unnamed Source",
                        "total_hits_reported": data.get("found"),
                        "source": "LeakCheck (Public)",
                    },
                    source_url="https://leakcheck.io/",
                )
            )

        return self.make_result(
            status=FindingStatus.FOUND,
            summary=f"Found {data.get('found')} match(es) across {len(findings)} source(s) via LeakCheck.",
            findings=findings,
            stats={"breach_count": len(findings), "found": data.get("found"), "fields": fields},
        )
