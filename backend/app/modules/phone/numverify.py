from __future__ import annotations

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


class NumverifyCollector(BaseCollector):
    id = "phone_numverify"
    name = "Numverify Live Validation"
    description = "Optional free-tier API key for live international carrier and line-type checks."
    category = FindingCategory.TELECOM
    target_types = [IdentifierType.PHONE]
    auth_tier = AuthTier.FREE_TIER_KEY
    default_enabled = True
    env_key = "NUMVERIFY_API_KEY"

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        api_key = ctx.settings.get_key_value(self.env_key)
        if not api_key:
            return self.make_result(
                status=FindingStatus.NEEDS_API_KEY,
                summary="Optional free NUMVERIFY_API_KEY not configured.",
            )

        digits = target.details.get("digits_only") or target.normalized.lstrip("+")
        resp = await ctx.client.get(
            "https://apilayer.net/api/validate",
            params={"access_key": api_key, "number": digits},
        )
        if resp.status_code == 429:
            return self.make_result(
                status=FindingStatus.RATE_LIMITED,
                summary="Numverify free-tier quota reached.",
            )
        if resp.status_code != 200:
            return self.make_result(
                status=FindingStatus.ERROR,
                summary=f"Numverify returned HTTP {resp.status_code}.",
                error_message=f"HTTP {resp.status_code}",
            )

        data = resp.json()
        if data.get("success") is False:
            err_info = (data.get("error") or {}).get("info") or "API returned an error."
            return self.make_result(
                status=FindingStatus.ERROR,
                summary=f"Numverify error: {err_info}",
                error_message=str(err_info)[:200],
            )

        valid = bool(data.get("valid"))
        curr_carrier = data.get("carrier") or "Unknown"
        line_type = data.get("line_type") or "unknown"
        location = data.get("location") or data.get("country_name") or "Unknown"
        is_voip = "voip" in str(line_type).lower()

        return self.make_result(
            status=FindingStatus.FOUND if is_voip else FindingStatus.INFO,
            summary=f"Valid: {valid} · Carrier: {curr_carrier} · Type: {line_type}",
            findings=[
                self.make_finding(
                    status=FindingStatus.FOUND if is_voip else FindingStatus.INFO,
                    confidence=Confidence.HIGH,
                    severity="low" if is_voip else "info",
                    title=f"Live Carrier (Numverify): {curr_carrier}",
                    summary=f"Valid={valid}, location={location}, line type={line_type}.",
                    evidence={
                        "valid": valid,
                        "carrier": curr_carrier,
                        "line_type": line_type,
                        "location": location,
                        "country": data.get("country_name"),
                        "source": "Numverify",
                    },
                    source_url="https://numverify.com/",
                )
            ],
            stats={"valid": valid, "carrier": curr_carrier, "line_type": line_type},
        )
