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


class VeriphoneCollector(BaseCollector):
    id = "phone_veriphone"
    name = "Veriphone Live Carrier Lookup"
    description = "Optional free-tier API key for live phone validity, current carrier, and line-type verification."
    category = FindingCategory.TELECOM
    target_types = [IdentifierType.PHONE]
    auth_tier = AuthTier.FREE_TIER_KEY
    default_enabled = True
    env_key = "VERIPHONE_API_KEY"

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        api_key = ctx.settings.get_key_value(self.env_key)
        if not api_key:
            return self.make_result(
                status=FindingStatus.NEEDS_API_KEY,
                summary="Optional free VERIPHONE_API_KEY not configured.",
            )

        resp = await ctx.client.get(
            "https://api.veriphone.io/v2/verify",
            params={"phone": target.normalized, "key": api_key},
        )
        if resp.status_code == 429:
            return self.make_result(
                status=FindingStatus.RATE_LIMITED,
                summary="Veriphone free-tier quota or rate limit reached.",
            )
        if resp.status_code in (401, 403):
            return self.make_result(
                status=FindingStatus.ERROR,
                summary="Veriphone rejected the configured API key.",
                error_message=f"HTTP {resp.status_code}",
            )
        if resp.status_code != 200:
            return self.make_result(
                status=FindingStatus.ERROR,
                summary=f"Veriphone returned HTTP {resp.status_code}.",
                error_message=f"HTTP {resp.status_code}",
            )

        data = resp.json()
        valid = bool(data.get("phone_valid"))
        line_type = data.get("phone_type") or "unknown"
        curr_carrier = data.get("carrier") or "Unknown"
        region = data.get("phone_region") or data.get("country") or "Unknown"
        is_voip = "voip" in str(line_type).lower()

        return self.make_result(
            status=FindingStatus.FOUND if is_voip else FindingStatus.INFO,
            summary=f"Valid: {valid} · Carrier: {curr_carrier} · Type: {line_type}",
            findings=[
                self.make_finding(
                    status=FindingStatus.FOUND if is_voip else FindingStatus.INFO,
                    confidence=Confidence.HIGH,
                    severity="low" if is_voip else "info",
                    title=f"Live Carrier (Veriphone): {curr_carrier}",
                    summary=f"Live verification: valid={valid}, type={line_type}, region={region}.",
                    evidence={
                        "valid": valid,
                        "carrier": curr_carrier,
                        "line_type": line_type,
                        "region": region,
                        "country": data.get("country"),
                        "international": data.get("international_number"),
                        "source": "Veriphone",
                    },
                    source_url="https://veriphone.io/",
                )
            ],
            stats={"valid": valid, "carrier": curr_carrier, "line_type": line_type},
        )
