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


class AbstractPhoneCollector(BaseCollector):
    id = "phone_abstract"
    name = "Abstract Phone Validation"
    description = "Optional free-tier API key for live phone validity, carrier, location, and line type."
    category = FindingCategory.TELECOM
    target_types = [IdentifierType.PHONE]
    auth_tier = AuthTier.FREE_TIER_KEY
    default_enabled = True
    env_key = "ABSTRACT_PHONE_API_KEY"

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        api_key = ctx.settings.get_key_value(self.env_key)
        if not api_key:
            return self.make_result(
                status=FindingStatus.NEEDS_API_KEY,
                summary="Optional free ABSTRACT_PHONE_API_KEY not configured.",
            )

        resp = await ctx.client.get(
            "https://phonevalidation.abstractapi.com/v1/",
            params={"api_key": api_key, "phone": target.normalized},
        )
        if resp.status_code == 429:
            return self.make_result(
                status=FindingStatus.RATE_LIMITED,
                summary="Abstract API free-tier limit reached.",
            )
        if resp.status_code in (401, 403):
            return self.make_result(
                status=FindingStatus.ERROR,
                summary="Abstract API rejected the configured API key.",
                error_message=f"HTTP {resp.status_code}",
            )
        if resp.status_code != 200:
            return self.make_result(
                status=FindingStatus.ERROR,
                summary=f"Abstract API returned HTTP {resp.status_code}.",
                error_message=f"HTTP {resp.status_code}",
            )

        data = resp.json()
        valid = bool(data.get("valid"))
        curr_carrier = data.get("carrier") or "Unknown"
        line_type = data.get("type") or "unknown"
        location = data.get("location") or "Unknown"
        country = (data.get("country") or {}).get("name") or "Unknown"
        is_voip = "voip" in str(line_type).lower()

        return self.make_result(
            status=FindingStatus.FOUND if is_voip else FindingStatus.INFO,
            summary=f"Valid: {valid} · Carrier: {curr_carrier} · Type: {line_type}",
            findings=[
                self.make_finding(
                    status=FindingStatus.FOUND if is_voip else FindingStatus.INFO,
                    confidence=Confidence.HIGH,
                    severity="low" if is_voip else "info",
                    title=f"Live Carrier (Abstract): {curr_carrier}",
                    summary=f"Valid={valid}, location={location}, country={country}, line type={line_type}.",
                    evidence={
                        "valid": valid,
                        "carrier": curr_carrier,
                        "line_type": line_type,
                        "location": location,
                        "country": country,
                        "source": "Abstract API",
                    },
                    source_url="https://www.abstractapi.com/api/phone-validation-api",
                )
            ],
            stats={"valid": valid, "carrier": curr_carrier, "line_type": line_type},
        )
