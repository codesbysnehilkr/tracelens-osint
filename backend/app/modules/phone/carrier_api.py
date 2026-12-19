"""Data-driven live phone carrier collector factory (replaces 3 duplicate modules cleanly)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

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


@dataclass(frozen=True)
class CarrierProviderSpec:
    id: str
    name: str
    description: str
    env_key: str
    source_label: str
    source_url: str
    endpoint: str
    build_params: Callable[[NormalizedTarget, str], dict[str, str]]
    parse: Callable[[dict[str, Any]], dict[str, Any]]


class CarrierApiCollector(BaseCollector):
    category = FindingCategory.TELECOM
    target_types = [IdentifierType.PHONE]
    auth_tier = AuthTier.FREE_TIER_KEY
    default_enabled = True

    def __init__(self, spec: CarrierProviderSpec) -> None:
        self.spec = spec
        self.id = spec.id
        self.name = spec.name
        self.description = spec.description
        self.env_key = spec.env_key

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        api_key = ctx.settings.get_key_value(self.env_key)
        if not api_key:
            return self.make_result(
                status=FindingStatus.NEEDS_API_KEY,
                summary=f"Optional free {self.env_key} not configured.",
            )

        resp = await ctx.client.get(
            self.spec.endpoint,
            params=self.spec.build_params(target, api_key),
        )
        if resp.status_code == 429:
            return self.make_result(
                status=FindingStatus.RATE_LIMITED,
                summary=f"{self.spec.source_label} free-tier quota or rate limit reached.",
            )
        if resp.status_code in (401, 403):
            return self.make_result(
                status=FindingStatus.ERROR,
                summary=f"{self.spec.source_label} rejected the configured API key.",
                error_message=f"HTTP {resp.status_code}",
            )
        if resp.status_code != 200:
            return self.make_result(
                status=FindingStatus.ERROR,
                summary=f"{self.spec.source_label} returned HTTP {resp.status_code}.",
                error_message=f"HTTP {resp.status_code}",
            )

        parsed = self.spec.parse(resp.json())
        if parsed.get("error"):
            return self.make_result(
                status=FindingStatus.ERROR,
                summary=f"{self.spec.source_label} error: {parsed['error']}",
                error_message=str(parsed["error"])[:200],
            )

        valid = bool(parsed.get("valid"))
        curr_carrier = parsed.get("carrier") or "Unknown"
        line_type = parsed.get("line_type") or "unknown"
        location = parsed.get("location") or "Unknown"
        is_voip = "voip" in str(line_type).lower()

        return self.make_result(
            status=FindingStatus.FOUND if is_voip else FindingStatus.INFO,
            summary=f"Valid: {valid} · Carrier: {curr_carrier} · Type: {line_type}",
            findings=[
                self.make_finding(
                    status=FindingStatus.FOUND if is_voip else FindingStatus.INFO,
                    confidence=Confidence.HIGH,
                    severity="low" if is_voip else "info",
                    title=f"Live Carrier ({self.spec.source_label}): {curr_carrier}",
                    summary=f"Valid={valid}, location={location}, line type={line_type}.",
                    evidence={
                        "valid": valid,
                        "carrier": curr_carrier,
                        "line_type": line_type,
                        "location": location,
                        "country": parsed.get("country"),
                        "source": self.spec.source_label,
                    },
                    source_url=self.spec.source_url,
                )
            ],
            stats={"valid": valid, "carrier": curr_carrier, "line_type": line_type},
        )


def build_carrier_collectors() -> list[CarrierApiCollector]:
    specs = [
        CarrierProviderSpec(
            id="phone_veriphone",
            name="Veriphone Live Carrier Lookup",
            description="Optional free-tier API key for live phone validity, current carrier, and line-type verification.",
            env_key="VERIPHONE_API_KEY",
            source_label="Veriphone",
            source_url="https://veriphone.io/",
            endpoint="https://api.veriphone.io/v2/verify",
            build_params=lambda t, k: {"phone": t.normalized, "key": k},
            parse=lambda d: {
                "valid": d.get("phone_valid"),
                "carrier": d.get("carrier"),
                "line_type": d.get("phone_type"),
                "location": d.get("phone_region") or d.get("country"),
                "country": d.get("country"),
            },
        ),
        CarrierProviderSpec(
            id="phone_abstract",
            name="Abstract Phone Validation",
            description="Optional free-tier API key for live phone validity, carrier, location, and line type.",
            env_key="ABSTRACT_PHONE_API_KEY",
            source_label="Abstract API",
            source_url="https://www.abstractapi.com/api/phone-validation-api",
            endpoint="https://phonevalidation.abstractapi.com/v1/",
            build_params=lambda t, k: {"api_key": k, "phone": t.normalized},
            parse=lambda d: {
                "valid": d.get("valid"),
                "carrier": d.get("carrier"),
                "line_type": d.get("type"),
                "location": d.get("location"),
                "country": (d.get("country") or {}).get("name"),
            },
        ),
        CarrierProviderSpec(
            id="phone_numverify",
            name="Numverify Live Validation",
            description="Optional free-tier API key for live international carrier and line-type checks.",
            env_key="NUMVERIFY_API_KEY",
            source_label="Numverify",
            source_url="https://numverify.com/",
            endpoint="https://apilayer.net/api/validate",
            build_params=lambda t, k: {
                "access_key": k,
                "number": t.details.get("digits_only") or t.normalized.lstrip("+"),
            },
            parse=lambda d: (
                {"error": (d.get("error") or {}).get("info") or "API error"}
                if d.get("success") is False
                else {
                    "valid": d.get("valid"),
                    "carrier": d.get("carrier"),
                    "line_type": d.get("line_type"),
                    "location": d.get("location") or d.get("country_name"),
                    "country": d.get("country_name"),
                }
            ),
        ),
    ]
    return [CarrierApiCollector(s) for s in specs]
