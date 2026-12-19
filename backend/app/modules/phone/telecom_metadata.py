from __future__ import annotations

import phonenumbers
from phonenumbers import NumberParseException, PhoneNumberType, carrier, geocoder, timezone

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

LINE_TYPE_LABELS = {
    PhoneNumberType.FIXED_LINE: "Fixed Line (Landline)",
    PhoneNumberType.MOBILE: "Mobile",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed Line or Mobile",
    PhoneNumberType.TOLL_FREE: "Toll-Free",
    PhoneNumberType.PREMIUM_RATE: "Premium Rate",
    PhoneNumberType.SHARED_COST: "Shared Cost",
    PhoneNumberType.VOIP: "VoIP",
    PhoneNumberType.PERSONAL_NUMBER: "Personal Number",
    PhoneNumberType.PAGER: "Pager",
    PhoneNumberType.UAN: "UAN",
    PhoneNumberType.VOICEMAIL: "Voicemail",
    PhoneNumberType.UNKNOWN: "Unknown",
}


class TelecomMetadataCollector(BaseCollector):
    id = "phone_telecom_metadata"
    name = "Offline Telecom & Numbering Plan (libphonenumber)"
    description = "Parses E.164/national formats, validity, country/region, original carrier, line type, and timezones offline."
    category = FindingCategory.TELECOM
    target_types = [IdentifierType.PHONE]
    auth_tier = AuthTier.OFFLINE
    default_enabled = True

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        e164 = target.normalized
        try:
            parsed = phonenumbers.parse(e164, None)
        except NumberParseException as exc:
            return self.make_result(
                status=FindingStatus.ERROR,
                summary=f"Could not parse normalized number: {exc}",
                error_message=str(exc),
            )

        is_valid = phonenumbers.is_valid_number(parsed)
        is_possible = phonenumbers.is_possible_number(parsed)
        region_code = phonenumbers.region_code_for_number(parsed) or "Unknown"
        location = geocoder.description_for_number(parsed, "en") or "Not specified"
        orig_carrier = carrier.name_for_number(parsed, "en") or "Unknown / Not in static plan"
        num_type = phonenumbers.number_type(parsed)
        line_type = LINE_TYPE_LABELS.get(num_type, "Unknown")
        tz_raw = list(timezone.time_zones_for_number(parsed))
        tz_list = [
            "Asia/Kolkata (IST, UTC+5:30)" if t == "Asia/Calcutta" else t
            for t in tz_raw
        ]

        # Annotate Indian operator mergers & MNP context
        mnp_note = (
            "Static numbering plans reflect original carrier allocation only. "
            "Enable an optional free-tier live carrier API in Settings to detect ported lines."
        )
        if region_code == "IN":
            low_carrier = orig_carrier.lower()
            if low_carrier in ("vodafone", "idea"):
                orig_carrier = f"Vi (Vodafone Idea — legacy {orig_carrier} prefix)"
            elif "reliance jio" in low_carrier or low_carrier == "jio":
                orig_carrier = "Reliance Jio"
            elif "airtel" in low_carrier:
                orig_carrier = "Bharti Airtel"
            elif "bsnl" in low_carrier:
                orig_carrier = f"BSNL ({orig_carrier})"
            mnp_note = (
                "India supports nationwide Mobile Number Portability (MNP). The operator shown "
                "reflects the original DoT prefix allocation only — the subscriber may have ported "
                "to Jio, Airtel, Vi, or BSNL."
            )

        # Flag VoIP or invalid as mild signal
        is_voip = num_type == PhoneNumberType.VOIP
        severity = "low" if (is_voip or not is_valid) else "info"

        evidence = {
            "e164": e164,
            "international": target.details.get("international"),
            "national": target.details.get("national"),
            "rfc3966": target.details.get("rfc3966"),
            "country_code": target.details.get("country_code"),
            "region_code": region_code,
            "location": location,
            "original_carrier": orig_carrier,
            "line_type": line_type,
            "timezones": tz_list,
            "is_valid": is_valid,
            "is_possible": is_possible,
            "porting_note": mnp_note,
        }

        summary = (
            f"{'Valid' if is_valid else 'Unverified'} {line_type} · "
            f"Region: {location} ({region_code}) · Original carrier: {orig_carrier}"
        )

        return self.make_result(
            status=FindingStatus.FOUND if is_voip else FindingStatus.INFO,
            summary=summary,
            findings=[
                self.make_finding(
                    status=FindingStatus.FOUND if is_voip else FindingStatus.INFO,
                    confidence=Confidence.HIGH,
                    severity=severity,
                    title=f"Telecom Profile ({region_code} · {line_type})",
                    summary=summary,
                    evidence=evidence,
                )
            ],
            stats={
                "is_valid": is_valid,
                "region_code": region_code,
                "line_type": line_type,
                "is_voip": is_voip,
            },
        )
