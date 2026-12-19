from __future__ import annotations

import hashlib
import re
from typing import Optional

import phonenumbers
from phonenumbers import NumberParseException, PhoneNumberFormat

from .models import IdentifierType, NormalizedTarget

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)

PHONE_CANDIDATE_RE = re.compile(r"^[+\d][\d\s().\-]{5,24}$")

GMAIL_DOMAINS = {"gmail.com", "googlemail.com"}

KNOWN_PROVIDERS: dict[str, str] = {
    "gmail.com": "Google Gmail",
    "googlemail.com": "Google Gmail",
    "outlook.com": "Microsoft Outlook",
    "hotmail.com": "Microsoft Hotmail",
    "live.com": "Microsoft Live",
    "msn.com": "Microsoft MSN",
    "yahoo.com": "Yahoo Mail",
    "yahoo.in": "Yahoo Mail (India)",
    "yahoo.co.in": "Yahoo Mail (India)",
    "yahoo.co.uk": "Yahoo Mail (UK)",
    "ymail.com": "Yahoo Mail",
    "rediffmail.com": "Rediffmail (India)",
    "rediffmailpro.com": "Rediffmail Pro (India)",
    "sify.com": "Sify Mail (India)",
    "indiatimes.com": "Indiatimes Mail (India)",
    "in.com": "In.com Mail (India)",
    "outlook.in": "Microsoft Outlook (India)",
    "hotmail.co.in": "Microsoft Hotmail (India)",
    "icloud.com": "Apple iCloud",
    "me.com": "Apple iCloud",
    "mac.com": "Apple iCloud",
    "proton.me": "Proton Mail",
    "protonmail.com": "Proton Mail",
    "pm.me": "Proton Mail",
    "tutanota.com": "Tuta",
    "tuta.com": "Tuta",
    "zoho.com": "Zoho Mail",
    "zohomail.in": "Zoho Mail (India)",
    "aol.com": "AOL Mail",
    "gmx.com": "GMX Mail",
    "fastmail.com": "Fastmail",
    "hey.com": "HEY",
    "duck.com": "DuckDuckGo Email Protection",
}

DISPOSABLE_DOMAINS: set[str] = {
    "mailinator.com",
    "guerrillamail.com",
    "guerrillamailblock.com",
    "sharklasers.com",
    "tempmail.com",
    "temp-mail.org",
    "10minutemail.com",
    "10minutemail.net",
    "yopmail.com",
    "yopmail.fr",
    "throwawaymail.com",
    "trashmail.com",
    "trashmail.net",
    "dispostable.com",
    "getnada.com",
    "maildrop.cc",
    "mintemail.com",
    "fakeinbox.com",
    "mohmal.com",
    "tempail.com",
    "emailondeck.com",
    "mytemp.email",
    "spamgourmet.com",
    "mailnesia.com",
}


def detect_identifier_type(raw_input: str) -> Optional[IdentifierType]:
    value = raw_input.strip()
    if not value:
        return None
    if "@" in value:
        return IdentifierType.EMAIL
    if PHONE_CANDIDATE_RE.match(value):
        return IdentifierType.PHONE
    return None


def mask_email(email: str) -> str:
    if "@" not in email:
        return "***"
    local, domain = email.split("@", 1)
    if len(local) <= 2:
        masked_local = local[0] + "*"
    else:
        masked_local = f"{local[0]}{'*' * min(6, len(local) - 2)}{local[-1]}"
    return f"{masked_local}@{domain}"


def mask_phone(phone: str) -> str:
    digits = re.sub(r"\D", "", phone)
    if len(digits) <= 4:
        return "****"
    prefix = "+" if phone.strip().startswith("+") else ""
    return f"{prefix}{digits[:2]}{'*' * max(3, len(digits) - 5)}{digits[-3:]}"


def md5_hex(value: str) -> str:
    return hashlib.md5(value.strip().lower().encode("utf-8")).hexdigest()


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.strip().lower().encode("utf-8")).hexdigest()


def normalize_email(raw_email: str) -> NormalizedTarget:
    cleaned = raw_email.strip().lower()
    if len(cleaned) > 254 or not EMAIL_RE.match(cleaned):
        raise ValueError("Invalid email address format.")

    local, domain = cleaned.rsplit("@", 1)
    if len(local) > 64 or ".." in cleaned:
        raise ValueError("Invalid email local part or consecutive dots.")

    canonical = cleaned
    alias_note: Optional[str] = None
    has_plus_tag = "+" in local
    base_local = local.split("+", 1)[0]

    if domain in GMAIL_DOMAINS:
        canonical_local = base_local.replace(".", "")
        canonical = f"{canonical_local}@gmail.com"
        if canonical != cleaned:
            alias_note = (
                f"Gmail treats dots and +tags as aliases of {canonical}. "
                "Lookups run against the exact address entered, while breach/service "
                "results may differ if registered under the canonical form."
            )
    elif has_plus_tag:
        alias_note = (
            f"Plus-addressing tag detected; base mailbox appears to be {base_local}@{domain}."
        )

    if domain in KNOWN_PROVIDERS:
        provider = KNOWN_PROVIDERS[domain]
    elif domain.endswith((".ac.in", ".edu.in", ".res.in")):
        provider = "Indian Academic / Research Domain"
    elif domain.endswith((".gov.in", ".nic.in")):
        provider = "Indian Government Domain"
    elif domain.endswith(".in"):
        provider = "Indian Custom Domain (.in)"
    else:
        provider = "Custom / Organizational Domain"
    is_free_provider = domain in KNOWN_PROVIDERS
    is_disposable = domain in DISPOSABLE_DOMAINS

    details = {
        "local_part": local,
        "domain": domain,
        "canonical_hint": canonical,
        "alias_note": alias_note,
        "has_plus_tag": has_plus_tag,
        "provider": provider,
        "is_known_consumer_provider": is_free_provider,
        "is_known_disposable": is_disposable,
        "md5_hash": md5_hex(cleaned),
        "sha256_hash": sha256_hex(cleaned),
    }
    return NormalizedTarget(
        raw_input=raw_email.strip(),
        target_type=IdentifierType.EMAIL,
        normalized=cleaned,
        masked=mask_email(cleaned),
        details=details,
    )


def normalize_phone(raw_phone: str, default_region: str = "IN") -> NormalizedTarget:
    cleaned = raw_phone.strip()
    if not cleaned:
        raise ValueError("Phone number cannot be empty.")

    region = (default_region or "IN").upper().strip()
    try:
        parsed = phonenumbers.parse(cleaned, None if cleaned.startswith("+") else region)
    except NumberParseException as exc:
        raise ValueError(f"Unable to parse phone number: {exc}") from exc

    is_possible = phonenumbers.is_possible_number(parsed)
    is_valid = phonenumbers.is_valid_number(parsed)
    if not is_possible:
        raise ValueError(
            "Phone number is not a possible length/format. Enter a 10-digit Indian number (e.g., 9876543210 or +919876543210) or include the country code."
        )

    e164 = phonenumbers.format_number(parsed, PhoneNumberFormat.E164)
    international = phonenumbers.format_number(parsed, PhoneNumberFormat.INTERNATIONAL)
    national = phonenumbers.format_number(parsed, PhoneNumberFormat.NATIONAL)
    rfc3966 = phonenumbers.format_number(parsed, PhoneNumberFormat.RFC3966)
    region_code = phonenumbers.region_code_for_number(parsed) or region

    details = {
        "e164": e164,
        "international": international,
        "national": national,
        "rfc3966": rfc3966,
        "country_code": f"+{parsed.country_code}",
        "national_number": str(parsed.national_number),
        "region_code": region_code,
        "is_possible": is_possible,
        "is_valid": is_valid,
        "digits_only": re.sub(r"\D", "", e164),
    }
    return NormalizedTarget(
        raw_input=cleaned,
        target_type=IdentifierType.PHONE,
        normalized=e164,
        masked=mask_phone(e164),
        details=details,
    )


def normalize_target(
    raw_input: str,
    explicit_type: Optional[IdentifierType] = None,
    default_phone_region: str = "IN",
) -> NormalizedTarget:
    detected = explicit_type or detect_identifier_type(raw_input)
    if detected is None:
        raise ValueError(
            "Enter a valid email address (e.g., name@domain.com) or phone number (e.g., +14155550100)."
        )
    if detected == IdentifierType.EMAIL:
        return normalize_email(raw_input)
    return normalize_phone(raw_input, default_region=default_phone_region)
