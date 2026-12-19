"""DPDP Act 2023 / GDPR / CCPA Erasure Request Draft Generator (Human-in-the-Loop).

Never sends unsolicited bulk emails or invents unverified DPO email addresses.
Provides curated official privacy/account-deletion portal URLs and legally cited
draft templates with safe mailto: launching and SQLite status tracking.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from urllib.parse import quote

# Curated official privacy & account deletion portal references (verified public URLs;
# leave recipient_email blank where services mandate web-form intake so we never guess emails).
SERVICE_DIRECTORY: dict[str, dict[str, str]] = {
    "google": {
        "name": "Google",
        "domain": "google.com",
        "delete_url": "https://myaccount.google.com/delete-services-or-account",
        "privacy_url": "https://policies.google.com/privacy",
        "note": "Use Google Account settings to delete services or revoke third-party OAuth access.",
    },
    "instagram": {
        "name": "Instagram (Meta)",
        "domain": "instagram.com",
        "delete_url": "https://accountscenter.instagram.com/personal_info/account_ownership_and_control/",
        "privacy_url": "https://privacycenter.instagram.com/",
        "note": "Meta handles Indian DPDP/Grievance requests via its official web Privacy Center.",
    },
    "facebook": {
        "name": "Facebook (Meta)",
        "domain": "facebook.com",
        "delete_url": "https://accountscenter.facebook.com/personal_info/account_ownership_and_control/",
        "privacy_url": "https://www.facebook.com/help/contact/grievance_officer_india",
        "note": "Indian users can contact Meta's India Grievance Officer through the Help Center.",
    },
    "twitter": {
        "name": "X (Twitter)",
        "domain": "x.com",
        "delete_url": "https://x.com/settings/deactivate",
        "privacy_url": "https://help.x.com/en/forms/privacy",
        "note": "Account deactivation initiates a 30-day deletion window.",
    },
    "linkedin": {
        "name": "LinkedIn",
        "domain": "linkedin.com",
        "delete_url": "https://www.linkedin.com/mypreferences/d/close-account",
        "privacy_url": "https://www.linkedin.com/help/linkedin/ask/ppq",
        "note": "Data export and closure are managed in Account Preferences.",
    },
    "github": {
        "name": "GitHub",
        "domain": "github.com",
        "delete_url": "https://github.com/settings/admin",
        "privacy_url": "https://docs.github.com/en/site-policy/privacy-policies",
        "note": "Also check Settings → Emails to keep personal email private in commits.",
    },
    "amazon": {
        "name": "Amazon",
        "domain": "amazon.in",
        "delete_url": "https://www.amazon.in/gp/help/customer/display.html?nodeId=GDDHN8S64D6Q4F2M",
        "privacy_url": "https://www.amazon.in/gp/help/customer/display.html?nodeId=200534380",
        "note": "Amazon India requires authenticated data-deletion confirmation.",
    },
    "adobe": {
        "name": "Adobe",
        "domain": "adobe.com",
        "delete_url": "https://account.adobe.com/privacy",
        "privacy_url": "https://www.adobe.com/privacy/policy.html",
        "note": "Delete account and manage data rights under Privacy & Personal Data.",
    },
    "canva": {
        "name": "Canva",
        "domain": "canva.com",
        "delete_url": "https://www.canva.com/settings/login-and-security",
        "privacy_url": "https://www.canva.com/policies/privacy-policy/",
        "note": "Manage login & deletion directly inside Account Settings.",
    },
    "dropbox": {
        "name": "Dropbox",
        "domain": "dropbox.com",
        "delete_url": "https://www.dropbox.com/account/general",
        "privacy_url": "https://www.dropbox.com/privacy",
        "note": "Delete account under General Settings after downloading files.",
    },
    "discord": {
        "name": "Discord",
        "domain": "discord.com",
        "delete_url": "https://discord.com/app",
        "privacy_url": "https://discord.com/privacy",
        "note": "User Settings → My Account → Delete Account.",
    },
    "spotify": {
        "name": "Spotify",
        "domain": "spotify.com",
        "delete_url": "https://www.spotify.com/account/privacy/",
        "privacy_url": "https://www.spotify.com/legal/privacy-policy/",
        "note": "Privacy Settings allows data download and closure.",
    },
    "reddit": {
        "name": "Reddit",
        "domain": "reddit.com",
        "delete_url": "https://www.reddit.com/settings/",
        "privacy_url": "https://www.reddit.com/policies/privacy-policy",
        "note": "Account tab → Delete Account.",
    },
    "truecaller": {
        "name": "Truecaller (Unlist Phone)",
        "domain": "truecaller.com",
        "delete_url": "https://www.truecaller.com/unlisting",
        "privacy_url": "https://www.truecaller.com/privacy-policy",
        "note": "Deactivate account first, then submit your +91 number on the official Unlisting page.",
    },
    "snapchat": {
        "name": "Snapchat",
        "domain": "snapchat.com",
        "delete_url": "https://accounts.snapchat.com/accounts/delete_account",
        "privacy_url": "https://values.snap.com/privacy/privacy-policy",
        "note": "30-day deactivation period before permanent removal.",
    },
    "zoho": {
        "name": "Zoho",
        "domain": "zoho.in",
        "delete_url": "https://accounts.zoho.in/home#setting/closeaccount",
        "privacy_url": "https://www.zoho.com/privacy.html",
        "note": "Close Zoho India account via Accounts Settings.",
    },
}


def lookup_service(name_or_domain: str) -> Optional[dict[str, str]]:
    low = (name_or_domain or "").lower().strip()
    if not low:
        return None
    for key, info in SERVICE_DIRECTORY.items():
        if key in low or info["domain"] in low:
            return info
    return None


def list_service_directory() -> list[dict[str, str]]:
    return sorted(SERVICE_DIRECTORY.values(), key=lambda x: x["name"])


def build_erasure_draft(
    *,
    service_name: str,
    target_identifier: str,
    framework: str = "DPDP_2023",
    service_domain: Optional[str] = None,
    breach_context: Optional[str] = None,
    recipient_email: Optional[str] = None,
    requester_name: Optional[str] = None,
    scan_id: Optional[str] = None,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    due = (now + timedelta(days=30)).strftime("%Y-%m-%d")
    date_str = now.strftime("%Y-%m-%d")
    info = lookup_service(service_domain or service_name) or {}
    clean_name = requester_name.strip() if requester_name else "[Your Full Name]"
    ctx_line = (
        f"\nContext / Reference: This identifier appeared in relation to {breach_context.strip()}."
        if breach_context and breach_context.strip()
        else ""
    )

    if framework == "GDPR":
        subject = f"GDPR Article 17 Erasure Request — {target_identifier}"
        body = (
            f"Date: {date_str}\n"
            f"To the Data Protection Officer — {service_name},\n\n"
            f"Under Article 17 (Right to Erasure) of the EU General Data Protection Regulation (GDPR), "
            f"I request the permanent erasure of all personal data associated with the following identifier "
            f"that I own and control:\n\n"
            f"  Identifier: {target_identifier}{ctx_line}\n\n"
            f"Please confirm deletion in writing within 30 days (by {due}), and notify any downstream "
            f"processors holding copies of this data. If you require verification of ownership, please reply "
            f"directly to this address with your standard verification steps.\n\n"
            f"Sincerely,\n{clean_name}"
        )
    elif framework == "CCPA":
        subject = f"CCPA/CPRA Right to Delete Request — {target_identifier}"
        body = (
            f"Date: {date_str}\n"
            f"To the Privacy Team — {service_name},\n\n"
            f"Pursuant to the California Consumer Privacy Act / CPRA, I request that you permanently delete "
            f"all personal information collected regarding:\n\n"
            f"  Identifier: {target_identifier}{ctx_line}\n\n"
            f"Please direct your service providers and third parties to delete this data as well and confirm "
            f"completion within the statutory window.\n\n"
            f"Sincerely,\n{clean_name}"
        )
    else:
        # Default: India's DPDP Act, 2023
        subject = f"DPDP Act 2023 Erasure & Grievance Request — {target_identifier}"
        body = (
            f"Date: {date_str}\n"
            f"To the Grievance Officer / Data Protection Officer — {service_name},\n\n"
            f"I am writing as a Data Principal under India's Digital Personal Data Protection (DPDP) Act, 2023. "
            f"Pursuant to Section 12 (Right to Correction and Erasure) and Section 13 (Right to Grievance Redressal), "
            f"I withdraw consent for further processing where applicable and request the permanent erasure of all "
            f"personal data associated with the following identifier owned by me:\n\n"
            f"  Identifier: {target_identifier}{ctx_line}\n\n"
            f"Please also instruct any Data Processors engaged by you to erase copies of this data unless retention "
            f"is strictly required by applicable Indian law. Kindly acknowledge receipt and confirm completion within "
            f"30 days (by {due}).\n\n"
            f"If you require standard ownership verification, please reply via your official verified channel.\n\n"
            f"Regards,\n{clean_name}"
        )

    rec_email = (recipient_email or "").strip()
    return {
        "id": str(uuid.uuid4()),
        "scan_id": scan_id,
        "service_name": service_name.strip(),
        "service_domain": (service_domain or info.get("domain") or "").strip() or None,
        "target_identifier": target_identifier.strip(),
        "framework": framework,
        "recipient_email": rec_email or None,
        "delete_url": info.get("delete_url"),
        "subject": subject,
        "body": body,
        "status": "drafted",
        "created_at": now.isoformat(),
        "updated_at": now.isoformat(),
        "follow_up_due": due,
        "notes": info.get("note", "Verify the official Grievance Officer / DPO email on the service's privacy policy before sending."),
    }


def make_mailto_url(item: dict[str, Any]) -> str:
    to = quote(item.get("recipient_email") or "", safe="@._+-")
    subj = quote(item.get("subject") or "", safe="")
    body = quote(item.get("body") or "", safe="")
    return f"mailto:{to}?subject={subj}&body={body}"
