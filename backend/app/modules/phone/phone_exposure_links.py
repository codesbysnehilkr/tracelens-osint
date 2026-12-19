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


class PhoneExposureLinksCollector(BaseCollector):
    id = "phone_exposure_links"
    name = "Breach Coverage Notice & Passive Pivot Dorks"
    description = "Honest phone breach-API coverage note plus safe multi-format search, spam-report, and messaging reference links."
    category = FindingCategory.DORK
    target_types = [IdentifierType.PHONE]
    auth_tier = AuthTier.OFFLINE
    default_enabled = True

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        e164 = target.normalized
        digits = target.details.get("digits_only") or e164.lstrip("+")
        intl = target.details.get("international") or e164
        nat = target.details.get("national") or digits
        local_digits = target.details.get("national_number") or digits

        region_code = str(target.details.get("region_code") or "").upper()
        formats = [e164, intl, nat, local_digits]
        if region_code == "IN" and len(local_digits) == 10:
            zero_prefixed = f"0{local_digits}"
            spaced_in = f"{local_digits[:5]} {local_digits[5:]}"
            formats.extend([zero_prefixed, spaced_in])
        formats = list(dict.fromkeys(formats))
        multi_query = " OR ".join(f'"{fmt}"' for fmt in formats)

        findings = [
            self.make_finding(
                status=FindingStatus.INFO,
                category=FindingCategory.COVERAGE,
                confidence=Confidence.HIGH,
                severity="info",
                title="Free Automated Phone-Breach API Coverage Limit",
                summary=(
                    "Unlike emails, almost no free public API exposes live phone-number breach "
                    "indexes due to privacy laws (India's DPDP Act 2023, GDPR/CCPA) and telecom "
                    "restrictions. TraceLens never fabricates results; use the India-focused "
                    "official portals and manual pivot links below."
                ),
                evidence={
                    "formats_prepared": formats,
                    "region": region_code or "Unknown",
                    "automated_breach_api": "None available free without paid license",
                },
            )
        ]

        india_links = [
            (
                "Sanchar Saathi — Chakshu & TAFCOP (Govt. of India)",
                "Official DoT portal to report suspected fraud/spam calls & SMS, and check mobile connections issued in your name.",
                "https://sancharsaathi.gov.in/",
            ),
            (
                "National Cyber Crime Portal (Helpline 1930)",
                "Official Indian portal to report cyber fraud, phishing, SIM-swap, or identity misuse.",
                "https://cybercrime.gov.in/",
            ),
            (
                "TRAI Spam & DND Portal",
                "Regulatory info from TRAI on DND registration and unsolicited commercial communication complaints.",
                "https://www.trai.gov.in/",
            ),
        ]

        links = [
            *(india_links if region_code == "IN" else []),
            (
                "Google Multi-Format Search",
                "Search exact public web mentions across +91/E.164, spaced, 0-prefixed, and raw 10-digit formats.",
                f"https://www.google.com/search?q={quote(multi_query)}",
            ),
            (
                "DuckDuckGo Multi-Format Search",
                "Privacy-preserving search across common phone number formats.",
                f"https://duckduckgo.com/?q={quote(multi_query)}",
            ),
            (
                "Social & Classifieds Dork (Google)",
                "Search indexed mentions on forums, classifieds (OLX/Justdial/IndiaMART), and social platforms.",
                f"https://www.google.com/search?q={quote(f'({multi_query}) (site:reddit.com OR site:facebook.com OR site:linkedin.com OR site:x.com OR site:indiamart.com OR site:justdial.com)')}",
            ),
            (
                "Pastes & Leaks Mention Dork (Google)",
                "Search public paste/document sites for references to this phone format.",
                f"https://www.google.com/search?q={quote(f'({multi_query}) (site:pastebin.com OR filetype:txt OR filetype:csv OR filetype:pdf)')}",
            ),
            (
                "Spam & Robocall Reports (Google)",
                "Check public spam complaint websites mentioning this number.",
                f"https://www.google.com/search?q={quote(f'({multi_query}) (spam OR scam OR fraud OR caller OR report)')}",
            ),
            (
                "Truecaller Web (India's Primary Spam DB)",
                "Free web lookup portal (manual browser check/login required; widely used across India).",
                "https://www.truecaller.com/",
            ),
            (
                "WhatsApp Direct Link (Passive)",
                "Opens WhatsApp chat URL reference (does not ping or query WhatsApp servers automatically).",
                f"https://wa.me/{digits}",
            ),
            (
                "Telegram Phone Link (Passive)",
                "Opens Telegram phone-number deep link reference for manual verification.",
                f"https://t.me/+{digits}",
            ),
            (
                "Should I Answer (Manual Spam Lookup)",
                "Free community spam-score database for phone numbers (manual web check).",
                "https://www.shouldianswer.com/",
            ),
            (
                "Have I Been Pwned Info",
                "Official breach lookup portal (automated email/phone API requires paid plan).",
                "https://haveibeenpwned.com/",
            ),
            *([] if region_code == "IN" else india_links),
        ]

        for title, desc, url in links:
            findings.append(
                self.make_finding(
                    status=FindingStatus.INFO,
                    category=FindingCategory.DORK,
                    confidence=Confidence.HIGH,
                    severity="info",
                    title=title,
                    summary=desc,
                    evidence={"url": url, "query_target": e164},
                    source_url=url,
                )
            )

        return self.make_result(
            status=FindingStatus.INFO,
            summary=f"Prepared {len(links)} passive search, messaging, and manual spam-lookup pivots.",
            findings=findings,
            stats={"links": len(links)},
        )
