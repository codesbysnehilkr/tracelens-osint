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


class EmailDorksCollector(BaseCollector):
    id = "email_dorks"
    name = "Passive Search Dorks & Manual Pivots"
    description = "Generates safe, click-to-open search engine and web-portal links without scraping or triggering CAPTCHAs."
    category = FindingCategory.DORK
    target_types = [IdentifierType.EMAIL]
    auth_tier = AuthTier.OFFLINE
    default_enabled = True

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        email = target.normalized
        domain = target.details["domain"]
        exact = f'"{email}"'

        links = [
            (
                "Google Exact Match",
                f'Search web pages mentioning {exact}.',
                f"https://www.google.com/search?q={quote(exact)}",
            ),
            (
                "DuckDuckGo Exact Match",
                f"Privacy-friendly exact search for {exact}.",
                f"https://duckduckgo.com/?q={quote(exact)}",
            ),
            (
                "Pastes & Code Dork (Google)",
                "Check public paste sites and code snippets mentioning this address.",
                f"https://www.google.com/search?q={quote(exact + ' (site:pastebin.com OR site:github.com OR site:gist.github.com OR site:gitlab.com)')}",
            ),
            (
                "Social Mentions Dork (Google)",
                "Look for indexed public mentions on major social/forum platforms.",
                f"https://www.google.com/search?q={quote(exact + ' (site:reddit.com OR site:linkedin.com OR site:x.com OR site:medium.com)')}",
            ),
            (
                "Documents Dork (PDF/TXT/CSV)",
                "Search publicly indexed documents referencing this email.",
                f"https://www.google.com/search?q={quote(exact + ' (filetype:pdf OR filetype:txt OR filetype:csv OR filetype:doc)')}",
            ),
            (
                "Have I Been Pwned (Web)",
                "Manually verify breach history on HIBP's free web interface (API requires paid key, so TraceLens links out instead).",
                f"https://haveibeenpwned.com/account/{quote(email, safe='')}",
            ),
            (
                "Epieos (Web Lookup)",
                "Free web-based reverse email OSINT lookup (manual check).",
                "https://epieos.com/",
            ),
            (
                "MXToolbox Domain Check",
                f"Inspect mail blacklist and DNS health for {domain}.",
                f"https://mxtoolbox.com/SuperTool.aspx?action=mx%3a{quote(domain)}",
            ),
        ]

        findings = [
            self.make_finding(
                status=FindingStatus.INFO,
                confidence=Confidence.HIGH,
                severity="info",
                title=title,
                summary=desc,
                evidence={"url": url, "query_target": email},
                source_url=url,
            )
            for title, desc, url in links
        ]

        return self.make_result(
            status=FindingStatus.INFO,
            summary=f"Generated {len(findings)} passive search & manual verification link(s).",
            findings=findings,
            stats={"links": len(findings)},
        )
