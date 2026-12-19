from __future__ import annotations

from urllib.parse import quote

from ..base import USER_AGENT, BaseCollector, CollectorContext
from ...models import (
    AuthTier,
    Confidence,
    FindingCategory,
    FindingStatus,
    IdentifierType,
    ModuleResult,
    NormalizedTarget,
)


class EmailRepCollector(BaseCollector):
    id = "email_emailrep"
    name = "EmailRep.io Reputation & Profiles"
    description = "Free email reputation, suspiciousness, credential-leak flag, and known social profiles (optional free key lifts limits)."
    category = FindingCategory.REPUTATION
    target_types = [IdentifierType.EMAIL]
    auth_tier = AuthTier.FREE_KEYLESS
    default_enabled = True
    env_key = "EMAILREP_API_KEY"

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        email = target.normalized
        url = f"https://emailrep.io/{quote(email, safe='')}"
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        api_key = ctx.settings.get_key_value("EMAILREP_API_KEY")
        if api_key:
            headers["Key"] = api_key

        resp = await ctx.client.get(url, headers=headers)
        if resp.status_code == 429:
            return self.make_result(
                status=FindingStatus.RATE_LIMITED,
                summary=(
                    "EmailRep.io free quota reached. Add an optional free EmailRep API key in Settings for higher limits."
                ),
            )
        if resp.status_code == 401:
            return self.make_result(
                status=FindingStatus.ERROR,
                summary="EmailRep.io rejected the configured API key (HTTP 401).",
                error_message="HTTP 401",
            )
        if resp.status_code != 200:
            return self.make_result(
                status=FindingStatus.ERROR,
                summary=f"EmailRep.io returned HTTP {resp.status_code}.",
                error_message=f"HTTP {resp.status_code}",
            )

        data = resp.json()
        reputation = data.get("reputation") or "unknown"
        suspicious = bool(data.get("suspicious"))
        details = data.get("details") or {}
        profiles = details.get("profiles") or []
        creds_leaked = bool(details.get("credentials_leaked"))
        data_breach = bool(details.get("data_breach"))
        blacklisted = bool(details.get("blacklisted"))

        severity = "high" if (suspicious or blacklisted or creds_leaked) else ("medium" if data_breach else "info")
        status = FindingStatus.FOUND if (suspicious or blacklisted or creds_leaked or data_breach or profiles) else FindingStatus.INFO

        findings = [
            self.make_finding(
                status=status,
                confidence=Confidence.MEDIUM,
                severity=severity,
                title=f"EmailRep Reputation: {str(reputation).title()}",
                summary=(
                    f"Suspicious: {'Yes' if suspicious else 'No'} · "
                    f"Data breach flag: {'Yes' if data_breach else 'No'} · "
                    f"Credentials leaked: {'Yes' if creds_leaked else 'No'} · "
                    f"Profiles: {len(profiles)}"
                ),
                evidence={
                    "reputation": reputation,
                    "suspicious": suspicious,
                    "references": data.get("references"),
                    "blacklisted": blacklisted,
                    "malicious_activity": details.get("malicious_activity"),
                    "credentials_leaked": creds_leaked,
                    "data_breach": data_breach,
                    "first_seen": details.get("first_seen"),
                    "last_seen": details.get("last_seen"),
                    "domain_exists": details.get("domain_exists"),
                    "deliverable": details.get("deliverable"),
                    "free_provider": details.get("free_provider"),
                    "disposable": details.get("disposable"),
                    "profiles": profiles,
                },
                source_url=f"https://emailrep.io/{quote(email, safe='')}",
            )
        ]

        # Expose discovered profile names as account signals
        for prof in profiles[:15]:
            findings.append(
                self.make_finding(
                    status=FindingStatus.FOUND,
                    category=FindingCategory.ACCOUNT,
                    confidence=Confidence.MEDIUM,
                    severity="low",
                    title=f"Profile Signal: {str(prof).title()}",
                    summary=f"EmailRep associates this address with a profile on {prof}.",
                    evidence={"platform": prof, "source": "EmailRep.io"},
                    source_url=f"https://emailrep.io/{quote(email, safe='')}",
                )
            )

        return self.make_result(
            status=status,
            summary=f"Reputation: {reputation} · Breach flag: {data_breach} · {len(profiles)} profile(s).",
            findings=findings,
            stats={"reputation": reputation, "profiles": len(profiles), "data_breach": data_breach},
        )
