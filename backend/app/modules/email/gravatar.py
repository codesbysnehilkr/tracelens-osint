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


class GravatarCollector(BaseCollector):
    id = "email_gravatar"
    name = "Gravatar Public Profile"
    description = "Checks Gravatar v3 (SHA-256) and legacy MD5 profile endpoints plus public avatar existence."
    category = FindingCategory.PROFILE
    target_types = [IdentifierType.EMAIL]
    auth_tier = AuthTier.FREE_KEYLESS
    default_enabled = True

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        sha256_h = target.details["sha256_hash"]
        md5_h = target.details["md5_hash"]
        avatar_url = f"https://www.gravatar.com/avatar/{sha256_h}?d=404&s=160"

        profile_data: dict | None = None
        profile_source = ""
        profile_url = ""

        # Modern v3 public endpoint (SHA-256)
        v3_url = f"https://api.gravatar.com/v3/profiles/{sha256_h}"
        try:
            resp = await ctx.client.get(v3_url)
            if resp.status_code == 200:
                profile_data = resp.json()
                profile_source = "Gravatar API v3 (SHA-256)"
                profile_url = profile_data.get("profile_url") or f"https://gravatar.com/{sha256_h}"
        except Exception:
            pass

        # Fallback legacy MD5 JSON endpoint
        if profile_data is None:
            legacy_url = f"https://www.gravatar.com/{md5_h}.json"
            try:
                resp = await ctx.client.get(legacy_url)
                if resp.status_code == 200:
                    entry = (resp.json().get("entry") or [None])[0]
                    if isinstance(entry, dict):
                        profile_data = {
                            "display_name": entry.get("displayName") or entry.get("preferredUsername"),
                            "profile_url": entry.get("profileUrl"),
                            "description": entry.get("aboutMe"),
                            "location": entry.get("currentLocation"),
                            "avatar_url": entry.get("thumbnailUrl") or avatar_url,
                            "verified_accounts": entry.get("accounts") or [],
                        }
                        profile_source = "Gravatar Legacy JSON (MD5)"
                        profile_url = profile_data.get("profile_url") or f"https://gravatar.com/{md5_h}"
            except Exception:
                pass

        # Check avatar existence independently (HEAD request)
        avatar_exists = False
        try:
            av_resp = await ctx.client.head(avatar_url)
            avatar_exists = av_resp.status_code == 200
        except Exception:
            avatar_exists = False

        if profile_data:
            display = profile_data.get("display_name") or profile_data.get("preferred_username") or "Gravatar User"
            accounts = profile_data.get("verified_accounts") or []
            evidence = {
                "display_name": display,
                "location": profile_data.get("location"),
                "job_title": profile_data.get("job_title"),
                "company": profile_data.get("company"),
                "description": profile_data.get("description"),
                "profile_url": profile_url,
                "avatar_url": profile_data.get("avatar_url") if avatar_exists else None,
                "has_custom_avatar": avatar_exists,
                "verified_accounts": [
                    {
                        "service": a.get("service_label") or a.get("shortname") or a.get("domain"),
                        "url": a.get("url"),
                    }
                    for a in accounts
                    if isinstance(a, dict)
                ][:10],
                "source": profile_source,
            }
            return self.make_result(
                status=FindingStatus.FOUND,
                summary=f"Public Gravatar profile found: {display}.",
                findings=[
                    self.make_finding(
                        status=FindingStatus.FOUND,
                        confidence=Confidence.HIGH,
                        severity="low",
                        title=f"Gravatar Profile: {display}",
                        summary=(
                            f"Public profile linked via email hash ({profile_source}). "
                            + (f"{len(evidence['verified_accounts'])} connected account(s) listed." if evidence["verified_accounts"] else "")
                        ).strip(),
                        evidence=evidence,
                        source_url=profile_url,
                    )
                ],
                stats={"profile_found": True, "avatar_exists": avatar_exists},
            )

        if avatar_exists:
            return self.make_result(
                status=FindingStatus.FOUND,
                summary="Custom Gravatar avatar image exists (no public profile metadata).",
                findings=[
                    self.make_finding(
                        status=FindingStatus.FOUND,
                        confidence=Confidence.HIGH,
                        severity="low",
                        title="Gravatar Custom Avatar Detected",
                        summary="This email has a public avatar image registered on Gravatar.",
                        evidence={"avatar_url": avatar_url, "has_custom_avatar": True},
                        source_url=avatar_url,
                    )
                ],
                stats={"profile_found": False, "avatar_exists": True},
            )

        return self.make_result(
            status=FindingStatus.NOT_FOUND,
            summary="No public Gravatar profile or avatar found.",
            stats={"profile_found": False, "avatar_exists": False},
        )
