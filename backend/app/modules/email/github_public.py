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


class GitHubPublicCollector(BaseCollector):
    id = "email_github"
    name = "GitHub Public Users & Commits"
    description = "Searches public GitHub profiles and commit metadata referencing this email (optional free PAT increases rate limit)."
    category = FindingCategory.PROFILE
    target_types = [IdentifierType.EMAIL]
    auth_tier = AuthTier.FREE_KEYLESS
    default_enabled = True
    env_key = "GITHUB_TOKEN"

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        email = target.normalized
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/vnd.github+json",
        }
        token = ctx.settings.get_key_value("GITHUB_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"

        findings = []
        rate_limited = False

        # 1. Search public users by email
        users_url = f"https://api.github.com/search/users?q={quote(email + ' in:email', safe='')}&per_page=5"
        resp = await ctx.client.get(users_url, headers=headers)
        if resp.status_code in (403, 429):
            rate_limited = True
        elif resp.status_code == 200:
            data = resp.json()
            for u in (data.get("items") or [])[:5]:
                login = u.get("login")
                html_url = u.get("html_url")
                findings.append(
                    self.make_finding(
                        status=FindingStatus.FOUND,
                        confidence=Confidence.HIGH,
                        severity="low",
                        title=f"GitHub User: @{login}",
                        summary=f"Public GitHub profile @{login} exposes this email address.",
                        evidence={
                            "username": login,
                            "profile_url": html_url,
                            "avatar_url": u.get("avatar_url"),
                            "type": u.get("type"),
                        },
                        source_url=html_url,
                    )
                )

        # 2. Search public commits by author email
        commits_url = (
            f"https://api.github.com/search/commits?q={quote('author-email:' + email, safe='')}&per_page=5"
        )
        c_headers = {**headers, "Accept": "application/vnd.github.cloak-preview+json"}
        c_resp = await ctx.client.get(commits_url, headers=c_headers)
        if c_resp.status_code in (403, 429):
            rate_limited = True
        elif c_resp.status_code == 200:
            c_data = c_resp.json()
            total_commits = int(c_data.get("total_count") or 0)
            if total_commits > 0:
                repos = []
                author_names = set()
                for item in (c_data.get("items") or [])[:5]:
                    repo_name = (item.get("repository") or {}).get("full_name")
                    if repo_name and repo_name not in repos:
                        repos.append(repo_name)
                    aname = ((item.get("commit") or {}).get("author") or {}).get("name")
                    if aname:
                        author_names.add(aname)
                findings.append(
                    self.make_finding(
                        status=FindingStatus.FOUND,
                        confidence=Confidence.HIGH,
                        severity="low",
                        title=f"GitHub Commit Exposure ({total_commits} commit(s))",
                        summary=(
                            f"Email appears in {total_commits} public commit(s)"
                            + (f" across {', '.join(repos[:3])}" if repos else "")
                            + "."
                        ),
                        evidence={
                            "total_commits": total_commits,
                            "sample_repos": repos,
                            "author_names": sorted(author_names),
                        },
                        source_url=f"https://github.com/search?q={quote(email)}&type=commits",
                    )
                )

        if findings:
            note = " (partial: rate-limited)" if rate_limited else ""
            return self.make_result(
                status=FindingStatus.FOUND,
                summary=f"Found {len(findings)} GitHub public signal(s){note}.",
                findings=findings,
                stats={"signals": len(findings), "rate_limited": rate_limited},
            )
        if rate_limited:
            return self.make_result(
                status=FindingStatus.RATE_LIMITED,
                summary="GitHub unauthenticated search rate limit reached. Optionally add a free GitHub PAT in Settings.",
            )
        return self.make_result(
            status=FindingStatus.NOT_FOUND,
            summary="No public GitHub users or commits exposing this email.",
            stats={"signals": 0},
        )
