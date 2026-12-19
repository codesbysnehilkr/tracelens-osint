from __future__ import annotations

import re
import tempfile
from pathlib import Path

from ..base import BaseCollector, CollectorContext
from ..cli_utils import resolve_binary, run_safe_exec
from ...models import (
    AuthTier,
    Confidence,
    FindingCategory,
    FindingStatus,
    IdentifierType,
    ModuleResult,
    NormalizedTarget,
)

# Conservative username safety filter (Sherlock takes a handle)
HANDLE_SAFE_RE = re.compile(r"^[a-zA-Z0-9._-]{3,32}$")
FOUND_LINE_RE = re.compile(r"^\[\+\]\s*([^:]+):\s*(https?://\S+)\s*$")


def _derive_handle(local_part: str) -> str:
    base = local_part.split("+", 1)[0].strip()
    return base


class SherlockPivotCollector(BaseCollector):
    id = "email_sherlock_pivot"
    name = "Sherlock Username Pivot (Email Prefix · Opt-In)"
    description = "Runs open-source Sherlock CLI on the email's local-part handle across social networks (opt-in due to potential false positives)."
    category = FindingCategory.ACCOUNT
    target_types = [IdentifierType.EMAIL]
    auth_tier = AuthTier.FREE_KEYLESS
    default_enabled = False
    caution_note = (
        "Matching a username from an email prefix does NOT prove the same person owns that account. "
        "Treat hits strictly as low-confidence investigative leads."
    )

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        binary = resolve_binary("sherlock")
        if not binary:
            return self.make_result(
                status=FindingStatus.SKIPPED,
                summary="Optional 'sherlock' CLI binary is not installed.",
            )

        handle = _derive_handle(target.details["local_part"])
        if not HANDLE_SAFE_RE.match(handle):
            return self.make_result(
                status=FindingStatus.SKIPPED,
                summary=f"Email prefix '{handle}' is not a valid simple username handle (3-32 safe chars).",
            )

        # Run a focused, high-signal set of major platforms first OR full scan with short timeout
        # Using --timeout 4 keeps runtime manageable; --no-txt avoids littering workspace files
        timeout_cap = min(35.0, float(max(ctx.settings.holehe_timeout_seconds, 24)))
        with tempfile.TemporaryDirectory() as tmpdir:
            res = await run_safe_exec(
                binary,
                [
                    "--timeout",
                    "4",
                    "--no-txt",
                    "--print-found",
                    "--local",
                    handle,
                ],
                timeout_s=timeout_cap,
                cwd=tmpdir,
            )

            # Fallback if installed Sherlock version rejects --local or --nsfw
            if res.returncode != 0 and not res.stdout.strip() and not res.timed_out:
                res = await run_safe_exec(
                    binary,
                    ["--timeout", "4", "--no-txt", "--print-found", handle],
                    timeout_s=timeout_cap,
                    cwd=tmpdir,
                )

        # Parse [+] Site: https://... lines even if Sherlock hit timeout cap mid-run
        hits: list[tuple[str, str]] = []
        seen: set[str] = set()
        for line in res.stdout.splitlines():
            m = FOUND_LINE_RE.match(line.strip())
            if m:
                site, url = m.group(1).strip(), m.group(2).strip()
                if site.lower() not in seen:
                    seen.add(site.lower())
                    hits.append((site, url))

        if not hits and res.timed_out:
            return self.make_result(
                status=FindingStatus.ERROR,
                summary=f"Sherlock timed out after {int(timeout_cap)}s checking handle '{handle}'.",
                error_message="timeout",
            )

        findings = [
            self.make_finding(
                status=FindingStatus.FOUND,
                confidence=Confidence.LOW,
                severity="info",
                title=f"Username Lead: {site} (@{handle})",
                summary=(
                    f"Handle '{handle}' (derived from email prefix) exists on {site}. "
                    "Verify manually — unrelated people often share usernames."
                ),
                evidence={
                    "site": site,
                    "handle": handle,
                    "url": url,
                    "derived_from": "email local-part",
                    "source": "Sherlock CLI",
                },
                source_url=url,
            )
            for site, url in hits[:40]
        ]

        if findings:
            return self.make_result(
                status=FindingStatus.FOUND,
                summary=(
                    f"Found {len(hits)} username lead(s) for handle '{handle}'"
                    + (" (capped at timeout)" if res.timed_out else "")
                    + ". Low confidence — verify manually."
                ),
                findings=findings,
                stats={"handle": handle, "hits": len(hits), "timed_out": res.timed_out},
            )

        return self.make_result(
            status=FindingStatus.NOT_FOUND,
            summary=f"No public username matches returned for handle '{handle}'.",
            stats={"handle": handle, "hits": 0},
        )
