from __future__ import annotations

import re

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

PHONE_SAFE_RE = re.compile(r"^\+\d{6,15}$")
URL_RE = re.compile(r"https?://[^\s\])>\"']+")


class PhoneInfogaCliCollector(BaseCollector):
    id = "phone_phoneinfoga_cli"
    name = "PhoneInfoga Scanner (Optional Binary)"
    description = "Runs the open-source PhoneInfoga CLI binary if installed locally (e.g., on Kali/Linux or standalone macOS binary)."
    category = FindingCategory.TELECOM
    target_types = [IdentifierType.PHONE]
    auth_tier = AuthTier.FREE_KEYLESS
    default_enabled = True
    caution_note = "Skipped gracefully if the optional 'phoneinfoga' binary is not on PATH (Homebrew version pulls heavy deprecated deps)."

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        binary = resolve_binary("phoneinfoga")
        if not binary:
            return self.make_result(
                status=FindingStatus.SKIPPED,
                summary=(
                    "Optional 'phoneinfoga' binary not installed on this machine. "
                    "TraceLens already runs libphonenumber, Ignorant, and pivot dorks natively."
                ),
            )

        e164 = target.normalized
        if not PHONE_SAFE_RE.match(e164):
            return self.make_result(
                status=FindingStatus.ERROR,
                summary="Normalized number failed PhoneInfoga safety validation.",
            )

        res = await run_safe_exec(
            binary,
            ["scan", "-n", e164],
            timeout_s=float(ctx.settings.module_timeout_seconds),
        )
        if res.timed_out:
            return self.make_result(
                status=FindingStatus.ERROR,
                summary="PhoneInfoga scan timed out.",
                error_message="timeout",
            )
        if res.returncode != 0 and not res.stdout.strip():
            return self.make_result(
                status=FindingStatus.ERROR,
                summary=f"PhoneInfoga exited with code {res.returncode}.",
                error_message=res.stderr[:200],
            )

        lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        urls = list(dict.fromkeys(URL_RE.findall(res.stdout)))[:10]

        return self.make_result(
            status=FindingStatus.INFO,
            summary=f"PhoneInfoga completed ({len(lines)} output line(s), {len(urls)} link(s)).",
            findings=[
                self.make_finding(
                    status=FindingStatus.INFO,
                    confidence=Confidence.MEDIUM,
                    severity="info",
                    title="PhoneInfoga CLI Output",
                    summary="\n".join(lines[:14])[:450],
                    evidence={
                        "tool": "phoneinfoga CLI",
                        "output_preview": lines[:20],
                        "discovered_urls": urls,
                    },
                )
            ],
            stats={"lines": len(lines), "urls": len(urls)},
        )
