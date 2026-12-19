from __future__ import annotations

import json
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


class SocialscanCollector(BaseCollector):
    id = "email_socialscan"
    name = "Socialscan Email Check (Open-Source CLI)"
    description = "Secondary open-source email-usage checker across GitHub, Instagram, Twitter/X, Tumblr, and Firefox endpoints."
    category = FindingCategory.ACCOUNT
    target_types = [IdentifierType.EMAIL]
    auth_tier = AuthTier.FREE_KEYLESS
    default_enabled = True
    caution_note = "Uses third-party signup checks that may rate-limit or fail as platforms change; hits are medium confidence."

    async def _run_in_process(self, email: str, timeout_s: float) -> list[dict]:
        import asyncio
        from socialscan.util import execute_queries

        responses = await asyncio.wait_for(execute_queries([email]), timeout=timeout_s)
        entries: list[dict] = []
        for r in responses:
            plat_name = r.platform.value.__name__ if hasattr(r.platform, "value") else str(r.platform)
            entries.append(
                {
                    "platform": plat_name,
                    "available": r.available,
                    "valid": r.valid,
                    "success": r.success,
                    "message": r.message,
                    "link": r.link,
                }
            )
        return entries

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        binary = resolve_binary("socialscan")
        email = target.normalized
        timeout_s = min(20.0, float(ctx.settings.module_timeout_seconds))
        entries: list[dict] = []

        if binary:
            with tempfile.TemporaryDirectory() as tmpdir:
                out_path = Path(tmpdir) / "socialscan.json"
                res = await run_safe_exec(
                    binary,
                    ["--json", str(out_path), "--show-urls", email],
                    timeout_s=timeout_s,
                    cwd=tmpdir,
                )
                if res.timed_out:
                    return self.make_result(
                        status=FindingStatus.ERROR,
                        summary=f"Socialscan timed out after {int(timeout_s)}s.",
                        error_message="timeout",
                    )
                if not out_path.exists():
                    return self.make_result(
                        status=FindingStatus.ERROR,
                        summary="Socialscan did not produce a JSON result file.",
                        error_message=(res.stderr or res.stdout)[:180],
                    )
                raw_data = json.loads(out_path.read_text(encoding="utf-8", errors="replace"))

            # socialscan --json produces {query: {PlatformName: {...}}}
            if isinstance(raw_data, dict):
                query_bucket = raw_data.get(email) or next(iter(raw_data.values()), {})
                if isinstance(query_bucket, dict):
                    for plat_name, info in query_bucket.items():
                        if isinstance(info, dict):
                            entries.append({"platform": plat_name, **info})
                elif isinstance(query_bucket, list):
                    entries = [x for x in query_bucket if isinstance(x, dict)]
        else:
            # In-process fallback (ideal for frozen Windows .exe / macOS .app bundles)
            try:
                entries = await self._run_in_process(email, timeout_s)
            except ImportError:
                return self.make_result(
                    status=FindingStatus.SKIPPED,
                    summary="Optional 'socialscan' package is not installed.",
                )
            except Exception as exc:
                return self.make_result(
                    status=FindingStatus.ERROR,
                    summary=f"Socialscan error: {type(exc).__name__}",
                    error_message=str(exc)[:180],
                )

        findings = []
        available_count = 0
        failed_count = 0

        for item in entries:
            plat = str(item.get("platform") or "Unknown")
            success = bool(item.get("success"))
            valid = bool(item.get("valid", True))
            available = bool(item.get("available"))
            msg = str(item.get("message") or "")
            link = item.get("link")

            if not success:
                failed_count += 1
                continue
            if valid and not available:
                findings.append(
                    self.make_finding(
                        status=FindingStatus.FOUND,
                        confidence=Confidence.MEDIUM,
                        severity="low",
                        title=f"{plat} (Email In Use)",
                        summary=f"Socialscan indicates this email is already registered on {plat}." + (f" ({msg})" if msg else ""),
                        evidence={
                            "platform": plat,
                            "source": "Socialscan CLI",
                            "message": msg,
                        },
                        source_url=link if isinstance(link, str) and link.startswith("http") else None,
                    )
                )
            elif available:
                available_count += 1

        summary = f"{len(findings)} registered · {available_count} available · {failed_count} failed/blocked"
        status = (
            FindingStatus.FOUND
            if findings
            else (
                FindingStatus.ERROR
                if (failed_count > 0 and available_count == 0)
                else FindingStatus.NOT_FOUND
            )
        )
        return self.make_result(
            status=status,
            summary=summary,
            findings=findings,
            stats={
                "checked": len(entries),
                "registered": len(findings),
                "available": available_count,
                "failed": failed_count,
            },
        )
