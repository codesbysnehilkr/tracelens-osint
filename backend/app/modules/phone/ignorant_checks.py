from __future__ import annotations

import asyncio

import httpx
import trio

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

_CACHED_IGNORANT_FUNCS = None


def _load_ignorant_functions() -> list:
    global _CACHED_IGNORANT_FUNCS
    if _CACHED_IGNORANT_FUNCS is None:
        from ignorant.core import get_functions, import_submodules

        modules = import_submodules("ignorant.modules")
        _CACHED_IGNORANT_FUNCS = get_functions(modules)
    return _CACHED_IGNORANT_FUNCS


async def _run_ignorant_trio(national_number: str, country_code_digits: str, timeout_s: int) -> dict:
    funcs = _load_ignorant_functions()
    out: list[dict] = []
    errors = 0
    timed_out = False

    async def worker(fn, client):
        nonlocal errors
        try:
            await fn(national_number, country_code_digits, client, out)
        except Exception:
            errors += 1

    limits = httpx.Limits(max_connections=8, max_keepalive_connections=6)
    client_timeout = httpx.Timeout(8.0, connect=5.0)
    async with httpx.AsyncClient(limits=limits, timeout=client_timeout, follow_redirects=True) as client:
        with trio.move_on_after(timeout_s) as scope:
            async with trio.open_nursery() as nursery:
                for fn in funcs:
                    nursery.start_soon(worker, fn, client)
        if scope.cancelled_caught:
            timed_out = True

    return {
        "results": out,
        "errors": errors,
        "total_modules": len(funcs),
        "timed_out": timed_out,
    }


def _run_ignorant_sync(national_number: str, country_code_digits: str, timeout_s: int) -> dict:
    return trio.run(_run_ignorant_trio, national_number, country_code_digits, timeout_s)


class IgnorantCollector(BaseCollector):
    id = "phone_ignorant"
    name = "Phone Service Presence (Ignorant)"
    description = "Open-source phone OSINT tool checking Amazon, Instagram & Snapchat registration signals without sending SMS alerts."
    category = FindingCategory.ACCOUNT
    target_types = [IdentifierType.PHONE]
    auth_tier = AuthTier.FREE_KEYLESS
    default_enabled = True
    caution_note = (
        "Third-party endpoints frequently rate-limit or change; hits are indicative (medium confidence) "
        "and rate-limited platforms are reported explicitly."
    )

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        cc = str(target.details.get("country_code") or "").lstrip("+")
        nat_num = str(target.details.get("national_number") or "")
        if not cc or not nat_num:
            return self.make_result(
                status=FindingStatus.ERROR,
                summary="Missing parsed country code or national number for Ignorant.",
            )

        try:
            raw = await asyncio.to_thread(
                _run_ignorant_sync,
                nat_num,
                cc,
                min(16, ctx.settings.module_timeout_seconds),
            )
        except ImportError:
            return self.make_result(
                status=FindingStatus.SKIPPED,
                summary="Optional 'ignorant' package is not installed.",
            )

        results: list[dict] = raw["results"]
        found = [r for r in results if r.get("exists") is True]
        rate_limited = [r for r in results if r.get("rateLimit") is True]
        not_found = [r for r in results if not r.get("exists") and not r.get("rateLimit")]

        findings = []
        for item in found:
            domain = str(item.get("domain") or item.get("name") or "unknown").lower()
            findings.append(
                self.make_finding(
                    status=FindingStatus.FOUND,
                    confidence=Confidence.MEDIUM,
                    severity="low",
                    title=domain,
                    summary=f"Ignorant detected a registration signal for this phone number on {domain}.",
                    evidence={
                        "service": item.get("name") or domain,
                        "domain": domain,
                        "source": "Ignorant (open-source CLI, indicative)",
                    },
                    source_url=f"https://{domain}" if "." in domain else None,
                )
            )

        stats = {
            "total_modules": raw["total_modules"],
            "found": len(found),
            "not_found": len(not_found),
            "rate_limited": len(rate_limited),
            "errors": raw["errors"],
            "timed_out": raw["timed_out"],
            "rate_limited_domains": sorted({str(r.get("domain") or r.get("name")) for r in rate_limited if r.get("domain") or r.get("name")}),
            "not_found_domains": sorted({str(r.get("domain") or r.get("name")) for r in not_found if r.get("domain") or r.get("name")}),
        }

        summary = (
            f"{len(found)} signal(s) · {len(not_found)} negative · "
            f"{len(rate_limited)} rate-limited · {raw['errors']} failed"
            + (" (timed out)" if raw["timed_out"] else "")
        )
        status = (
            FindingStatus.FOUND
            if found
            else (
                FindingStatus.RATE_LIMITED
                if (rate_limited and not not_found)
                else (FindingStatus.ERROR if (raw["errors"] > 0 and not not_found and not rate_limited) else FindingStatus.NOT_FOUND)
            )
        )
        return self.make_result(status=status, summary=summary, findings=findings, stats=stats)
