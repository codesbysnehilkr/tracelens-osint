from __future__ import annotations

import asyncio
from types import SimpleNamespace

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

# Skip modules that are known to send password recovery notices (holehe -NP flag)
# plus gravatar (covered with richer metadata by our dedicated GravatarCollector).
_EXCLUDED_FUNC_NAMES = {"adobe", "mail_ru", "odnoklassniki", "samsung", "gravatar"}

_CACHED_FUNCTIONS = None


def _load_holehe_functions() -> list:
    global _CACHED_FUNCTIONS
    if _CACHED_FUNCTIONS is None:
        from holehe.core import get_functions, import_submodules

        modules = import_submodules("holehe.modules")
        args = SimpleNamespace(nopasswordrecovery=True)
        funcs = get_functions(modules, args)
        _CACHED_FUNCTIONS = [
            fn for fn in funcs if getattr(fn, "__name__", "") not in _EXCLUDED_FUNC_NAMES
        ]
    return _CACHED_FUNCTIONS


async def _run_holehe_trio(email: str, timeout_s: int, concurrency: int) -> dict:
    funcs = _load_holehe_functions()
    out: list[dict] = []
    errors = 0
    limiter = trio.CapacityLimiter(max(1, concurrency))

    async def worker(fn, client):
        nonlocal errors
        async with limiter:
            try:
                await fn(email, client, out)
            except Exception:
                errors += 1

    limits = httpx.Limits(max_connections=max(8, concurrency), max_keepalive_connections=concurrency)
    client_timeout = httpx.Timeout(8.0, connect=5.0)
    timed_out = False

    async with httpx.AsyncClient(limits=limits, timeout=client_timeout, follow_redirects=True) as client:
        with trio.move_on_after(timeout_s) as cancel_scope:
            async with trio.open_nursery() as nursery:
                for fn in funcs:
                    nursery.start_soon(worker, fn, client)
        if cancel_scope.cancelled_caught:
            timed_out = True

    return {
        "results": out,
        "errors": errors,
        "total_modules": len(funcs),
        "timed_out": timed_out,
    }


def _run_holehe_sync(email: str, timeout_s: int, concurrency: int) -> dict:
    return trio.run(_run_holehe_trio, email, timeout_s, concurrency)


class HoleheCollector(BaseCollector):
    id = "email_holehe"
    name = "Service Registration Checks (Holehe)"
    description = "Checks 115+ sites for public email registration signals (excludes password-recovery-triggering checks)."
    category = FindingCategory.ACCOUNT
    target_types = [IdentifierType.EMAIL]
    auth_tier = AuthTier.FREE_KEYLESS
    default_enabled = True
    caution_note = (
        "Third-party signup flows change over time and enforce rate limits. "
        "Hits are labeled medium confidence; rate-limited sites are never assumed clean."
    )

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        raw = await asyncio.to_thread(
            _run_holehe_sync,
            target.normalized,
            ctx.settings.holehe_timeout_seconds,
            ctx.settings.holehe_concurrency,
        )

        results: list[dict] = raw["results"]
        found_items = [r for r in results if r.get("exists") is True]
        rate_limited = [r for r in results if r.get("rateLimit") is True]
        not_found = [r for r in results if not r.get("exists") and not r.get("rateLimit")]
        # Deduplicate by domain
        seen_domains: set[str] = set()
        findings = []

        for item in sorted(found_items, key=lambda x: str(x.get("domain") or x.get("name") or "")):
            domain = str(item.get("domain") or item.get("name") or "unknown").lower()
            if domain in seen_domains:
                continue
            seen_domains.add(domain)

            extras = {}
            if item.get("emailrecovery"):
                extras["masked_recovery_email"] = item["emailrecovery"]
            if item.get("phoneNumber"):
                extras["masked_recovery_phone"] = item["phoneNumber"]
            if isinstance(item.get("others"), dict):
                safe_others = {
                    k: v for k, v in item["others"].items() if "pass" not in str(k).lower()
                }
                if safe_others:
                    extras["metadata"] = safe_others

            detail_parts = [f"Registration signal detected on {domain}."]
            if extras.get("masked_recovery_email"):
                detail_parts.append(f"Recovery hint: {extras['masked_recovery_email']}")
            if extras.get("masked_recovery_phone"):
                detail_parts.append(f"Phone hint: {extras['masked_recovery_phone']}")

            findings.append(
                self.make_finding(
                    status=FindingStatus.FOUND,
                    confidence=Confidence.MEDIUM,
                    severity="low",
                    title=domain,
                    summary=" ".join(detail_parts),
                    evidence={
                        "service": item.get("name") or domain,
                        "domain": domain,
                        "source": "Holehe (indicative)",
                        **extras,
                    },
                    source_url=f"https://{domain}" if "." in domain else None,
                )
            )

        stats = {
            "total_modules": raw["total_modules"],
            "checked": len(results),
            "found": len(findings),
            "not_found": len(not_found),
            "rate_limited": len(rate_limited),
            "errors": raw["errors"],
            "timed_out": raw["timed_out"],
            "rate_limited_domains": sorted({str(r.get("domain") or r.get("name")) for r in rate_limited if r.get("domain") or r.get("name")})[:40],
            "not_found_domains": sorted({str(r.get("domain") or r.get("name")) for r in not_found if r.get("domain") or r.get("name")})[:60],
        }

        summary = (
            f"{len(findings)} registered signal(s) · {len(not_found)} negative · "
            f"{len(rate_limited)} rate-limited · {raw['errors']} failed"
            + (" (hit timeout cap)" if raw["timed_out"] else "")
        )

        status = FindingStatus.FOUND if findings else (
            FindingStatus.RATE_LIMITED if (rate_limited and not not_found) else FindingStatus.NOT_FOUND
        )
        return self.make_result(status=status, summary=summary, findings=findings, stats=stats)
