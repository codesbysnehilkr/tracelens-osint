from __future__ import annotations

from ..base import BaseCollector, CollectorContext
from ..trio_runner import run_trio_checks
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
            funcs = _load_ignorant_functions()
            active_cooldowns = (
                ctx.storage.get_active_cooldowns(scope=self.id) if ctx.storage else {}
            )
            raw = await run_trio_checks(
                funcs,
                lambda fn, client, out: fn(nat_num, cc, client, out),
                timeout_s=min(24, ctx.settings.module_timeout_seconds + 6),
                concurrency=2,
                delay_ms=max(300, ctx.settings.holehe_delay_ms),
                key_fn=lambda fn: f"{self.id}:{getattr(fn, '__name__', '')}",
                cooldowns=active_cooldowns,
            )
        except ImportError:
            return self.make_result(
                status=FindingStatus.SKIPPED,
                summary="Optional 'ignorant' package is not installed.",
            )

        if ctx.storage:
            for item in raw.get("newly_rate_limited", []):
                ctx.storage.set_cooldown(
                    item["key"],
                    self.id,
                    int(item["seconds"]),
                    reason=item.get("domain") or "",
                )
            for host, secs in raw.get("host_cooldowns", {}).items():
                ctx.storage.set_cooldown(
                    f"host:{host}",
                    "host",
                    int(secs),
                    reason=f"HTTP Retry-After/429 from {host}",
                )

        results: list[dict] = raw["results"]
        cooling_down: list[dict] = raw.get("cooling_down", [])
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
            "cooling_down": len(cooling_down),
            "errors": raw["errors"],
            "timed_out": raw["timed_out"],
            "rate_limited_domains": sorted({str(r.get("domain") or r.get("name")) for r in rate_limited if r.get("domain") or r.get("name")}),
            "cooling_down_domains": sorted({str(c.get("domain") or c.get("name")) for c in cooling_down if c.get("domain") or c.get("name")}),
            "not_found_domains": sorted({str(r.get("domain") or r.get("name")) for r in not_found if r.get("domain") or r.get("name")}),
        }

        cd_part = f" · {len(cooling_down)} cooling down" if cooling_down else ""
        summary = (
            f"{len(found)} signal(s) · {len(not_found)} negative · "
            f"{len(rate_limited)} rate-limited{cd_part} · {raw['errors']} failed"
            + (" (timed out)" if raw["timed_out"] else "")
        )
        status = (
            FindingStatus.FOUND
            if found
            else (
                FindingStatus.RATE_LIMITED
                if ((rate_limited or cooling_down) and not not_found)
                else (FindingStatus.ERROR if (raw["errors"] > 0 and not not_found and not rate_limited and not cooling_down) else FindingStatus.NOT_FOUND)
            )
        )
        return self.make_result(status=status, summary=summary, findings=findings, stats=stats)
