from __future__ import annotations

from types import SimpleNamespace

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
        email = target.normalized
        funcs = _load_holehe_functions()
        active_cooldowns = (
            ctx.storage.get_active_cooldowns(scope=self.id) if ctx.storage else {}
        )
        raw = await run_trio_checks(
            funcs,
            lambda fn, client, out: fn(email, client, out),
            timeout_s=ctx.settings.holehe_timeout_seconds,
            concurrency=ctx.settings.holehe_concurrency,
            delay_ms=ctx.settings.holehe_delay_ms,
            key_fn=lambda fn: f"{self.id}:{getattr(fn, '__name__', '')}",
            cooldowns=active_cooldowns,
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

        rl_domains = sorted(
            {
                str(r.get("domain") or r.get("name"))
                for r in rate_limited
                if r.get("domain") or r.get("name")
            }
        )[:120]
        cd_domains = sorted(
            {str(c.get("domain") or c.get("name")) for c in cooling_down if c.get("domain") or c.get("name")}
        )[:120]

        stats = {
            "total_modules": raw["total_modules"],
            "checked": len(results),
            "found": len(findings),
            "not_found": len(not_found),
            "rate_limited": len(rate_limited),
            "cooling_down": len(cooling_down),
            "errors": raw["errors"],
            "timed_out": raw["timed_out"],
            "rate_limited_domains": rl_domains,
            "cooling_down_domains": cd_domains,
            "not_found_domains": sorted({str(r.get("domain") or r.get("name")) for r in not_found if r.get("domain") or r.get("name")})[:60],
        }

        cd_part = f" · {len(cooling_down)} cooling down" if cooling_down else ""
        summary = (
            f"{len(findings)} registered signal(s) · {len(not_found)} negative · "
            f"{len(rate_limited)} rate-limited{cd_part} · {raw['errors']} failed"
            + (" (hit timeout cap)" if raw["timed_out"] else "")
        )

        status = FindingStatus.FOUND if findings else (
            FindingStatus.RATE_LIMITED if ((rate_limited or cooling_down) and not not_found) else FindingStatus.NOT_FOUND
        )
        return self.make_result(status=status, summary=summary, findings=findings, stats=stats)
