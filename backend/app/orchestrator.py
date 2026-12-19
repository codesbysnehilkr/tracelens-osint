from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any, Callable, Optional

import httpx

from .config import get_settings
from .correlator import build_identity_graph
from .models import (
    AuthTier,
    FindingStatus,
    IdentifierType,
    ModuleInfo,
    ModuleResult,
    NormalizedTarget,
    ScanRecord,
    utc_now_iso,
)
from .modules.base import USER_AGENT, BaseCollector, CollectorContext
from .modules.email.dns_security import DnsSecurityCollector
from .modules.email.emailrep import EmailRepCollector
from .modules.email.github_public import GitHubPublicCollector
from .modules.email.gravatar import GravatarCollector
from .modules.email.holehe_checks import HoleheCollector
from .modules.email.hudsonrock import HudsonRockCollector
from .modules.email.leakcheck_public import LeakCheckPublicCollector
from .modules.email.openpgp import OpenPgpCollector
from .modules.email.search_dorks import EmailDorksCollector
from .modules.email.sherlock_pivot import SherlockPivotCollector
from .modules.email.socialscan_checks import SocialscanCollector
from .modules.email.syntax_provider import SyntaxProviderCollector
from .modules.email.tls_ocsp_cli import TlsOcspCliCollector
from .modules.email.whois_cli import WhoisCliCollector
from .modules.email.xposedornot import XposedOrNotCollector
from .modules.phone.carrier_api import build_carrier_collectors
from .modules.phone.ignorant_checks import IgnorantCollector
from .modules.phone.phone_exposure_links import PhoneExposureLinksCollector
from .modules.phone.phoneinfoga_cli import PhoneInfogaCliCollector
from .modules.phone.telecom_metadata import TelecomMetadataCollector
from .scoring import compute_score_and_remediation
from .storage import Storage

EventCallback = Callable[[dict[str, Any]], Any]


def build_registry() -> list[BaseCollector]:
    return [
        # Email collectors (100% free, open-source CLI, or optional free-tier keys)
        SyntaxProviderCollector(),
        DnsSecurityCollector(),
        WhoisCliCollector(),
        TlsOcspCliCollector(),
        XposedOrNotCollector(),
        LeakCheckPublicCollector(),
        HudsonRockCollector(),
        GravatarCollector(),
        OpenPgpCollector(),
        GitHubPublicCollector(),
        EmailRepCollector(),
        HoleheCollector(),
        SocialscanCollector(),
        SherlockPivotCollector(),
        EmailDorksCollector(),
        # Phone collectors (100% free, open-source CLI, or optional free-tier keys)
        TelecomMetadataCollector(),
        IgnorantCollector(),
        PhoneInfogaCliCollector(),
        *build_carrier_collectors(),
        PhoneExposureLinksCollector(),
    ]


class ScanOrchestrator:
    def __init__(self, storage: Storage) -> None:
        self.storage = storage
        self.collectors: list[BaseCollector] = build_registry()
        self._collector_map: dict[str, BaseCollector] = {c.id: c for c in self.collectors}
        self._active_scans: dict[str, asyncio.Task] = {}
        self._subscribers: dict[str, list[asyncio.Queue]] = {}
        self._cancel_events: dict[str, asyncio.Event] = {}

    def list_modules(self, target_type: Optional[IdentifierType] = None) -> list[ModuleInfo]:
        settings = get_settings()
        items = []
        for c in self.collectors:
            if target_type and target_type not in c.target_types:
                continue
            items.append(c.info(settings))
        return items

    def select_collectors(
        self, target_type: IdentifierType, enabled_modules: Optional[list[str]]
    ) -> list[BaseCollector]:
        available = [c for c in self.collectors if target_type in c.target_types]
        if enabled_modules is None:
            return [c for c in available if c.default_enabled]
        allowed = set(enabled_modules)
        return [c for c in available if c.id in allowed]

    def subscribe(self, scan_id: str) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue()
        self._subscribers.setdefault(scan_id, []).append(queue)
        return queue

    def unsubscribe(self, scan_id: str, queue: asyncio.Queue) -> None:
        queues = self._subscribers.get(scan_id)
        if not queues:
            return
        if queue in queues:
            queues.remove(queue)
        if not queues:
            self._subscribers.pop(scan_id, None)

    async def _emit(self, scan_id: str, event: str, data: dict[str, Any]) -> None:
        payload = {"event": event, "data": data}
        for q in list(self._subscribers.get(scan_id, [])):
            await q.put(payload)

    def is_running(self, scan_id: str) -> bool:
        task = self._active_scans.get(scan_id)
        return bool(task and not task.done())

    def cancel_scan(self, scan_id: str) -> bool:
        ev = self._cancel_events.get(scan_id)
        if ev:
            ev.set()
            return True
        return False

    def start_scan(
        self,
        target: NormalizedTarget,
        enabled_modules: Optional[list[str]] = None,
        use_cache: bool = True,
    ) -> ScanRecord:
        scan_id = str(uuid.uuid4())
        selected = self.select_collectors(target.target_type, enabled_modules)
        if not selected:
            raise ValueError("Select at least one collector module to run.")

        scan = ScanRecord(
            id=scan_id,
            target_raw=target.raw_input,
            target_normalized=target.normalized,
            target_masked=target.masked,
            target_type=target.target_type,
            status="running",
            modules_total=len(selected),
            modules_completed=0,
            normalized_details=target.details,
        )
        self.storage.save_scan(scan)

        cancel_event = asyncio.Event()
        self._cancel_events[scan_id] = cancel_event
        task = asyncio.create_task(
            self._execute_scan(scan, target, selected, use_cache, cancel_event)
        )
        self._active_scans[scan_id] = task
        return scan

    async def _run_one(
        self,
        collector: BaseCollector,
        target: NormalizedTarget,
        ctx: CollectorContext,
        use_cache: bool,
        cancel_event: asyncio.Event,
    ) -> ModuleResult:
        started = time.perf_counter()

        if cancel_event.is_set():
            return collector.make_result(
                status=FindingStatus.SKIPPED,
                summary="Skipped because the scan was cancelled.",
            )

        if collector.auth_tier == AuthTier.FREE_TIER_KEY and not collector.is_configured(
            ctx.settings
        ):
            return collector.make_result(
                status=FindingStatus.NEEDS_API_KEY,
                summary=(
                    f"Optional free-tier key ({collector.env_key}) not configured. "
                    "Add it in Settings & Free Keys to enable live lookups."
                ),
            )

        _per_check_cooldown = collector.id in ("email_holehe", "phone_ignorant")
        if not _per_check_cooldown and collector.auth_tier != AuthTier.OFFLINE:
            cd = self.storage.get_active_cooldown(f"collector:{collector.id}")
            if cd:
                rem_s = max(1, int(cd["retry_after_ts"]) - int(time.time()))
                rem_min = max(1, (rem_s + 59) // 60)
                return collector.make_result(
                    status=FindingStatus.RATE_LIMITED,
                    summary=f"Cooling down after prior rate limit; eligible again in ~{rem_min} min.",
                    stats={"cooling_down": True, "retry_after_ts": int(cd["retry_after_ts"])},
                )

        cache_key = f"{collector.id}:{target.target_type.value}:{target.normalized}"
        if (
            use_cache
            and collector.auth_tier != AuthTier.OFFLINE
            and ctx.settings.cache_ttl_minutes > 0
        ):
            cached = self.storage.get_cache(cache_key)
            if cached:
                res = ModuleResult.model_validate(cached)
                res.cached = True
                res.duration_ms = int((time.perf_counter() - started) * 1000)
                return res

        timeout_s = (
            ctx.settings.holehe_timeout_seconds
            if collector.id == "email_holehe"
            else ctx.settings.module_timeout_seconds
        )
        try:
            res = await asyncio.wait_for(collector.run(target, ctx), timeout=timeout_s + 2)
        except asyncio.TimeoutError:
            res = collector.make_result(
                status=FindingStatus.ERROR,
                summary=f"Timed out after {timeout_s}s while querying external source.",
                error_message="timeout",
            )
        except asyncio.CancelledError:
            res = collector.make_result(
                status=FindingStatus.SKIPPED,
                summary="Cancelled by user.",
            )
        except Exception as exc:
            res = collector.make_result(
                status=FindingStatus.ERROR,
                summary=f"Collector error: {type(exc).__name__}",
                error_message=str(exc)[:240],
            )

        res.duration_ms = int((time.perf_counter() - started) * 1000)

        if (
            not _per_check_cooldown
            and collector.auth_tier != AuthTier.OFFLINE
            and res.status == FindingStatus.RATE_LIMITED
        ):
            self.storage.set_cooldown(
                f"collector:{collector.id}",
                "collector",
                900,
                res.summary[:160],
            )

        # Cache deterministic/completed non-error responses (skip offline/error/rate-limit)
        if (
            use_cache
            and collector.auth_tier != AuthTier.OFFLINE
            and ctx.settings.cache_ttl_minutes > 0
            and res.status in (FindingStatus.FOUND, FindingStatus.NOT_FOUND, FindingStatus.INFO)
        ):
            self.storage.set_cache(
                cache_key,
                collector.id,
                res.model_dump(mode="json"),
                ctx.settings.cache_ttl_minutes,
            )

        return res

    async def _execute_scan(
        self,
        scan: ScanRecord,
        target: NormalizedTarget,
        collectors: list[BaseCollector],
        use_cache: bool,
        cancel_event: asyncio.Event,
    ) -> None:
        settings = get_settings()
        t0 = time.perf_counter()
        module_results: list[ModuleResult] = []
        all_findings = []

        try:
            await self._emit(
                scan.id,
                "scan_started",
                {
                    "scan_id": scan.id,
                    "modules": [c.info(settings).model_dump(mode="json") for c in collectors],
                },
            )

            limits = httpx.Limits(max_connections=28, max_keepalive_connections=14)
            timeout = httpx.Timeout(settings.module_timeout_seconds, connect=3.0)
            headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}

            async with httpx.AsyncClient(
                limits=limits, timeout=timeout, headers=headers, follow_redirects=True
            ) as client:
                ctx = CollectorContext(client=client, settings=settings, storage=self.storage)

                async def run_and_stream(c: BaseCollector) -> ModuleResult:
                    await self._emit(
                        scan.id,
                        "module_started",
                        {"module_id": c.id, "module_name": c.name},
                    )
                    res = await self._run_one(c, target, ctx, use_cache, cancel_event)
                    await self._emit(
                        scan.id,
                        "module_completed",
                        {"result": res.model_dump(mode="json")},
                    )
                    return res

                # Run concurrently; Holehe manages its own internal limiter
                tasks = [asyncio.create_task(run_and_stream(c)) for c in collectors]
                completed = 0
                for coro in asyncio.as_completed(tasks):
                    res = await coro
                    module_results.append(res)
                    all_findings.extend(res.findings)
                    completed += 1
                    scan.modules_completed = completed

            # Keep display order matching registry order
            order = {c.id: idx for idx, c in enumerate(collectors)}
            module_results.sort(key=lambda r: order.get(r.module_id, 999))

            score, risk_level, breakdown, remediations, counts = (
                compute_score_and_remediation(target.target_type, all_findings, module_results)
            )
            scan.module_results = module_results
            scan.findings = all_findings
            scan.identity_graph = build_identity_graph(
                target.normalized, target.target_type, all_findings, target.details
            )
            scan.exposure_score = score
            scan.risk_level = risk_level
            scan.score_breakdown = breakdown
            scan.remediations = remediations
            scan.breach_count = counts["breach_count"]
            scan.infostealer_count = counts["infostealer_count"]
            scan.account_count = counts["account_count"]
            scan.duration_ms = int((time.perf_counter() - t0) * 1000)
            scan.completed_at = utc_now_iso()
            scan.status = "cancelled" if cancel_event.is_set() else "completed"

            self.storage.save_scan(scan)
            await self._emit(
                scan.id,
                "scan_completed",
                {"scan": scan.model_dump(mode="json")},
            )
        except Exception as exc:
            scan.status = "failed"
            scan.completed_at = utc_now_iso()
            scan.duration_ms = int((time.perf_counter() - t0) * 1000)
            self.storage.save_scan(scan)
            await self._emit(
                scan.id,
                "scan_failed",
                {"scan_id": scan.id, "error": str(exc)},
            )
        finally:
            self._active_scans.pop(scan.id, None)
            self._cancel_events.pop(scan.id, None)
