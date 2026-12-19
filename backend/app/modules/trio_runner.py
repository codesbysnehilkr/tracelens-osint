"""Shared async trio worker helper for Holehe & Ignorant collectors.

Enforces polite concurrency, non-consecutive inter-request pacing with jitter,
and Retry-After / HTTP 429 cooldown recording so TraceLens respects target limits.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import random
import time
from typing import Callable, Optional

import httpx
import trio

DEFAULT_RATE_LIMIT_COOLDOWN_S = 900
_MIN_COOLDOWN_S = 60
_MAX_COOLDOWN_S = 86400


def parse_retry_after(value: Optional[str], default_s: int = DEFAULT_RATE_LIMIT_COOLDOWN_S) -> int:
    if not value:
        return default_s
    text = value.strip()
    try:
        secs = int(float(text))
        return max(_MIN_COOLDOWN_S, min(_MAX_COOLDOWN_S, secs))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = int((dt - datetime.now(timezone.utc)).total_seconds())
        return max(_MIN_COOLDOWN_S, min(_MAX_COOLDOWN_S, delta))
    except (TypeError, ValueError):
        return default_s


def _match_host_cooldown(domain: str, host_retry_after: dict[str, int]) -> int:
    dom = (domain or "").strip().lower()
    if not dom:
        return 0
    best = 0
    for host, secs in host_retry_after.items():
        if host == dom or host.endswith("." + dom) or dom.endswith("." + host):
            if secs > best:
                best = secs
    return best


async def _run_trio_batch(
    funcs: list[Callable],
    invoke: Callable,
    *,
    timeout_s: int,
    concurrency: int,
    delay_ms: int = 450,
    key_fn: Optional[Callable[[Callable], str]] = None,
    cooldowns: Optional[dict[str, dict]] = None,
) -> dict:
    out: list[dict] = []
    cooling_down: list[dict] = []
    newly_rate_limited: list[dict] = []
    host_retry_after: dict[str, int] = {}
    errors = 0
    timed_out = False

    now_wall = int(time.time())
    active_cooldowns = cooldowns or {}
    to_run: list[Callable] = []
    for fn in funcs:
        key = key_fn(fn) if key_fn else getattr(fn, "__name__", "")
        cd = active_cooldowns.get(key)
        if cd and int(cd.get("retry_after_ts", 0)) > now_wall:
            cooling_down.append(
                {
                    "key": key,
                    "name": getattr(fn, "__name__", key),
                    "domain": cd.get("reason") or getattr(fn, "__name__", key),
                    "retry_after_ts": int(cd["retry_after_ts"]),
                }
            )
        else:
            to_run.append(fn)

    random.shuffle(to_run)

    limiter = trio.CapacityLimiter(max(1, concurrency))
    pace_lock = trio.Lock()
    next_launch_at = 0.0
    base_delay_s = max(0.0, delay_ms / 1000.0)

    async def _on_response(response: httpx.Response) -> None:
        status = response.status_code
        retry_hdr = response.headers.get("retry-after")
        if status == 429 or (status == 503 and retry_hdr):
            secs = parse_retry_after(retry_hdr)
            host = (response.url.host or "").lower()
            if host:
                prev = host_retry_after.get(host, 0)
                if secs > prev:
                    host_retry_after[host] = secs

    async def worker(fn, client):
        nonlocal errors, next_launch_at
        async with limiter:
            if base_delay_s > 0:
                async with pace_lock:
                    now = trio.current_time()
                    wait_for = next_launch_at - now
                    if wait_for > 0:
                        await trio.sleep(wait_for)
                    jitter = random.uniform(0.65, 1.35)
                    next_launch_at = trio.current_time() + (base_delay_s * jitter)
            before = len(out)
            try:
                await invoke(fn, client, out)
            except Exception:
                errors += 1
                return
            key = key_fn(fn) if key_fn else getattr(fn, "__name__", "")
            for item in out[before:]:
                if item.get("rateLimit") is True:
                    domain = str(item.get("domain") or item.get("name") or getattr(fn, "__name__", "")).lower()
                    cd_s = max(
                        DEFAULT_RATE_LIMIT_COOLDOWN_S,
                        _match_host_cooldown(domain, host_retry_after),
                    )
                    newly_rate_limited.append(
                        {"key": key, "domain": domain, "seconds": cd_s}
                    )

    if to_run:
        limits = httpx.Limits(
            max_connections=max(4, concurrency),
            max_keepalive_connections=max(2, concurrency),
        )
        client_timeout = httpx.Timeout(8.0, connect=3.5)
        async with httpx.AsyncClient(
            limits=limits,
            timeout=client_timeout,
            follow_redirects=True,
            event_hooks={"response": [_on_response]},
        ) as client:
            with trio.move_on_after(timeout_s) as scope:
                async with trio.open_nursery() as nursery:
                    for fn in to_run:
                        nursery.start_soon(worker, fn, client)
            if scope.cancelled_caught:
                timed_out = True

    return {
        "results": out,
        "cooling_down": cooling_down,
        "newly_rate_limited": newly_rate_limited,
        "host_cooldowns": host_retry_after,
        "errors": errors,
        "total_modules": len(funcs),
        "attempted": len(to_run),
        "timed_out": timed_out,
    }


async def run_trio_checks(
    funcs: list[Callable],
    invoke: Callable,
    *,
    timeout_s: int,
    concurrency: int,
    delay_ms: int = 450,
    key_fn: Optional[Callable[[Callable], str]] = None,
    cooldowns: Optional[dict[str, dict]] = None,
) -> dict:
    async def _entry() -> dict:
        return await _run_trio_batch(
            funcs,
            invoke,
            timeout_s=timeout_s,
            concurrency=concurrency,
            delay_ms=delay_ms,
            key_fn=key_fn,
            cooldowns=cooldowns,
        )

    return await asyncio.to_thread(trio.run, _entry)
