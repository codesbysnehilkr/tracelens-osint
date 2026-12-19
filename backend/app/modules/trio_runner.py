"""Shared async trio worker helper for Holehe & Ignorant collectors (eliminates duplicated boilerplate)."""

from __future__ import annotations

import asyncio
from typing import Callable

import httpx
import trio


async def _run_trio_batch(
    funcs: list[Callable],
    invoke: Callable,
    *,
    timeout_s: int,
    concurrency: int,
) -> dict:
    out: list[dict] = []
    errors = 0
    timed_out = False
    limiter = trio.CapacityLimiter(max(1, concurrency))

    async def worker(fn, client):
        nonlocal errors
        async with limiter:
            try:
                await invoke(fn, client, out)
            except Exception:
                errors += 1

    limits = httpx.Limits(
        max_connections=max(6, concurrency),
        max_keepalive_connections=max(4, concurrency),
    )
    client_timeout = httpx.Timeout(6.5, connect=2.8)
    async with httpx.AsyncClient(
        limits=limits, timeout=client_timeout, follow_redirects=True
    ) as client:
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


async def run_trio_checks(
    funcs: list[Callable],
    invoke: Callable,
    *,
    timeout_s: int,
    concurrency: int,
) -> dict:
    async def _entry() -> dict:
        return await _run_trio_batch(
            funcs, invoke, timeout_s=timeout_s, concurrency=concurrency
        )

    return await asyncio.to_thread(trio.run, _entry)
