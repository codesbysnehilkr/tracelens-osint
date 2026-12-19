"""User-consented browser saved-login / domain list breach audit.

PRIVACY GUARANTEE:
- Any 'password', 'passcode', 'note', 'totp', or secret column in an uploaded CSV
  is immediately ignored and never stored, logged, or returned.
- Only unique normalized hostnames/domains are cross-referenced against XposedOrNot's
  free public breaches catalog (cached locally in SQLite for 24h).
"""

from __future__ import annotations

import csv
import io
import re
from typing import Any
from urllib.parse import urlparse

import httpx

from .erasure import lookup_service
from .modules.base import USER_AGENT
from .storage import Storage

BREACH_CATALOG_CACHE_KEY = "global:xposedornot:breaches_catalog_v1"
DOMAIN_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$")

# Two-part public suffixes common for Indian & global domains
TWO_PART_SUFFIXES = {
    "co.in",
    "ac.in",
    "edu.in",
    "gov.in",
    "nic.in",
    "org.in",
    "net.in",
    "res.in",
    "co.uk",
    "org.uk",
    "ac.uk",
    "com.au",
    "co.jp",
    "com.br",
    "co.nz",
}


def extract_root_domain(raw_value: str) -> str | None:
    text = (raw_value or "").strip().lower()
    if not text:
        return None
    if "://" in text:
        host = urlparse(text).hostname or ""
    else:
        host = text.split("/", 1)[0].split(":", 1)[0]
    host = host.strip(".").removeprefix("www.")
    if not host or "." not in host or not DOMAIN_RE.match(host):
        return None
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def parse_domains_only(csv_text: str) -> list[str]:
    """Extract strictly unique normalized domains from CSV or plain-text lines.

    Explicitly ignores password/note/username/totp columns!
    """
    text = (csv_text or "").strip()
    if not text:
        return []

    found: set[str] = set()
    # Check if input looks like CSV with headers (Chrome/Brave/Edge/Firefox/Bitwarden)
    first_line = text.splitlines()[0].lower()
    if "," in first_line and any(h in first_line for h in ("url", "domain", "hostname", "origin", "login_uri", "website")):
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            if not isinstance(row, dict):
                continue
            # Explicitly ONLY touch URL/domain-like columns — never touch password/username/note!
            for col, val in row.items():
                col_low = (col or "").strip().lower()
                if col_low in ("url", "domain", "hostname", "origin", "login_uri", "website", "site"):
                    dom = extract_root_domain(val or "")
                    if dom:
                        found.add(dom)
    else:
        # Plain text list of URLs or domains (one per line)
        for line in text.splitlines():
            # Strip anything after whitespace/comma just in case someone pasted `url,password`
            first_token = re.split(r"[\s,;]+", line.strip())[0]
            dom = extract_root_domain(first_token)
            if dom:
                found.add(dom)

    return sorted(found)[:2000]


async def get_breach_catalog(storage: Storage, force_refresh: bool = False) -> list[dict[str, Any]]:
    if not force_refresh:
        cached = storage.get_cache(BREACH_CATALOG_CACHE_KEY)
        if cached and isinstance(cached.get("items"), list):
            return cached["items"]

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(12.0, connect=3.5),
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        follow_redirects=True,
    ) as client:
        resp = await client.get("https://api.xposedornot.com/v1/breaches")
        resp.raise_for_status()
        data = resp.json()

    raw_items = data.get("exposedBreaches") or data.get("ExposedBreaches") or []
    items: list[dict[str, Any]] = []
    for entry in raw_items:
        if not isinstance(entry, dict):
            continue
        dom = extract_root_domain(str(entry.get("domain") or ""))
        if not dom:
            continue
        exposed_data = entry.get("exposedData") or []
        if isinstance(exposed_data, str):
            exposed_data = [x.strip() for x in exposed_data.split(";") if x.strip()]
        items.append(
            {
                "breach_id": entry.get("breachID") or entry.get("breach") or dom,
                "domain": dom,
                "breached_date": str(entry.get("breachedDate") or entry.get("xposed_date") or "Unknown"),
                "exposed_records": entry.get("exposedRecords") or 0,
                "exposed_data": exposed_data[:12],
                "password_risk": entry.get("passwordRisk"),
                "verified": entry.get("verified"),
                "industry": entry.get("industry"),
            }
        )

    # Cache catalog 24h locally so subsequent audits finish in milliseconds!
    storage.set_cache(BREACH_CATALOG_CACHE_KEY, "xposedornot_catalog", {"items": items}, ttl_minutes=1440)
    return items


async def audit_domains_against_breaches(
    csv_text: str, storage: Storage, force_refresh: bool = False
) -> dict[str, Any]:
    domains = parse_domains_only(csv_text)
    if not domains:
        raise ValueError("No valid URLs or domains found in input.")

    catalog = await get_breach_catalog(storage, force_refresh=force_refresh)
    by_domain: dict[str, list[dict[str, Any]]] = {}
    for entry in catalog:
        by_domain.setdefault(entry["domain"], []).append(entry)

    matches: list[dict[str, Any]] = []
    clean_count = 0
    for dom in domains:
        hits = by_domain.get(dom)
        if not hits:
            clean_count += 1
            continue
        svc_info = lookup_service(dom) or {}
        for h in hits:
            classes_low = " ".join(str(x).lower() for x in h["exposed_data"])
            has_pw = "password" in classes_low
            matches.append(
                {
                    "domain": dom,
                    "service_name": svc_info.get("name") or h["breach_id"],
                    "breach_id": h["breach_id"],
                    "breached_date": h["breached_date"],
                    "exposed_records": h["exposed_records"],
                    "exposed_data": h["exposed_data"],
                    "password_risk": h["password_risk"],
                    "has_password_exposure": has_pw,
                    "delete_url": svc_info.get("delete_url"),
                }
            )

    matches.sort(key=lambda x: (not x["has_password_exposure"], x["domain"]))
    return {
        "domains_scanned": len(domains),
        "breached_matches": len(matches),
        "clean_domains": clean_count,
        "catalog_size": len(catalog),
        "privacy_note": "Passwords, usernames, and notes were ignored and discarded immediately during parsing.",
        "matches": matches,
    }
