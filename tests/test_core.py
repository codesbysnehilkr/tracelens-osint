from __future__ import annotations

import json
import sys
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app.config import Settings
from backend.app.models import (
    Finding,
    FindingCategory,
    FindingStatus,
    IdentifierType,
    ModuleResult,
    ScanRecord,
)
from backend.app.modules.base import CollectorContext
from backend.app.modules.email.hudsonrock import HudsonRockCollector
from backend.app.modules.email.leakcheck_public import LeakCheckPublicCollector
from backend.app.modules.email.xposedornot import XposedOrNotCollector
from backend.app.modules.phone.phone_exposure_links import PhoneExposureLinksCollector
from backend.app.modules.phone.telecom_metadata import TelecomMetadataCollector
from backend.app.normalize import detect_identifier_type, normalize_email, normalize_phone
from backend.app.reporting import export_csv, export_html_report, export_json
from backend.app.scoring import compute_score_and_remediation
from backend.app.storage import Storage


def test_detect_and_normalize_email_gmail_alias():
    assert detect_identifier_type("Alice.Smith+news@gmail.com") == IdentifierType.EMAIL
    res = normalize_email("Alice.Smith+news@gmail.com")
    assert res.normalized == "alice.smith+news@gmail.com"
    assert res.details["canonical_hint"] == "alicesmith@gmail.com"
    assert res.details["alias_note"] is not None
    assert len(res.details["sha256_hash"]) == 64
    assert len(res.details["md5_hash"]) == 32


def test_detect_and_normalize_email_invalid():
    with pytest.raises(ValueError):
        normalize_email("not-an-email")
    with pytest.raises(ValueError):
        normalize_email("bad..dots@example.com")


def test_detect_and_normalize_phone():
    assert detect_identifier_type("+1 415 555 2671") == IdentifierType.PHONE
    res = normalize_phone("+1 415 555 2671")
    assert res.normalized == "+14155552671"
    assert res.details["region_code"] == "US"
    assert res.details["country_code"] == "+1"
    assert res.details["is_valid"] is True


@pytest.mark.asyncio
async def test_xposedornot_collector_parses_breaches_and_analytics():
    def handler(request: httpx.Request) -> httpx.Response:
        if "/v1/check-email/" in str(request.url):
            return httpx.Response(200, json={"breaches": [["ExampleBreach"]], "status": "success"})
        if "/v1/breach-analytics" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "ExposedBreaches": {
                        "breaches_details": [
                            {
                                "breach": "ExampleBreach",
                                "details": "Test incident summary.",
                                "xposed_data": "Email addresses;Passwords",
                                "xposed_date": "2023",
                                "password_risk": "hardtocrack",
                                "xposed_records": 50000,
                            }
                        ]
                    }
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        ctx = CollectorContext(client=client, settings=Settings())
        target = normalize_email("alice@example.com")
        res = await XposedOrNotCollector().run(target, ctx)

    assert res.status == FindingStatus.FOUND
    assert len(res.findings) == 1
    assert res.findings[0].severity == "high"
    assert "Passwords" in res.findings[0].data_classes


@pytest.mark.asyncio
async def test_leakcheck_public_handles_not_found_and_found():
    def not_found_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"success": False, "error": "Not found"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(not_found_handler)) as client:
        ctx = CollectorContext(client=client, settings=Settings())
        res = await LeakCheckPublicCollector().run(normalize_email("clean@example.com"), ctx)
    assert res.status == FindingStatus.NOT_FOUND

    def found_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "success": True,
                "found": 2,
                "fields": ["email", "password"],
                "sources": [{"name": "ExampleBreach", "date": "2022-05"}],
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(found_handler)) as client:
        ctx = CollectorContext(client=client, settings=Settings())
        res = await LeakCheckPublicCollector().run(normalize_email("alice@example.com"), ctx)
    assert res.status == FindingStatus.FOUND
    assert res.findings[0].title == "ExampleBreach"


@pytest.mark.asyncio
async def test_hudsonrock_redacts_passwords_completely():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "stealers": [
                    {
                        "date_compromised": "2024-01-10T00:00:00Z",
                        "stealer_family": "RedLine",
                        "operating_system": "Windows 11",
                        "top_passwords": ["SUPER_SECRET_NEVER_LEAK"],
                        "top_logins": ["alice@example.com"],
                        "total_corporate_services": 1,
                        "total_user_services": 12,
                    }
                ]
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        ctx = CollectorContext(client=client, settings=Settings())
        res = await HudsonRockCollector().run(normalize_email("alice@example.com"), ctx)

    assert res.status == FindingStatus.FOUND
    serialized = json.dumps(res.model_dump(mode="json"))
    assert "SUPER_SECRET_NEVER_LEAK" not in serialized
    assert "top_passwords" not in serialized
    assert res.findings[0].evidence["credentials_redacted"] is True


@pytest.mark.asyncio
async def test_phone_offline_collectors():
    target = normalize_phone("+1 415 555 2671")
    async with httpx.AsyncClient() as client:
        ctx = CollectorContext(client=client, settings=Settings())
        meta = await TelecomMetadataCollector().run(target, ctx)
        pivots = await PhoneExposureLinksCollector().run(target, ctx)

    assert meta.status in (FindingStatus.INFO, FindingStatus.FOUND)
    assert meta.findings[0].evidence["region_code"] == "US"
    assert pivots.stats["links"] >= 5


def test_scoring_deduplicates_breaches():
    f1 = Finding(
        module_id="email_xposedornot",
        module_name="XposedOrNot",
        category=FindingCategory.BREACH,
        status=FindingStatus.FOUND,
        severity="high",
        title="ExampleBreach",
        summary="hit 1",
        evidence={"breach_name": "ExampleBreach"},
        data_classes=["Passwords"],
    )
    f2 = Finding(
        module_id="email_leakcheck_public",
        module_name="LeakCheck",
        category=FindingCategory.BREACH,
        status=FindingStatus.FOUND,
        severity="medium",
        title="Example Breach",
        summary="hit 2",
        evidence={"breach_name": "Example Breach"},
        data_classes=["Email addresses"],
    )
    score, level, breakdown, rems, counts = compute_score_and_remediation(
        IdentifierType.EMAIL, [f1, f2], []
    )
    assert counts["breach_count"] == 1
    assert score > 0
    assert level in ("Low", "Moderate", "High", "Critical")
    assert len(rems) >= 1


def test_exports_escape_html_and_csv_formulas():
    scan = ScanRecord(
        id="12345678-test",
        target_raw="user@example.com",
        target_normalized="user@example.com",
        target_masked="u**r@example.com",
        target_type=IdentifierType.EMAIL,
        status="completed",
        exposure_score=42,
        risk_level="Moderate",
        findings=[
            Finding(
                module_id="m1",
                module_name="TestMod",
                category=FindingCategory.BREACH,
                status=FindingStatus.FOUND,
                severity="high",
                title="=CMD|'/C calc'!A0",
                summary="<script>alert(1)</script>",
            )
        ],
    )
    csv_text = export_csv(scan)
    assert "'=CMD|'/C calc'!A0" in csv_text

    html_text = export_html_report(scan)
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text

    parsed_json = json.loads(export_json(scan))
    assert parsed_json["exposure_score"] == 42


def test_storage_crud_and_cache(tmp_path):
    store = Storage(db_path=tmp_path / "test.db")
    scan = ScanRecord(
        id="scan-1",
        target_raw="a@b.com",
        target_normalized="a@b.com",
        target_masked="a*@b.com",
        target_type=IdentifierType.EMAIL,
        status="completed",
    )
    store.save_scan(scan)
    assert len(store.list_scans()) == 1
    assert store.get_scan("scan-1").target_normalized == "a@b.com"

    store.set_cache("k1", "m1", {"ok": True}, ttl_minutes=5)
    assert store.get_cache("k1") == {"ok": True}
    assert store.clear_cache() == 1
    assert store.get_cache("k1") is None

    assert store.delete_scan("scan-1") is True
    assert store.get_scan("scan-1") is None


def test_api_consent_gate_and_static_ui():
    from backend.app.main import app

    client = TestClient(app)

    r_home = client.get("/")
    assert r_home.status_code == 200
    assert "TraceLens" in r_home.text
    assert "X-Content-Type-Options" in r_home.headers

    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    r_modules = client.get("/api/modules")
    assert r_modules.status_code == 200
    assert len(r_modules.json()["modules"]) >= 12

    r_detect = client.post("/api/detect", json={"value": "+91 98765 43210"})
    assert r_detect.status_code == 200
    assert r_detect.json()["detected"] == "phone"

    # Must reject scan without authorization checkbox
    r_unauth = client.post(
        "/api/scans",
        json={"target": "alice@example.com", "authorized_confirmed": False},
    )
    assert r_unauth.status_code == 400

    # Verify /api/tools detects Python-installed OSINT tools on every OS,
    # and Unix system binaries (whois/openssl/dig) on macOS/Linux hosts.
    r_tools = client.get("/api/tools")
    assert r_tools.status_code == 200
    tool_map = {t["name"]: t["installed"] for t in r_tools.json()["tools"]}
    for expected in ("holehe", "ignorant", "socialscan", "sherlock"):
        assert tool_map[expected] is True, f"Missing Python CLI tool: {expected}"
    if sys.platform != "win32":
        for unix_tool in ("whois", "openssl", "dig"):
            assert tool_map[unix_tool] is True, f"Missing system tool: {unix_tool}"


@pytest.mark.asyncio
async def test_cli_collectors_mocked_and_safe(monkeypatch):
    from backend.app.modules.cli_utils import SubprocessResult
    from backend.app.modules.email import sherlock_pivot, socialscan_checks, tls_ocsp_cli, whois_cli
    from backend.app.modules.phone import phoneinfoga_cli

    # 1. WHOIS skips consumer webmail & parses custom domain
    async with httpx.AsyncClient() as client:
        ctx = CollectorContext(client=client, settings=Settings())
        skip_res = await whois_cli.WhoisCliCollector().run(normalize_email("a@gmail.com"), ctx)
        assert skip_res.status == FindingStatus.SKIPPED

        async def fake_whois(binary, args, **kwargs):
            return SubprocessResult(
                0,
                "Registrar: Example Registrar LLC\nCreation Date: 2010-05-01T00:00:00Z\nName Server: ns1.example.com\n",
                "",
            )

        monkeypatch.setattr(whois_cli, "resolve_binary", lambda _: "/usr/bin/whois")
        monkeypatch.setattr(whois_cli, "run_safe_exec", fake_whois)
        ok_whois = await whois_cli.WhoisCliCollector().run(normalize_email("a@example.com"), ctx)
        assert ok_whois.status == FindingStatus.INFO
        assert ok_whois.findings[0].evidence["registrar"] == "Example Registrar LLC"

        # 2. Sherlock parses [+] hits cleanly
        async def fake_sherlock(binary, args, **kwargs):
            return SubprocessResult(0, "[+] GitHub: https://github.com/alice\n", "")

        monkeypatch.setattr(sherlock_pivot, "resolve_binary", lambda _: "/usr/bin/sherlock")
        monkeypatch.setattr(sherlock_pivot, "run_safe_exec", fake_sherlock)
        ok_sh = await sherlock_pivot.SherlockPivotCollector().run(normalize_email("alice@example.com"), ctx)
        assert ok_sh.status == FindingStatus.FOUND
        assert ok_sh.findings[0].confidence.value == "low"

        # 3. Socialscan JSON parser
        async def fake_socialscan(binary, args, **kwargs):
            out_idx = args.index("--json") + 1
            Path(args[out_idx]).write_text(
                json.dumps(
                    {
                        "alice@example.com": {
                            "GitHub": {
                                "available": False,
                                "valid": True,
                                "success": True,
                                "message": "Email already taken",
                                "link": "https://github.com",
                            },
                            "Tumblr": {
                                "available": True,
                                "valid": True,
                                "success": True,
                                "message": "Available",
                                "link": "",
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            return SubprocessResult(0, "", "")

        monkeypatch.setattr(socialscan_checks, "resolve_binary", lambda _: "/usr/bin/socialscan")
        monkeypatch.setattr(socialscan_checks, "run_safe_exec", fake_socialscan)
        ok_ss = await socialscan_checks.SocialscanCollector().run(normalize_email("alice@example.com"), ctx)
        assert ok_ss.status == FindingStatus.FOUND
        assert ok_ss.stats["registered"] == 1
        assert ok_ss.stats["available"] == 1

        # 4. PhoneInfoga degrades cleanly when binary missing
        monkeypatch.setattr(phoneinfoga_cli, "resolve_binary", lambda _: None)
        skip_pi = await phoneinfoga_cli.PhoneInfogaCliCollector().run(normalize_phone("+14155552671"), ctx)
        assert skip_pi.status == FindingStatus.SKIPPED

        # 5. TLS/OCSP skips consumer providers
        skip_tls = await tls_ocsp_cli.TlsOcspCliCollector().run(normalize_email("a@gmail.com"), ctx)
        assert skip_tls.status == FindingStatus.SKIPPED


@pytest.mark.asyncio
async def test_india_first_defaults_and_enrichments(monkeypatch):
    from backend.app.modules.cli_utils import SubprocessResult
    from backend.app.modules.email import whois_cli

    # Default phone region is IN (+91): handles 10-digit & 0-prefixed Indian numbers
    p1 = normalize_phone("9820098200")
    p2 = normalize_phone("09820098200")
    assert p1.normalized == "+919820098200"
    assert p2.normalized == "+919820098200"
    assert p1.details["region_code"] == "IN"

    # Indian academic & consumer email providers
    acad = normalize_email("student@iitb.ac.in")
    assert "Indian Academic" in acad.details["provider"]
    rediff = normalize_email("someone@rediffmail.com")
    assert "Rediffmail" in rediff.details["provider"]

    # Telecom metadata formats IST + Vi merger + MNP note
    async with httpx.AsyncClient() as client:
        ctx = CollectorContext(client=client, settings=Settings())
        meta = await TelecomMetadataCollector().run(p1, ctx)
        ev = meta.findings[0].evidence
        assert any("Asia/Kolkata" in t for t in ev["timezones"])
        assert "Vi (Vodafone Idea" in ev["original_carrier"]
        assert "MNP" in ev["porting_note"]

        pivots = await PhoneExposureLinksCollector().run(p1, ctx)
        urls = [f.source_url or "" for f in pivots.findings]
        assert any("sancharsaathi.gov.in" in u for u in urls)
        assert any("cybercrime.gov.in" in u for u in urls)
        assert "09820098200" in pivots.findings[0].evidence["formats_prepared"]

        # .in domains query NIXI directly
        captured = {}

        async def capture_whois(binary, args, **kwargs):
            captured["args"] = args
            return SubprocessResult(
                0,
                "Registrar: ERNET India\nRegistrant Organization: IIT Bombay\n",
                "",
            )

        monkeypatch.setattr(whois_cli, "resolve_binary", lambda _: "/usr/bin/whois")
        monkeypatch.setattr(whois_cli, "run_safe_exec", capture_whois)
        wres = await whois_cli.WhoisCliCollector().run(acad, ctx)
        assert wres.status == FindingStatus.INFO
        assert captured["args"] == ["-h", "whois.nixiregistry.in", "iitb.ac.in"]


def test_identity_graph_correlates_across_sources():
    from backend.app.correlator import build_identity_graph

    findings = [
        Finding(
            module_id="email_gravatar",
            module_name="Gravatar",
            category=FindingCategory.PROFILE,
            status=FindingStatus.FOUND,
            title="Gravatar",
            summary="profile",
            evidence={
                "display_name": "Aarav Verma",
                "location": "Chandigarh, India",
                "verified_accounts": [{"service": "LinkedIn", "url": "https://linkedin.com/in/aarav"}],
            },
        ),
        Finding(
            module_id="email_github",
            module_name="GitHub",
            category=FindingCategory.PROFILE,
            status=FindingStatus.FOUND,
            title="GitHub",
            summary="user",
            evidence={"username": "aaravdev", "author_names": ["Aarav Verma"], "profile_url": "https://github.com/aaravdev"},
        ),
        Finding(
            module_id="email_holehe",
            module_name="Holehe",
            category=FindingCategory.ACCOUNT,
            status=FindingStatus.FOUND,
            title="spotify.com",
            summary="reg",
            evidence={
                "domain": "spotify.com",
                "masked_recovery_email": "aa***@g***.com",
                "metadata": {"FullName": "Aarav Verma"},
            },
        ),
        Finding(
            module_id="email_xposedornot",
            module_name="XposedOrNot",
            category=FindingCategory.BREACH,
            status=FindingStatus.FOUND,
            severity="high",
            title="ExampleBreach",
            summary="breach",
            evidence={"breach_name": "ExampleBreach"},
        ),
    ]
    graph = build_identity_graph(
        "aarav@gmail.com", IdentifierType.EMAIL, findings, {"local_part": "aarav"}
    )
    assert "@aaravdev" in graph.usernames
    assert "Aarav Verma" in graph.display_names
    assert "spotify.com" in graph.services
    assert "LinkedIn" in graph.services
    assert "aa***@g***.com" in graph.recovery_hints
    assert len(graph.nodes) >= 6
    assert len(graph.edges) >= 6


def test_dpdp_erasure_studio_and_tracker(tmp_path):
    from backend.app.erasure import build_erasure_draft, list_service_directory, make_mailto_url

    assert len(list_service_directory()) >= 10
    draft = build_erasure_draft(
        service_name="Truecaller",
        target_identifier="+919820098200",
        framework="DPDP_2023",
        requester_name="Snehil Kumar",
    )
    assert "Digital Personal Data Protection (DPDP) Act, 2023" in draft["body"]
    assert "Section 12" in draft["body"]
    assert draft["delete_url"] == "https://www.truecaller.com/unlisting"
    mailto = make_mailto_url(draft)
    assert mailto.startswith("mailto:")

    store = Storage(db_path=tmp_path / "erasure.db")
    try:
        store.save_erasure_request(draft)
        assert len(store.list_erasure_requests()) == 1
        upd = store.update_erasure_status(draft["id"], "sent", "Emailed grievance officer", "2026-12-19T00:00:00Z")
        assert upd["status"] == "sent"
        assert store.delete_erasure_request(draft["id"]) is True
    finally:
        store.close()


@pytest.mark.asyncio
async def test_csv_audit_strips_passwords_and_matches_breaches(tmp_path):
    from backend.app.csv_audit import audit_domains_against_breaches, parse_domains_only

    chrome_csv = (
        "name,url,username,password,note\n"
        "LinkedIn,https://www.linkedin.com/login,me@example.com,NEVER_STORE_PW_123,secret\n"
        "IITB,https://portal.iitb.ac.in/auth,student,ANOTHER_SECRET_456,note\n"
        "SafeSite,https://example-clean.co.in/,user,THIRD_SECRET_789,\n"
    )
    domains = parse_domains_only(chrome_csv)
    assert domains == ["example-clean.co.in", "iitb.ac.in", "linkedin.com"]
    assert "NEVER_STORE_PW_123" not in json.dumps(domains)

    store = Storage(db_path=tmp_path / "audit.db")
    try:
        # Seed local breach catalog cache so test runs offline
        store.set_cache(
            "global:xposedornot:breaches_catalog_v1",
            "xposedornot_catalog",
            {
                "items": [
                    {
                        "breach_id": "LinkedIn",
                        "domain": "linkedin.com",
                        "breached_date": "2012",
                        "exposed_records": 164000000,
                        "exposed_data": ["Emails", "Passwords"],
                        "password_risk": "easytocrack",
                    }
                ]
            },
            ttl_minutes=60,
        )
        res = await audit_domains_against_breaches(chrome_csv, store)
        serialized = json.dumps(res)
        assert "NEVER_STORE_PW_123" not in serialized
        assert "ANOTHER_SECRET_456" not in serialized
        assert res["domains_scanned"] == 3
        assert res["breached_matches"] == 1
        assert res["matches"][0]["has_password_exposure"] is True
    finally:
        store.close()


@pytest.mark.asyncio
async def test_data_driven_carrier_collectors():
    from backend.app.modules.phone.carrier_api import build_carrier_collectors

    cols = build_carrier_collectors()
    assert [c.id for c in cols] == ["phone_veriphone", "phone_abstract", "phone_numverify"]
    async with httpx.AsyncClient() as client:
        ctx = CollectorContext(client=client, settings=Settings())
        for c in cols:
            res = await c.run(normalize_phone("9820098200"), ctx)
            assert res.status == FindingStatus.NEEDS_API_KEY


def test_storage_cooldowns_and_retry_after_parser(tmp_path):
    from datetime import datetime, timedelta, timezone
    from email.utils import format_datetime

    from backend.app.modules.trio_runner import parse_retry_after

    assert parse_retry_after("120") == 120
    assert parse_retry_after("5") == 60  # clamped min
    assert parse_retry_after("999999") == 86400  # clamped max
    assert parse_retry_after("not-a-date", default_s=900) == 900
    future_hdr = format_datetime(datetime.now(timezone.utc) + timedelta(minutes=10), usegmt=True)
    parsed_date = parse_retry_after(future_hdr)
    assert 500 <= parsed_date <= 700

    store = Storage(db_path=tmp_path / "cd.db")
    try:
        ts1 = store.set_cooldown("email_holehe:twitter", "email_holehe", 300, "twitter.com")
        # Shorter update should not weaken an existing longer cooldown
        ts2 = store.set_cooldown("email_holehe:twitter", "email_holehe", 120, "twitter.com")
        assert ts2 == ts1
        assert store.cooldown_count() == 1
        active = store.get_active_cooldowns("email_holehe")
        assert "email_holehe:twitter" in active
        assert store.get_active_cooldown("email_holehe:twitter")["reason"] == "twitter.com"
        assert store.clear_cooldowns("collector") == 0
        assert store.clear_cooldowns() == 1
        assert store.cooldown_count() == 0
    finally:
        store.close()


@pytest.mark.asyncio
async def test_trio_runner_skips_cooled_down_and_records_rate_limits():
    import time

    from backend.app.modules.trio_runner import run_trio_checks

    called: list[str] = []
    timestamps: list[float] = []

    async def site_ok(client, out):
        called.append("site_ok")
        timestamps.append(time.monotonic())
        out.append({"name": "site_ok", "domain": "ok.example", "exists": False, "rateLimit": False})

    async def site_limited(client, out):
        called.append("site_limited")
        timestamps.append(time.monotonic())
        out.append({"name": "site_limited", "domain": "lim.example", "exists": False, "rateLimit": True})

    async def site_cooled(client, out):
        called.append("site_cooled")
        out.append({"name": "site_cooled", "domain": "cool.example", "exists": False, "rateLimit": False})

    raw = await run_trio_checks(
        [site_ok, site_limited, site_cooled],
        lambda fn, client, out: fn(client, out),
        timeout_s=10,
        concurrency=2,
        delay_ms=120,
        key_fn=lambda fn: f"email_holehe:{fn.__name__}",
        cooldowns={
            "email_holehe:site_cooled": {
                "retry_after_ts": int(time.time()) + 600,
                "reason": "cool.example",
            }
        },
    )

    assert "site_cooled" not in called
    assert set(called) == {"site_ok", "site_limited"}
    assert len(raw["cooling_down"]) == 1
    assert raw["cooling_down"][0]["domain"] == "cool.example"
    assert len(raw["newly_rate_limited"]) == 1
    assert raw["newly_rate_limited"][0]["key"] == "email_holehe:site_limited"
    assert raw["newly_rate_limited"][0]["seconds"] >= 900
    assert len(timestamps) == 2 and (timestamps[1] - timestamps[0]) >= 0.06


@pytest.mark.asyncio
async def test_orchestrator_records_and_respects_collector_cooldown(tmp_path):
    import asyncio

    from backend.app.models import AuthTier, FindingCategory, ModuleResult
    from backend.app.modules.base import BaseCollector
    from backend.app.orchestrator import ScanOrchestrator

    calls = 0

    class DummyRateLimitedCollector(BaseCollector):
        id = "dummy_rl"
        name = "Dummy RL"
        description = "Test"
        category = FindingCategory.ACCOUNT
        target_types = [IdentifierType.EMAIL]
        auth_tier = AuthTier.FREE_KEYLESS

        async def run(self, target, ctx) -> ModuleResult:
            nonlocal calls
            calls += 1
            return self.make_result(status=FindingStatus.RATE_LIMITED, summary="HTTP 429")

    store = Storage(db_path=tmp_path / "orch.db")
    try:
        orch = ScanOrchestrator(store)
        col = DummyRateLimitedCollector()
        target = normalize_email("alice@example.com")
        settings = Settings()
        async with httpx.AsyncClient() as client:
            ctx = CollectorContext(client=client, settings=settings, storage=store)
            first = await orch._run_one(col, target, ctx, True, asyncio.Event())
            second = await orch._run_one(col, target, ctx, True, asyncio.Event())
        assert first.status == FindingStatus.RATE_LIMITED
        assert second.status == FindingStatus.RATE_LIMITED
        assert calls == 1
        assert second.stats.get("cooling_down") is True
        assert "Cooling down" in second.summary
    finally:
        store.close()
