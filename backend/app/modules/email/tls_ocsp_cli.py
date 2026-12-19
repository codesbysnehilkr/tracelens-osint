from __future__ import annotations

import re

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

DOMAIN_SAFE_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


class TlsOcspCliCollector(BaseCollector):
    id = "email_tls_ocsp"
    name = "Domain TLS & OCSP Status (OpenSSL CLI)"
    description = "Bonus transport-security check using openssl to inspect a custom domain's HTTPS certificate and OCSP responder URI/status."
    category = FindingCategory.DOMAIN
    target_types = [IdentifierType.EMAIL]
    auth_tier = AuthTier.FREE_KEYLESS
    default_enabled = False
    caution_note = "Checks the domain's TLS/OCSP certificate posture (separate from personal OSINT breach/account lookups)."

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        domain = target.details["domain"]
        if target.details.get("is_known_consumer_provider"):
            return self.make_result(
                status=FindingStatus.SKIPPED,
                summary=f"Skipped domain TLS/OCSP probe for consumer provider ({domain}).",
            )
        if not DOMAIN_SAFE_RE.match(domain):
            return self.make_result(
                status=FindingStatus.ERROR,
                summary="Domain failed validation for OpenSSL check.",
            )

        binary = resolve_binary("openssl")
        if not binary:
            return self.make_result(
                status=FindingStatus.SKIPPED,
                summary="System 'openssl' binary not installed.",
            )

        # Connect with SNI + -status to inspect stapled OCSP response & cert chain
        s_client = await run_safe_exec(
            binary,
            ["s_client", "-connect", f"{domain}:443", "-servername", domain, "-status", "-brief"],
            stdin_bytes=b"",
            timeout_s=10.0,
        )
        combined = f"{s_client.stdout}\n{s_client.stderr}"
        if s_client.timed_out:
            return self.make_result(
                status=FindingStatus.ERROR,
                summary=f"OpenSSL TLS handshake timed out for {domain}:443.",
                error_message="timeout",
            )

        # Also pull issuer / dates / OCSP URI cleanly from full cert output
        cert_proc = await run_safe_exec(
            binary,
            ["s_client", "-connect", f"{domain}:443", "-servername", domain, "-showcerts"],
            stdin_bytes=b"",
            timeout_s=10.0,
        )
        pem_match = re.search(
            r"(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)",
            cert_proc.stdout,
            re.S,
        )
        if not pem_match:
            return self.make_result(
                status=FindingStatus.NOT_FOUND,
                summary=f"No HTTPS TLS certificate served on {domain}:443.",
            )

        x509 = await run_safe_exec(
            binary,
            ["x509", "-noout", "-issuer", "-dates", "-ocsp_uri"],
            stdin_bytes=pem_match.group(1).encode("utf-8"),
            timeout_s=6.0,
        )
        issuer = None
        not_before = None
        not_after = None
        ocsp_uri = None
        for line in x509.stdout.splitlines():
            if line.startswith("issuer="):
                issuer = line.split("=", 1)[1].strip()[:140]
            elif line.startswith("notBefore="):
                not_before = line.split("=", 1)[1].strip()
            elif line.startswith("notAfter="):
                not_after = line.split("=", 1)[1].strip()
            elif line.startswith("http"):
                ocsp_uri = line.strip()

        ocsp_stapled = "OCSP Response Status: successful" in combined or "OCSP response: \n" in combined
        verify_ok = "Verification: OK" in combined

        summary = (
            f"TLS {'OK' if verify_ok else 'Check'} · "
            f"Expires: {not_after or 'unknown'} · "
            f"OCSP stapling: {'Yes' if ocsp_stapled else 'No'} · "
            f"OCSP URI: {'Present' if ocsp_uri else 'None'}"
        )

        return self.make_result(
            status=FindingStatus.INFO,
            summary=summary,
            findings=[
                self.make_finding(
                    status=FindingStatus.INFO,
                    confidence=Confidence.HIGH,
                    severity="info" if verify_ok else "low",
                    title=f"TLS & OCSP Posture: {domain}",
                    summary=summary,
                    evidence={
                        "domain": domain,
                        "verified_chain": verify_ok,
                        "issuer": issuer,
                        "not_before": not_before,
                        "not_after": not_after,
                        "ocsp_stapled": ocsp_stapled,
                        "ocsp_uri": ocsp_uri,
                        "tool": "openssl s_client + x509",
                    },
                )
            ],
            stats={"verified_chain": verify_ok, "ocsp_stapled": ocsp_stapled},
        )
