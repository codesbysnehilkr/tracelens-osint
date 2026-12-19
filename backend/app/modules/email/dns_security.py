from __future__ import annotations

import asyncio

import dns.exception
import dns.resolver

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

DKIM_SELECTORS = ["google", "default", "selector1", "selector2", "k1", "s1"]


def _resolve_records(name: str, rdtype: str) -> list[str]:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5.0
    resolver.timeout = 3.0
    try:
        answers = resolver.resolve(name, rdtype)
        return [str(r).strip() for r in answers]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    except Exception:
        return []


def _fingerprint_mx(mx_records: list[str]) -> str:
    joined = " ".join(mx_records).lower()
    if "google" in joined or "gmail" in joined:
        return "Google Workspace / Gmail"
    if "outlook" in joined or "protection.outlook" in joined:
        return "Microsoft 365 / Exchange Online"
    if "protonmail" in joined or "proton.ch" in joined:
        return "Proton Mail"
    if "yahoodns" in joined:
        return "Yahoo Mail"
    if "icloud" in joined:
        return "Apple iCloud Mail"
    if "zoho" in joined:
        return "Zoho Mail"
    if "fastmail" in joined or "messagingengine" in joined:
        return "Fastmail"
    if "mimecast" in joined:
        return "Mimecast Secure Gateway"
    if "proofpoint" in joined or "pphosted" in joined:
        return "Proofpoint Gateway"
    if "cloudflare" in joined:
        return "Cloudflare Email Routing"
    return "Custom / Other Mail Server" if mx_records else "No MX Records"


class DnsSecurityCollector(BaseCollector):
    id = "email_dns_security"
    name = "Domain DNS & Mail Security (MX/SPF/DMARC/RDAP)"
    description = "Inspects MX routing, SPF/DMARC anti-spoofing posture, common DKIM selectors, and custom domain RDAP registration age."
    category = FindingCategory.DOMAIN
    target_types = [IdentifierType.EMAIL]
    auth_tier = AuthTier.FREE_KEYLESS
    default_enabled = True

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        domain = target.details["domain"]
        is_consumer = bool(target.details.get("is_known_consumer_provider"))

        mx_raw, txt_raw, dmarc_raw = await asyncio.gather(
            asyncio.to_thread(_resolve_records, domain, "MX"),
            asyncio.to_thread(_resolve_records, domain, "TXT"),
            asyncio.to_thread(_resolve_records, f"_dmarc.{domain}", "TXT"),
        )

        # Normalize TXT quotes
        txt_clean = [t.replace('" "', "").strip('"') for t in txt_raw]
        dmarc_clean = [t.replace('" "', "").strip('"') for t in dmarc_raw]
        mx_clean = sorted(mx_raw)
        mx_provider = _fingerprint_mx(mx_clean)

        spf_records = [t for t in txt_clean if t.lower().startswith("v=spf1")]
        dmarc_records = [t for t in dmarc_clean if t.lower().startswith("v=dmarc1")]

        # Check a few common DKIM selectors on custom domains
        dkim_found: list[str] = []
        if not is_consumer:
            dkim_results = await asyncio.gather(
                *[
                    asyncio.to_thread(_resolve_records, f"{sel}._domainkey.{domain}", "TXT")
                    for sel in DKIM_SELECTORS
                ]
            )
            for sel, recs in zip(DKIM_SELECTORS, dkim_results):
                if any("v=dkim1" in r.lower() or "p=" in r.lower() for r in recs):
                    dkim_found.append(sel)

        findings = [
            self.make_finding(
                status=FindingStatus.INFO,
                confidence=Confidence.HIGH,
                severity="info" if mx_clean else "medium",
                title=f"Mail Routing: {mx_provider}",
                summary=(
                    f"Found {len(mx_clean)} MX record(s) for {domain}."
                    if mx_clean
                    else f"No MX records found for {domain}; domain may not accept mail."
                ),
                evidence={
                    "domain": domain,
                    "mx_provider": mx_provider,
                    "mx_records": mx_clean,
                    "dkim_selectors_detected": dkim_found,
                },
            )
        ]

        # SPF evaluation
        if spf_records:
            spf = spf_records[0]
            spf_sev = "info"
            spf_note = "Strict hard-fail (-all) policy configured."
            if "-all" in spf:
                pass
            elif "~all" in spf:
                spf_sev = "low"
                spf_note = "Soft-fail (~all) policy configured."
            elif "+all" in spf or "?all" in spf:
                spf_sev = "medium"
                spf_note = "Permissive SPF policy (+all/?all) weakens spoofing protection."
            else:
                spf_note = "SPF record present."
            findings.append(
                self.make_finding(
                    status=FindingStatus.FOUND if spf_sev == "medium" else FindingStatus.INFO,
                    confidence=Confidence.HIGH,
                    severity=spf_sev,
                    title="SPF Record Present",
                    summary=f"{spf_note}",
                    evidence={"spf": spf},
                )
            )
        else:
            findings.append(
                self.make_finding(
                    status=FindingStatus.FOUND,
                    confidence=Confidence.HIGH,
                    severity="medium",
                    title="Missing SPF Record",
                    summary=f"No v=spf1 TXT record found on {domain}, increasing spoofing risk.",
                    evidence={"domain": domain},
                )
            )

        # DMARC evaluation
        if dmarc_records:
            dmarc = dmarc_records[0]
            low = dmarc.lower()
            if "p=reject" in low:
                d_sev, d_note, d_status = "info", "Strong enforcement (p=reject).", FindingStatus.INFO
            elif "p=quarantine" in low:
                d_sev, d_note, d_status = "info", "Moderate enforcement (p=quarantine).", FindingStatus.INFO
            elif "p=none" in low:
                d_sev, d_note, d_status = "low", "Monitoring-only policy (p=none); spoofing not blocked.", FindingStatus.INFO
            else:
                d_sev, d_note, d_status = "info", "DMARC record present.", FindingStatus.INFO
            findings.append(
                self.make_finding(
                    status=d_status,
                    confidence=Confidence.HIGH,
                    severity=d_sev,
                    title="DMARC Record Present",
                    summary=d_note,
                    evidence={"dmarc": dmarc},
                )
            )
        else:
            findings.append(
                self.make_finding(
                    status=FindingStatus.FOUND,
                    confidence=Confidence.HIGH,
                    severity="medium",
                    title="Missing DMARC Record",
                    summary=f"No _dmarc.{domain} policy found; domain lacks DMARC spoofing enforcement.",
                    evidence={"domain": domain},
                )
            )

        # Free keyless RDAP registration lookup for custom domains
        rdap_info: dict = {}
        if not is_consumer:
            try:
                resp = await ctx.client.get(f"https://rdap.org/domain/{domain}", timeout=8.0)
                if resp.status_code == 200:
                    data = resp.json()
                    events = {
                        ev.get("eventAction"): ev.get("eventDate")
                        for ev in data.get("events", [])
                        if isinstance(ev, dict)
                    }
                    registrar = None
                    for ent in data.get("entities", []):
                        if "registrar" in (ent.get("roles") or []):
                            vcard = ent.get("vcardArray", [])
                            if len(vcard) == 2 and isinstance(vcard[1], list):
                                for item in vcard[1]:
                                    if isinstance(item, list) and item[0] == "fn" and len(item) >= 4:
                                        registrar = str(item[3])
                                        break
                    rdap_info = {
                        "registered": events.get("registration"),
                        "last_changed": events.get("last changed"),
                        "expires": events.get("expiration"),
                        "registrar": registrar,
                        "status": data.get("status", []),
                    }
                    findings.append(
                        self.make_finding(
                            status=FindingStatus.INFO,
                            confidence=Confidence.HIGH,
                            severity="info",
                            title="Domain Registration (RDAP)",
                            summary=(
                                f"Registered: {rdap_info['registered'] or 'unknown'} · "
                                f"Registrar: {registrar or 'unknown'}"
                            ),
                            evidence=rdap_info,
                            source_url=f"https://rdap.org/domain/{domain}",
                        )
                    )
            except Exception:
                pass

        return self.make_result(
            status=FindingStatus.INFO,
            summary=(
                f"{mx_provider} · MX:{len(mx_clean)} · "
                f"SPF:{'Yes' if spf_records else 'No'} · DMARC:{'Yes' if dmarc_records else 'No'}"
            ),
            findings=findings,
            stats={
                "mx_count": len(mx_clean),
                "has_spf": bool(spf_records),
                "has_dmarc": bool(dmarc_records),
                "dkim_selectors": dkim_found,
                "has_rdap": bool(rdap_info),
            },
        )
