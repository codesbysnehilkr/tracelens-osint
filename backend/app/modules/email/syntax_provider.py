from __future__ import annotations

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


class SyntaxProviderCollector(BaseCollector):
    id = "email_syntax_provider"
    name = "Syntax, Provider & Disposable Check"
    description = "Validates email structure, detects provider/Gmail alias rules, and checks disposable inbox status."
    category = FindingCategory.DOMAIN
    target_types = [IdentifierType.EMAIL]
    auth_tier = AuthTier.FREE_KEYLESS
    default_enabled = True

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        d = target.details
        domain = d["domain"]
        is_disposable = bool(d.get("is_known_disposable"))
        disposable_source = "built-in list" if is_disposable else None

        # Free keyless Kickbox disposable domain check (fallback gracefully if offline)
        if not is_disposable and not d.get("is_known_consumer_provider"):
            try:
                resp = await ctx.client.get(f"https://open.kickbox.com/v1/disposable/{domain}")
                if resp.status_code == 200:
                    payload = resp.json()
                    if payload.get("disposable") is True:
                        is_disposable = True
                        disposable_source = "open.kickbox.com"
            except Exception:
                pass

        findings = [
            self.make_finding(
                status=FindingStatus.INFO,
                category=FindingCategory.DOMAIN,
                confidence=Confidence.HIGH,
                severity="info",
                title=f"Provider: {d['provider']}",
                summary=(
                    f"Valid email syntax on domain {domain} ({d['provider']})."
                ),
                evidence={
                    "normalized": target.normalized,
                    "local_part": d["local_part"],
                    "domain": domain,
                    "provider": d["provider"],
                    "canonical_hint": d["canonical_hint"],
                    "sha256_hash": d["sha256_hash"],
                    "md5_hash": d["md5_hash"],
                },
            )
        ]

        if d.get("alias_note"):
            findings.append(
                self.make_finding(
                    status=FindingStatus.INFO,
                    category=FindingCategory.DOMAIN,
                    confidence=Confidence.HIGH,
                    severity="info",
                    title="Email Alias / Canonicalization Note",
                    summary=d["alias_note"],
                    evidence={"canonical_hint": d["canonical_hint"], "has_plus_tag": d["has_plus_tag"]},
                )
            )

        if is_disposable:
            findings.append(
                self.make_finding(
                    status=FindingStatus.FOUND,
                    category=FindingCategory.DOMAIN,
                    confidence=Confidence.HIGH,
                    severity="medium",
                    title="Disposable / Temporary Email Domain",
                    summary=f"{domain} is flagged as a disposable email provider ({disposable_source}).",
                    evidence={"domain": domain, "source": disposable_source},
                    source_url=f"https://open.kickbox.com/v1/disposable/{domain}",
                )
            )
            return self.make_result(
                status=FindingStatus.FOUND,
                summary=f"Disposable domain flagged ({domain}); provider: {d['provider']}.",
                findings=findings,
                stats={"disposable": True},
            )

        return self.make_result(
            status=FindingStatus.INFO,
            summary=f"Valid syntax · {d['provider']} · Not flagged disposable.",
            findings=findings,
            stats={"disposable": False},
        )
