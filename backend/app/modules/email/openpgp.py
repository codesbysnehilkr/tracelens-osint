from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import quote, unquote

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


def _format_epoch(raw_ts: str) -> str:
    try:
        return datetime.fromtimestamp(int(raw_ts), tz=timezone.utc).strftime("%Y-%m-%d")
    except Exception:
        return raw_ts


def _parse_pks_index(text: str) -> list[dict]:
    keys: list[dict] = []
    current: dict | None = None
    for line in text.splitlines():
        parts = line.split(":")
        tag = parts[0]
        if tag == "pub" and len(parts) >= 5:
            if current:
                keys.append(current)
            current = {
                "key_id": parts[1],
                "algo": parts[2],
                "key_length": parts[3],
                "created": _format_epoch(parts[4]) if parts[4] else "Unknown",
                "expires": _format_epoch(parts[5]) if len(parts) > 5 and parts[5] else "Never",
                "uids": [],
                "flags": parts[6] if len(parts) > 6 else "",
            }
        elif tag == "uid" and current is not None and len(parts) >= 2:
            current["uids"].append(unquote(parts[1]))
    if current:
        keys.append(current)
    return keys


class OpenPgpCollector(BaseCollector):
    id = "email_openpgp"
    name = "OpenPGP Keyserver Lookup"
    description = "Searches public OpenPGP keyservers (keys.openpgp.org & Ubuntu SKS) for published keys and linked user IDs."
    category = FindingCategory.IDENTITY
    target_types = [IdentifierType.EMAIL]
    auth_tier = AuthTier.FREE_KEYLESS
    default_enabled = True

    async def run(self, target: NormalizedTarget, ctx: CollectorContext) -> ModuleResult:
        email = target.normalized
        encoded = quote(email, safe="")
        findings = []
        found_keys: list[str] = []

        # 1. keys.openpgp.org VKS endpoint
        vks_url = f"https://keys.openpgp.org/vks/v1/by-email/{encoded}"
        try:
            resp = await ctx.client.get(vks_url, timeout=8.0)
            if resp.status_code == 200 and "BEGIN PGP PUBLIC KEY BLOCK" in resp.text:
                found_keys.append("keys.openpgp.org")
                findings.append(
                    self.make_finding(
                        status=FindingStatus.FOUND,
                        confidence=Confidence.HIGH,
                        severity="low",
                        title="Verified Key on keys.openpgp.org",
                        summary="A verified public PGP key is published for this email address.",
                        evidence={
                            "keyserver": "keys.openpgp.org",
                            "key_bytes": len(resp.text),
                            "download_url": vks_url,
                        },
                        source_url=vks_url,
                    )
                )
        except Exception:
            pass

        # 2. Ubuntu keyserver machine-readable index
        hkp_url = f"https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search={encoded}"
        try:
            resp = await ctx.client.get(hkp_url, timeout=8.0)
            if resp.status_code == 200 and "pub:" in resp.text:
                parsed = _parse_pks_index(resp.text)
                for key in parsed[:5]:
                    found_keys.append(key["key_id"])
                    uids = key["uids"][:5]
                    findings.append(
                        self.make_finding(
                            status=FindingStatus.FOUND,
                            confidence=Confidence.HIGH,
                            severity="low",
                            title=f"PGP Key {key['key_id'][-16:]}",
                            summary=(
                                f"Created {key['created']} ({key['key_length']}-bit). "
                                + (f"UIDs: {'; '.join(uids)}" if uids else "No UID metadata.")
                            ),
                            evidence={**key, "keyserver": "keyserver.ubuntu.com"},
                            source_url=f"https://keyserver.ubuntu.com/pks/lookup?search={encoded}&fingerprint=on&op=index",
                        )
                    )
        except Exception:
            pass

        if findings:
            return self.make_result(
                status=FindingStatus.FOUND,
                summary=f"Discovered {len(findings)} public OpenPGP key record(s).",
                findings=findings,
                stats={"keys_found": len(findings)},
            )

        return self.make_result(
            status=FindingStatus.NOT_FOUND,
            summary="No public PGP keys found on keys.openpgp.org or Ubuntu keyserver.",
            stats={"keys_found": 0},
        )
