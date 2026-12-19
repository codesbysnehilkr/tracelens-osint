"""Cross-source deterministic Identity & Handle Correlation Engine.

Builds a deduplicated graph connecting strictly observed evidence across all completed
collectors (names, @handles, registered services, verified links, masked recovery hints,
PGP keys, and breach disclosures). Zero guesswork or fabricated identities.
"""

from __future__ import annotations

import re

from .models import (
    Finding,
    FindingCategory,
    FindingStatus,
    GraphEdge,
    GraphNode,
    IdentityGraph,
    IdentifierType,
)

PGP_UID_NAME_RE = re.compile(r"^([^<(]+)")


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.lower().strip()).strip("_")[:48] or "item"


def build_identity_graph(
    target_normalized: str,
    target_type: IdentifierType,
    findings: list[Finding],
    normalized_details: dict | None = None,
) -> IdentityGraph:
    nodes: dict[str, GraphNode] = {}
    edges: dict[tuple[str, str, str], GraphEdge] = {}

    usernames: dict[str, str] = {}
    display_names: dict[str, str] = {}
    services: dict[str, str] = {}
    recovery_hints: dict[str, str] = {}
    secondary_handles: dict[str, str] = {}

    root_id = "target"
    nodes[root_id] = GraphNode(
        id=root_id,
        kind="target",
        label=target_normalized,
        confidence="high",
        meta={"type": target_type.value},
    )

    def add_node(node_id: str, kind: str, label: str, confidence: str = "medium", meta: dict | None = None) -> None:
        if node_id not in nodes:
            nodes[node_id] = GraphNode(
                id=node_id, kind=kind, label=label, confidence=confidence, meta=meta or {}
            )

    def add_edge(src: str, dst: str, relation: str) -> None:
        key = (src, dst, relation)
        if key not in edges:
            edges[key] = GraphEdge(source=src, target=dst, relation=relation)

    # Track observed email local part as a secondary low-confidence lead if email
    if target_type == IdentifierType.EMAIL and normalized_details:
        lp = str(normalized_details.get("local_part") or "").split("+", 1)[0].strip()
        if 3 <= len(lp) <= 32:
            secondary_handles[lp.lower()] = lp

    for f in findings:
        if f.status != FindingStatus.FOUND:
            continue
        ev = f.evidence or {}
        conf = f.confidence.value

        # 1. Gravatar display name, location, verified accounts
        if f.module_id == "email_gravatar":
            dname = ev.get("display_name")
            if dname and str(dname).lower() not in ("gravatar user", ""):
                key = str(dname).strip()
                display_names[key.lower()] = key
                nid = f"name:{_slug(key)}"
                add_node(nid, "name", key, conf, {"source": "Gravatar"})
                add_edge(root_id, nid, "display_name")
            loc = ev.get("location")
            if loc:
                lid = f"loc:{_slug(str(loc))}"
                add_node(lid, "location", str(loc), conf, {"source": "Gravatar"})
                add_edge(root_id, lid, "location")
            for acc in ev.get("verified_accounts") or []:
                if isinstance(acc, dict) and acc.get("service"):
                    slabel = str(acc["service"]).strip()
                    services[slabel.lower()] = slabel
                    sid = f"svc:{_slug(slabel)}"
                    add_node(sid, "service", slabel, "high", {"url": acc.get("url"), "source": "Gravatar"})
                    add_edge(root_id, sid, "verified_account")

        # 2. GitHub users & commit authors
        elif f.module_id == "email_github":
            uname = ev.get("username")
            if uname:
                handle = f"@{uname}"
                usernames[str(uname).lower()] = handle
                secondary_handles[str(uname).lower()] = str(uname)
                hid = f"handle:{_slug(str(uname))}"
                add_node(hid, "handle", handle, "high", {"url": ev.get("profile_url"), "source": "GitHub"})
                add_edge(root_id, hid, "github_profile")
                sid = "svc:github_com"
                services["github.com"] = "GitHub"
                add_node(sid, "service", "GitHub", "high", {"url": ev.get("profile_url")})
                add_edge(hid, sid, "account_on")
            for aname in ev.get("author_names") or []:
                clean = str(aname).strip()
                if clean and clean.lower() != "unknown":
                    display_names[clean.lower()] = clean
                    nid = f"name:{_slug(clean)}"
                    add_node(nid, "name", clean, "high", {"source": "GitHub commit"})
                    add_edge(root_id, nid, "commit_author")

        # 3. OpenPGP keys & UIDs
        elif f.module_id == "email_openpgp":
            kid = ev.get("key_id")
            if kid:
                label = f"PGP {str(kid)[-16:]}"
                knid = f"key:{_slug(str(kid)[-16:])}"
                add_node(knid, "key", label, "high", {"keyserver": ev.get("keyserver")})
                add_edge(root_id, knid, "pgp_key")
            for uid in ev.get("uids") or []:
                m = PGP_UID_NAME_RE.match(str(uid))
                if m:
                    nm = m.group(1).strip()
                    if nm and "@" not in nm:
                        display_names[nm.lower()] = nm
                        nid = f"name:{_slug(nm)}"
                        add_node(nid, "name", nm, "high", {"source": "OpenPGP UID"})
                        add_edge(root_id, nid, "pgp_uid")

        # 4. Holehe / Socialscan / Ignorant / EmailRep account hits
        elif f.module_id in ("email_holehe", "email_socialscan", "phone_ignorant", "email_emailrep"):
            if f.category == FindingCategory.ACCOUNT:
                svc = str(ev.get("domain") or ev.get("platform") or f.title).strip()
                if svc:
                    services[svc.lower()] = svc
                    sid = f"svc:{_slug(svc)}"
                    add_node(sid, "service", svc, conf, {"source": f.module_name, "url": f.source_url})
                    add_edge(root_id, sid, "registered_on")

                # Masked recovery hints & leaked FullName from Holehe metadata
                for rk in ("masked_recovery_email", "masked_recovery_phone"):
                    rv = ev.get(rk)
                    if rv:
                        rstr = str(rv).strip()
                        recovery_hints[rstr.lower()] = rstr
                        rid = f"rec:{_slug(rstr)}"
                        add_node(rid, "recovery", rstr, "medium", {"from": svc})
                        add_edge(sid, rid, "recovery_hint")
                meta = ev.get("metadata") or {}
                if isinstance(meta, dict):
                    for mk, mv in meta.items():
                        if "fullname" in str(mk).lower() or "name" == str(mk).lower():
                            clean_nm = str(mv).strip()
                            if clean_nm and len(clean_nm) >= 2:
                                display_names[clean_nm.lower()] = clean_nm
                                nid = f"name:{_slug(clean_nm)}"
                                add_node(nid, "name", clean_nm, "medium", {"source": svc})
                                add_edge(sid, nid, "profile_name")

        # 5. Sherlock derived handle leads (keep low confidence, cap graph clutter at 15)
        elif f.module_id == "email_sherlock_pivot":
            site = str(ev.get("site") or "").strip()
            handle = str(ev.get("handle") or "").strip()
            if site and handle:
                hid = f"handle:{_slug(handle)}"
                usernames[handle.lower()] = f"@{handle}"
                add_node(hid, "handle", f"@{handle}", "low", {"derived_from": "email prefix"})
                add_edge(root_id, hid, "prefix_lead")
                if len([n for n in nodes.values() if n.kind == "service"]) < 36:
                    sid = f"svc:{_slug(site)}"
                    services[site.lower()] = site
                    add_node(sid, "service", site, "low", {"url": f.source_url, "source": "Sherlock (verify)"})
                    add_edge(hid, sid, "possible_account")

        # 6. Breaches & Infostealers
        elif f.category in (FindingCategory.BREACH, FindingCategory.INFOSTEALER):
            bname = str(ev.get("breach_name") or f.title).strip()
            bid = f"breach:{_slug(bname)}"
            add_node(bid, "breach", bname, "high", {"category": f.category.value, "severity": f.severity})
            add_edge(root_id, bid, "exposed_in")

    # Keep graph bounded for crisp browser SVG rendering
    node_list = list(nodes.values())[:60]
    allowed_ids = {n.id for n in node_list}
    edge_list = [e for e in edges.values() if e.source in allowed_ids and e.target in allowed_ids]

    return IdentityGraph(
        nodes=node_list,
        edges=edge_list,
        usernames=sorted(usernames.values()),
        display_names=sorted(display_names.values()),
        services=sorted(services.values()),
        recovery_hints=sorted(recovery_hints.values()),
        secondary_handles=sorted(secondary_handles.values()),
    )
