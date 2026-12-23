#!/usr/bin/env python3
"""Eleventh-review finding 4 (tenth-review finding 1): bundled clustered-join
proof for the CTDB overlap.

A bare dbid-set agreement proves nothing about cluster membership: two
daemons built from the same smb.conf serve identical dbid sets while
unjoined, singleton, or split. So a sample counts as proof only when the
SAME sample shows, on BOTH sides, a joined cluster (Size:2, Recovery
mode:NORMAL, exactly the two member node IPs OK, no degradation flags
on the member lines) AND the clustered dbmaps agree AND the agreed map
carries the clustered lock databases (locking.tdb, brlock.tdb).

Status and map sections are bundled PER CONTAINER: a joined status from
newcomer A combined with an agreeing map from newcomer B (a singleton
that happens to serve the same dbids) is not a proof — the same
container must show the joined status AND serve the agreeing map.
Likewise the required database names match exactly on the `name:` field
(`unlocking.tdb` does not satisfy `locking.tdb`), on BOTH sides: the
survivor map is name-checked too, since dbid-set agreement alone cannot
tell a name-stripped map from a clustered one.

Every sampled newcomer container must bundle: the sampler only
iterates RUNNING containers, so each newcomer section set in a sample
is a live writer. One proving newcomer no longer carries the sample
while a co-sampled newcomer diverges or proves nothing — a third live
writer next to a joined pair is a split-brain cell, and the sample
proves nothing until the extra writer is gone.

Number of nodes is deliberately NOT pinned to 2: ctdb keeps dead nodes
in its known-nodes list, so after a tombstoned switch the status reads
Number of nodes:3 with Size:2. The predicate on the extra line is
negative: it must carry no " OK" (observed as a DISCONNECTED-flagged
`pnn:` line in the tombstone cell) and sit outside the live set (Size
counts only the two members) — whatever its flag text, an OK on it
means a resurrected generation is live and fails the proof. Only the
two live members may read OK; the proof still requires both members OK.

Reads one overlap log in the sampler format (see
samba-converge-switch.sh, pnn-overlap-gen3.log). Exits 0 with a
readback line on proof, 1 with a loud reason otherwise.
"""

import re
import sys

DBID_RE = re.compile(r"dbid:0x[0-9a-fA-F]+")
NAME_RE = re.compile(r"name:(\S+)")
NUMBER_RE = re.compile(r"^Number of nodes:\s*(\d+)", re.MULTILINE)
SIZE_RE = re.compile(r"^Size:\s*(\d+)", re.MULTILINE)
DEGRADED_RE = re.compile(
    r"DISCONNECTED|UNHEALTHY|INCONSISTENT|SPLITBRAIN|INACTIVE|BANNED|STOPPED"
)
# Eleventh-review finding 4: exact `name:` field values, not substrings.
REQUIRED_DB_NAMES = ("locking.tdb", "brlock.tdb")


def parse_sections(block):
    """Dict (side, container, kind) -> [texts]; several newcomers may exist."""
    sections = {}
    cur, buf = None, []
    for ln in block.splitlines() + ["--- end"]:
        if ln.startswith("--- "):
            if cur is not None:
                sections.setdefault(cur, []).append("\n".join(buf))
            cur, buf = None, []
            m = re.match(
                r"--- (survivor|newcomer) (\S+) (nodes|ctdb status|getdbmap):$", ln
            )
            if m:
                side = "surv" if m.group(1) == "survivor" else "newc"
                kind = {"nodes": "nodes", "ctdb status": "status", "getdbmap": "map"}[
                    m.group(3)
                ]
                cur = (side, m.group(2), kind)
        elif cur is not None:
            buf.append(ln)
    return sections


def side_containers(sections, side):
    """{container: {kind: [texts]}} for one side."""
    out = {}
    for (s, container, kind), texts in sections.items():
        if s == side:
            out.setdefault(container, {}).setdefault(kind, []).extend(texts)
    return out


def joined_status(text, ip_a, ip_b):
    """True only for a joined 2-live-node NORMAL cluster.

    Size must be exactly 2 (rules out singleton/unjoined/split singles).
    Number of nodes may exceed 2: ctdb retains dead (tombstoned)
    generations in its known-nodes list. Exactly the two member IPs may
    read OK -- a third OK line means a resurrected generation is live.
    """
    if text is None:
        return False, "no status captured"
    total = NUMBER_RE.search(text)
    size = SIZE_RE.search(text)
    if total is None or size is None:
        return False, "status lacks Number of nodes/Size"
    if size.group(1) != "2":
        return False, f"not a 2-node live set (nodes={total.group(1)} size={size.group(1)})"
    if "Recovery mode:NORMAL" not in text:
        return False, "Recovery mode is not NORMAL"
    lines = text.splitlines()
    member = [ln for ln in lines if ip_a in ln or ip_b in ln]
    for ip in (ip_a, ip_b):
        if not any(ip in ln and " OK" in ln for ln in member):
            return False, f"node {ip} not OK in status"
    if DEGRADED_RE.search("\n".join(member)):
        return False, "degradation flags on a member node line"
    ok_lines = [ln for ln in lines if " OK" in ln and "pnn:" in ln]
    if len(ok_lines) != 2:
        return False, f"expected exactly the two member nodes OK, got {len(ok_lines)}"
    return True, ""


def exact_db_names(map_text):
    """Exact `name:` field values across every map text (no substrings)."""
    names = set()
    for t in map_text:
        names.update(NAME_RE.findall(t))
    return names


def main():
    log_path, gen2_ip, gen3_ip = sys.argv[1:4]
    with open(log_path) as f:
        samples = f.read().split("=== sample ")
    surv_seen, proved = 0, 0
    reasons = []
    for blk in samples:
        if gen3_ip not in blk:
            continue
        sec = parse_sections(blk)
        surv = side_containers(sec, "surv")
        if len(surv) != 1:
            reasons.append(f"expected exactly one survivor container, saw {sorted(surv)}")
            continue
        surv_c, surv_kinds = next(iter(surv.items()))
        surv_map_texts = surv_kinds.get("map", [])
        surv_map = set(DBID_RE.findall("\n".join(surv_map_texts)))
        if not surv_map:
            continue
        surv_seen += 1
        # Twelfth-review finding 3: the survivor map carries the exact
        # required names too. Dbid-set agreement alone cannot tell a
        # name-stripped (or name-swapped) survivor map from a clustered
        # one, and the newcomer-side check never sees the survivor text.
        surv_names = exact_db_names(surv_map_texts)
        surv_missing = [n for n in REQUIRED_DB_NAMES if n not in surv_names]
        if surv_missing:
            reasons.append(
                f"survivor {surv_c} map lacks required clustered "
                f"DBs {surv_missing}; name fields: {sorted(surv_names)}"
            )
            continue
        surv_statuses = surv_kinds.get("status", [])
        ok_s, why_s = joined_status(
            surv_statuses[0] if surv_statuses else None, gen2_ip, gen3_ip
        )
        if not ok_s:
            reasons.append(f"survivor {surv_c} status not joined: {why_s}")
            continue
        # Eleventh-review finding 4: bundle per newcomer container — the
        # SAME container must show the joined status and serve the
        # agreeing map. Statuses and maps are never pooled across
        # containers.
        # Twelfth-review finding 3: EVERY sampled newcomer container must
        # bundle, not just one. Each newcomer section set in a sample is
        # a live writer (the sampler iterates running containers), so a
        # co-sampled container that diverges — or proves nothing — taints
        # the sample even when another newcomer bundles cleanly.
        newcomers = sorted(side_containers(sec, "newc").items())
        if not newcomers:
            reasons.append("sample captured no newcomer container sections")
            continue
        sample_ok = True
        for newc_c, newc_kinds in newcomers:
            newc_statuses = newc_kinds.get("status", [])
            joined_newc = False
            why_newc = "no newcomer status captured"
            for st in newc_statuses:
                ok_n, why_n = joined_status(st, gen2_ip, gen3_ip)
                if ok_n:
                    joined_newc = True
                    break
                why_newc = why_n
            if not joined_newc:
                reasons.append(f"newcomer {newc_c} status not joined: {why_newc}")
                sample_ok = False
                continue
            maps = [
                mt for mt in newc_kinds.get("map", []) if DBID_RE.search(mt)
            ]
            if not maps:
                reasons.append(f"newcomer {newc_c} served no parseable dbmap")
                sample_ok = False
                continue
            for mt in maps:
                nc = set(DBID_RE.findall(mt))
                if nc != surv_map:
                    reasons.append(
                        f"newcomer {newc_c} dbid set disagrees: "
                        f"{sorted(nc)} vs {sorted(surv_map)}"
                    )
                    sample_ok = False
                    continue
                names = exact_db_names([mt])
                missing = [n for n in REQUIRED_DB_NAMES if n not in names]
                if missing:
                    reasons.append(
                        f"newcomer {newc_c} agreed map lacks required clustered "
                        f"DBs {missing}; name fields: {sorted(names)}"
                    )
                    sample_ok = False
        if sample_ok:
            proved += 1
    if surv_seen < 1:
        print("no survivor getdbmap captured; sampler missed ctdb")
        return 1
    if proved < 1:
        print("no overlap snapshot proves a joined clustered DB:")
        for r in reasons[:5]:
            print(f"  - {r}")
        return 1
    print(
        f"clustered join proof OK in {proved} overlap snapshot(s): "
        f"Size=2/Recovery NORMAL/exactly-both-members-OK bundled per "
        f"container on both sides with agreeing clustered dbmaps carrying "
        f"{', '.join(REQUIRED_DB_NAMES)} (dead tombstone entries tolerated, "
        f"a third OK line fails)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
