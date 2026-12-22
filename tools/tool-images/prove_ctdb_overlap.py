#!/usr/bin/env python3
"""Tenth-review finding 1: bundled clustered-join proof for the CTDB overlap.

A bare dbid-set agreement proves nothing about cluster membership: two
daemons built from the same smb.conf serve identical dbid sets while
unjoined, singleton, or split. So a sample counts as proof only when the
SAME sample shows, on BOTH sides, a joined cluster (Size:2, Recovery
mode:NORMAL, exactly the two member node IPs OK, no degradation flags
on the member lines) AND the clustered dbmaps agree AND the agreed map
carries the clustered lock databases (locking, brlock).

Number of nodes is deliberately NOT pinned to 2: ctdb keeps dead nodes
in its known-nodes list, so after a tombstoned switch the status reads
Number of nodes:3 with Size:2. Only the two live members may read OK;
a third OK line (a resurrected generation) fails the proof.

Reads one overlap log in the sampler format (see
samba-converge-switch.sh, pnn-overlap-gen3.log). Exits 0 with a
readback line on proof, 1 with a loud reason otherwise.
"""

import re
import sys

DBID_RE = re.compile(r"dbid:0x[0-9a-fA-F]+")
NUMBER_RE = re.compile(r"^Number of nodes:\s*(\d+)", re.MULTILINE)
SIZE_RE = re.compile(r"^Size:\s*(\d+)", re.MULTILINE)
DEGRADED_RE = re.compile(
    r"DISCONNECTED|UNHEALTHY|INCONSISTENT|SPLITBRAIN|INACTIVE|BANNED|STOPPED"
)
# Tenth-review finding 1: the clustered lock databases that must be
# present in the agreed map. brlock is evidenced in-repo (the product
# notes lock-dir contents brlock/gencache/serverid); locking is the
# canonical CTDB-clustered database. A mismatch prints the actual dbid
# lines so the real path decides loudly, never silently.
REQUIRED_DB_NAMES = ("locking", "brlock")


def parse_sections(block):
    """List of ((side, kind), text); several newcomers may share a kind."""
    sections = []
    cur, buf = None, []
    for ln in block.splitlines() + ["--- end"]:
        if ln.startswith("--- "):
            if cur is not None:
                sections.append((cur, "\n".join(buf)))
            cur, buf = None, []
            m = re.match(r"--- (survivor|newcomer) \S+ (nodes|ctdb status|getdbmap):$", ln)
            if m:
                side = "surv" if m.group(1) == "survivor" else "newc"
                kind = {"nodes": "nodes", "ctdb status": "status", "getdbmap": "map"}[
                    m.group(2)
                ]
                cur = (side, kind)
        elif cur is not None:
            buf.append(ln)
    return sections


def texts(sections, side, kind):
    return [t for (s, k), t in sections if s == side and k == kind]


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
        surv_map = set(DBID_RE.findall("\n".join(texts(sec, "surv", "map"))))
        if surv_map:
            surv_seen += 1
        newc_maps = [m for m in (set(DBID_RE.findall(t)) for t in texts(sec, "newc", "map")) if m]
        if not surv_map or not newc_maps:
            continue
        surv_statuses = texts(sec, "surv", "status")
        ok_s, why_s = joined_status(surv_statuses[0] if surv_statuses else None, gen2_ip, gen3_ip)
        if not ok_s:
            reasons.append(f"survivor status not joined: {why_s}")
            continue
        newc_statuses = texts(sec, "newc", "status")
        joined_newc = False
        for st in newc_statuses:
            ok_n, _ = joined_status(st, gen2_ip, gen3_ip)
            if ok_n:
                joined_newc = True
                break
        if not joined_newc:
            reasons.append("no newcomer status joined in sample")
            continue
        for nc in newc_maps:
            if nc != surv_map:
                reasons.append(f"dbid sets disagree: {sorted(nc)} vs {sorted(surv_map)}")
                continue
            dbid_lines = [
                ln
                for ln in "\n".join(texts(sec, "surv", "map") + texts(sec, "newc", "map")).splitlines()
                if DBID_RE.search(ln)
            ]
            missing = [n for n in REQUIRED_DB_NAMES if not any(n in ln for ln in dbid_lines)]
            if missing:
                reasons.append(
                    f"agreed map lacks required clustered DBs {missing}; dbid lines: {dbid_lines}"
                )
                continue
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
        f"Size=2/Recovery NORMAL/exactly-both-members-OK bundled on both "
        f"sides with agreeing clustered dbmaps carrying "
        f"{', '.join(REQUIRED_DB_NAMES)} (dead tombstone entries tolerated, "
        f"a third OK line fails)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
