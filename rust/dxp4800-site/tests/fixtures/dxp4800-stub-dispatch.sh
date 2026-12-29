#!/usr/bin/env bash
# Pre-existing stub dispatcher for the lifecycle tests (NAS-49).
#
# ETXTBSY background (see proofs/alpha16/ExecCoherence.lean): exec'ing a
# freshly-written script can observe a kernel-side stale "writer present"
# state even after userspace write+close+chmod complete, and no userspace
# discipline (ordering, fsync, sleeps, unique paths, atomic rename)
# drains it. Tests must therefore never exec a file they just wrote.
# This dispatcher is committed to the repo, so at exec time it is a
# pre-existing binary (the /bin/true case, 4000+ clean execs). Per-test
# behavior lives in "${0}.body", a data file the test writes (never
# execs) before spawn: reads of a fully written+closed file are coherent
# by program order, and only exec consults the racy kernel state.
# Positional params ($1, $2, $*) pass through sourcing unchanged, and a
# body's `exit N` exits this dispatcher with N.
_body="${0}.body"
# shellcheck disable=SC1090
. "${_body}"
