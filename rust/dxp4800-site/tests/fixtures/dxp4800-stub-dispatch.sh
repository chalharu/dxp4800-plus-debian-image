#!/bin/bash
# Pre-existing stub dispatcher for the lifecycle tests (NAS-49).
#
# NAS-91: absolute interpreter path on purpose. Some integration tests
# replace PATH wholesale with a stub dir (no /usr/bin on it); an
# `env`-based shebang would fail to resolve bash there, while /bin/bash
# exists on every runner (also symlinked into the hermetic stub dirs).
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
if [[ "${0}" != */* ]]; then
    # NAS-91: invoked via a PATH lookup (e.g. a findmnt stub dir prepended
    # to PATH), so $0 is bare and the sibling lookup would miss the test
    # dir. Resolve the executed entry through PATH to its .body data file.
    _resolved="$(command -v "${0}" 2>/dev/null || true)"
    [[ -n "${_resolved}" ]] && _body="${_resolved}.body"
fi
# shellcheck disable=SC1090
. "${_body}"
