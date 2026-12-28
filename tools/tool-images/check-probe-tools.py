#!/usr/bin/env python3
"""Probe execution-environment gate (alpha.16.10 field review, item 1).

The nas102 field failure: the versitygw contract declares a command probe
needing bash/openssl/grep/cat, but the runtime image is distroless (not
even sh), so every probe died with `crun: executable file 'sh' not found`
and the entry switch never passed. This gate makes that class loud in CI:

1. RULE distroless: a `kind: command` probe on a distroless-based image
   must declare `location: host`. A container-located command probe on a
   shell-less image can never pass, so it fails the gate (this is the
   exact field shape).
2. RULE host tools: every external command in a `location: host` probe
   must be in HOST_TOOLS. `openssl` and the CA bundle are evidenced live
   by grepping builder/mkosi.conf (removing them from the host image
   fails the gate); the rest are Debian required-priority base tools
   (verified 2026-12-29 against the forky Packages index: mawk and
   diffutils are both Priority: required, as are bash/coreutils/grep/sed).
3. RULE container tools: every external command in a `location: container`
   probe (the default) must be a shell builtin/keyword or be provided by
   a package the image's own Containerfile installs (apt-get install lines
   are read live, so dropping a needed package fails the gate) or by the
   Debian required base above.

Usage: check-probe-tools.py [--root DIR] [--contracts DIR --skeleton DIR]
       check-probe-tools.py --self-test   (negative fixtures must fail)

Stdlib only. Exit 0 iff every command probe in every contract passes.
"""

import os
import re
import shlex
import sys

# Shell builtins/keywords: never external executables. FLOW keywords are
# followed by a command in the same segment (`if kinit ...`), so the
# scan continues past them; TERMINAL builtins take only operands
# (`echo failed`, `exit 1`), so the scan stops at them.
FLOW = {
    "if", "then", "else", "elif", "fi", "while", "until", "do",
    "done", "esac", "{", "}", "!", "[[", "]]", "function",
}
BUILTINS = FLOW | {
    ".", ":", "[", "alias", "bg", "break", "builtin", "cd",
    "command", "continue", "declare", "echo", "eval", "exec",
    "exit", "export", "false", "fg", "getopts", "hash", "jobs",
    "kill", "let", "local", "printf", "pwd", "read", "readonly",
    "return", "set", "shift", "source", "test",
    "times", "trap", "true", "type", "ulimit", "umask", "unalias",
    "unset", "wait",
}

# Debian required-priority base tools (Priority: required in the forky
# Packages index, so present in every Debian rootfs incl. slim/minbase).
DEBIAN_REQUIRED_BASE = {
    "sh", "bash", "dash", "cat", "grep", "sed", "awk", "cmp",
    "test", "[", "echo", "printf", "head", "tail", "tr", "cut",
    "basename", "dirname", "timeout", "true", "false", "ls",
}

# Container-probe tool -> acceptable providing packages (any one must be
# in the image's own apt-get install lines, read live from its
# Containerfile). Tools in DEBIAN_REQUIRED_BASE need no package.
CONTAINER_PKG_TOOLS = {
    "pgrep": ["procps"],
    "kinit": ["heimdal-clients", "krb5-user"],
    "kvno": ["krb5-user"],
    "ldapwhoami": ["ldap-utils"],
    "openssl": ["openssl"],
    "ctdb": ["ctdb"],
    "targetcli": ["targetcli-fb"],
}

# Host-probe tools. openssl + the CA bundle are evidenced live against
# builder/mkosi.conf (see check_host_evidence); the rest are Debian
# required-priority base tools, same basis as DEBIAN_REQUIRED_BASE.
HOST_TOOLS = {
    "sh", "bash", "cat", "grep", "openssl", "timeout",
    "test", "[", "echo", "printf", "true", "false", "head",
}


def repo_root():
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.dirname(os.path.dirname(here))


def read_text(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def find_probe_block(text):
    """Return (kind, location, command) for the file's probe block.

    Handles both `entry:`-nested `probe:` and top-level `probe:`
    (legacy discovery shape). Exactly one probe block per contract.
    """
    lines = text.splitlines()
    start = None
    indent = None
    for i, line in enumerate(lines):
        m = re.match(r"^(\s*)probe:\s*$", line)
        if m:
            start = i
            indent = len(m.group(1))
            break
    if start is None:
        return (None, "container", None)
    # `probe:` children are more indented; `command: >-` continuations
    # are still more indented than `command:` itself.
    cmd_indent = None
    in_cmd = False
    kind = None
    location = "container"
    cmd_lines = []
    for line in lines[start + 1:]:
        if line.strip() == "" or line.strip().startswith("#"):
            if in_cmd and line.strip() == "":
                continue
            if line.strip().startswith("#"):
                continue
            if not in_cmd:
                continue
        cur = len(line) - len(line.lstrip(" "))
        if cur <= indent and line.strip() != "":
            break
        stripped = line.strip()
        if in_cmd:
            if cur <= cmd_indent:
                in_cmd = False
            else:
                # YAML `>-` fold: continuation lines join with spaces.
                cmd_lines.append(stripped)
                continue
        m = re.match(r"^kind:\s*(\S+)\s*$", stripped)
        if m:
            kind = m.group(1)
            continue
        m = re.match(r"^location:\s*(\S+)\s*$", stripped)
        if m:
            location = m.group(1)
            continue
        m = re.match(r"^command:\s*>\-\s*$", stripped)
        if m:
            in_cmd = True
            cmd_indent = cur
            continue
        m = re.match(r"^command:\s*['\"]?(.*?)['\"]?\s*$", stripped)
        if m and not in_cmd:
            cmd_lines.append(m.group(1))
    command = " ".join(cmd_lines) if cmd_lines else None
    return (kind, location, command)


def strip_placeholders(command):
    """Remove `{param}` template spans (never `$`-prefixed shell forms).

    Only bare `{name}` words count: a shell group like `{ cat ...; }`
    contains spaces and is never a template key, so it must survive.
    """
    return re.sub(r"(?<!\$)\{[A-Za-z_][A-Za-z0-9_]*\}", " ", command)


ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")

# Wrappers that run another command as their operand (`timeout 30 kinit`):
# the wrapper is a tool AND the scan continues past it.
WRAPPERS = {"timeout", "time"}


def split_shell(text):
    """Split at shell operators outside quotes (quoted `|` stays whole)."""
    parts, buf = [], []
    quote = None
    i = 0
    while i < len(text):
        c = text[i]
        if quote is not None:
            buf.append(c)
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "'\"`":
            quote = c
            buf.append(c)
            i += 1
            continue
        if text.startswith("&&", i) or text.startswith("||", i):
            parts.append("".join(buf))
            buf = []
            i += 2
            continue
        if c in ";|()&\n":
            parts.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(c)
        i += 1
    parts.append("".join(buf))
    return parts


def pull_cmdsubs(text):
    """Split out `$(...)` spans (balanced, quote-aware): returns
    (outer, [inners]). Inners are scanned as their own segments so
    tools inside command substitutions are not missed, while quoted
    paths like "/proc/$(...)/cmdline" never become fake tools."""
    outer = []
    inners = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "$" and i + 1 < n and text[i + 1] == "(":
            # Distinguish arithmetic `$((...))` (never a tool) from
            # command substitution.
            if i + 2 < n and text[i + 2] == "(":
                j = text.find("))", i + 3)
                outer.append(" ")
                i = (j + 2) if j != -1 else n
                continue
            depth = 0
            quote = None
            j = i + 1
            while j < n:
                c = text[j]
                if quote is not None:
                    if c == quote:
                        quote = None
                elif c in "'\"`":
                    quote = c
                elif c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            inners.append(text[i + 2:j])
            outer.append(" ")
            i = j + 1 if j < n else n
        else:
            outer.append(text[i])
            i += 1
    return "".join(outer), inners


def scan_tokens(tokens):
    """Command-position walk over one operator-free segment."""
    found = set()
    idx = 0
    while idx < len(tokens):
        raw = tokens[idx]
        tok = raw.strip("\"'")
        if tok in ("for", "select", "case"):
            # `for VAR in ...` / `case WORD in`: skip the subject words;
            # the body lives in later segments (`do ...; done`, `;;`).
            idx += 3
            return found, True
        if tok in FLOW:
            idx += 1
            continue
        if tok in WRAPPERS:
            found.add(tok)
            idx += 1
            # Skip flags/durations, then the wrapped command is one.
            while idx < len(tokens) and (
                tokens[idx].startswith("-")
                or re.fullmatch(r"\d+", tokens[idx] or "")
                or ASSIGN.match(tokens[idx])
            ):
                idx += 1
            if idx < len(tokens):
                wrapped = os.path.basename(tokens[idx].strip("\"'"))
                if wrapped and wrapped not in BUILTINS and "/" not in tokens[idx]:
                    found.add(wrapped)
            return found, True
        if tok in BUILTINS or ASSIGN.match(raw) or tok.startswith("$"):
            if tok in BUILTINS:
                # Builtin with operand position (exit/echo/test/...):
                # operands are never tools; stop this segment.
                return found, True
            idx += 1
            continue
        if "/" in raw:
            # Absolute/relative path in command position: probes use
            # bare tool names, so this is a file operand, not a tool.
            return found, True
        tool = os.path.basename(tok)
        if tool and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*", tool):
            found.add(tool)
        return found, True
    return found, False


def extract_tools(command):
    """Heuristic command-position scan (deterministic, no execution)."""
    text = strip_placeholders(command)
    # `${var}` expansions never hold commands.
    text = re.sub(r"\$\{[^{}]*\}", " ", text)
    # fd-duplication redirections (`2>&1`, `>&2`) are not background `&`.
    text = re.sub(r"\d*>&\d*", " ", text)
    outer, inners = pull_cmdsubs(text)
    tools = set()
    segments = split_shell(outer)
    for inner in inners:
        segments.extend(split_shell(inner))
    for segment in segments:
        try:
            tokens = shlex.split(segment, posix=True)
        except ValueError:
            tokens = segment.split()
        found, _ = scan_tokens(tokens)
        tools |= found
    return tools


def containerfile_apt_packages(path):
    text = re.sub(r"\\\n", " ", read_text(path))
    pkgs = set()
    for line in text.splitlines():
        for chunk in re.split(r"apt-get install\b", line)[1:]:
            first = re.split(r"&&|\|\||[;|]", chunk)[0]
            for raw in first.split():
                word = raw.strip()
                if not word or word.startswith("-") or "/" in word or word.endswith(".deb"):
                    continue
                pkgs.add(word.split("=")[0])
    return pkgs


def image_is_distroless(containerfile):
    for line in read_text(containerfile).splitlines():
        s = line.strip()
        if s.startswith("FROM ") and "distroless" in s:
            return True
    return False


def check_host_evidence(root):
    """Live evidence that the NAS host provides openssl + CA bundle."""
    mkosi = os.path.join(root, "builder", "mkosi.conf")
    try:
        text = read_text(mkosi)
    except OSError as e:
        return [f"cannot read builder/mkosi.conf: {e}"]
    problems = []
    if not re.search(r"^\s*openssl,\s*$", text, re.MULTILINE):
        problems.append("builder/mkosi.conf no longer ships openssl (host probes need it)")
    if not re.search(r"^\s*ca-certificates,\s*$", text, re.MULTILINE):
        problems.append("builder/mkosi.conf no longer ships ca-certificates (host probes need the system bundle)")
    return problems


def check_tree(contracts_dir, skeleton_dir, root):
    problems = []
    for name in sorted(os.listdir(contracts_dir)):
        if not (name.startswith("dxp4800-") and name.endswith(".app.yaml")):
            continue
        app = name[len("dxp4800-"):-len(".app.yaml")]
        text = read_text(os.path.join(contracts_dir, name))
        kind, location, command = find_probe_block(text)
        if kind != "command" or not command:
            continue
        if location not in ("host", "container"):
            problems.append(
                f"{app}: probe location {location!r} is not 'host' or 'container'"
            )
            continue
        cfile = os.path.join(skeleton_dir, f"dxp4800-{app}.Containerfile")
        if not os.path.isfile(cfile):
            problems.append(f"{app}: no Containerfile for probe environment check")
            continue
        distroless = image_is_distroless(cfile)
        if distroless and location != "host":
            problems.append(
                f"{app}: distroless image with a container-located command probe "
                f"(needs `location: host`; in-container sh does not exist)"
            )
        tools = extract_tools(command)
        if location == "host":
            problems.extend(check_host_evidence(root))
            for t in sorted(tools):
                if t not in HOST_TOOLS:
                    problems.append(
                        f"{app}: host probe needs {t!r}, not in HOST_TOOLS "
                        f"(extend the map with mkosi.conf evidence)"
                    )
        else:
            try:
                pkgs = containerfile_apt_packages(cfile)
            except OSError as e:
                problems.append(f"{app}: cannot read {cfile}: {e}")
                continue
            for t in sorted(tools):
                if t in DEBIAN_REQUIRED_BASE:
                    continue
                want = CONTAINER_PKG_TOOLS.get(t)
                if want is None:
                    problems.append(
                        f"{app}: container probe needs {t!r} with no known "
                        f"provider (extend CONTAINER_PKG_TOOLS + Containerfile)"
                    )
                elif not any(p in pkgs for p in want):
                    problems.append(
                        f"{app}: container probe needs {t!r} (providers {want}) "
                        f"but {os.path.basename(cfile)} installs none of them"
                    )
    return problems


def self_test():
    """Negative fixtures: the gate must fire, not blanket-pass."""
    import shutil
    import subprocess
    import tempfile

    failures = []

    def run(contracts, skeleton):
        return subprocess.run(
            [sys.executable, os.path.abspath(__file__),
             "--contracts", contracts, "--skeleton", skeleton],
            capture_output=True, text=True, check=False,
        )

    # Fixture A: distroless image + container-located command probe
    # (the exact nas102 field shape) must FAIL.
    d = tempfile.mkdtemp(prefix="probe-gate-neg-a-")
    try:
        shutil.copy(
            os.path.join(repo_root(), "tools", "tool-images",
                         "dxp4800-versitygw.app.yaml"),
            os.path.join(d, "dxp4800-versitygw.app.yaml"),
        )
        text = read_text(os.path.join(d, "dxp4800-versitygw.app.yaml"))
        text = text.replace("location: host", "location: container")
        assert "location: container" in text
        with open(os.path.join(d, "dxp4800-versitygw.app.yaml"), "w") as f:
            f.write(text)
        sk = tempfile.mkdtemp(prefix="probe-gate-neg-a-skel-")
        try:
            shutil.copy(
                os.path.join(repo_root(), "tools", "tool-images",
                             "dxp4800-versitygw.Containerfile"),
                os.path.join(sk, "dxp4800-versitygw.Containerfile"),
            )
            r = run(d, sk)
            if r.returncode == 0:
                failures.append("fixture A (distroless+container probe) passed; gate is blind")
            elif "distroless" not in (r.stdout + r.stderr):
                failures.append(f"fixture A failed for the wrong reason: {r.stdout}{r.stderr}"[:300])
        finally:
            shutil.rmtree(sk, ignore_errors=True)
    finally:
        shutil.rmtree(d, ignore_errors=True)

    # Fixture B: host probe with an unknown tool must FAIL.
    d = tempfile.mkdtemp(prefix="probe-gate-neg-b-")
    try:
        with open(os.path.join(d, "dxp4800-demo.app.yaml"), "w") as f:
            f.write("app: demo\nentry:\n  probe:\n    kind: command\n"
                    "    location: host\n    command: 'frobnicate-xyz --check'\n")
        sk = tempfile.mkdtemp(prefix="probe-gate-neg-b-skel-")
        try:
            with open(os.path.join(sk, "dxp4800-demo.Containerfile"), "w") as f:
                f.write("FROM gcr.io/distroless/static-debian13\n")
            r = run(d, sk)
            if r.returncode == 0:
                failures.append("fixture B (unknown host tool) passed; gate is blind")
        finally:
            shutil.rmtree(sk, ignore_errors=True)
    finally:
        shutil.rmtree(d, ignore_errors=True)

    # Fixture C: valid host probe (versitygw shape) must PASS.
    d = tempfile.mkdtemp(prefix="probe-gate-pos-c-")
    try:
        shutil.copy(
            os.path.join(repo_root(), "tools", "tool-images",
                         "dxp4800-versitygw.app.yaml"),
            os.path.join(d, "dxp4800-versitygw.app.yaml"),
        )
        sk = tempfile.mkdtemp(prefix="probe-gate-pos-c-skel-")
        try:
            shutil.copy(
                os.path.join(repo_root(), "tools", "tool-images",
                             "dxp4800-versitygw.Containerfile"),
                os.path.join(sk, "dxp4800-versitygw.Containerfile"),
            )
            r = run(d, sk)
            if r.returncode != 0:
                failures.append(f"fixture C (valid host probe) failed: {r.stdout}{r.stderr}"[:300])
        finally:
            shutil.rmtree(sk, ignore_errors=True)
    finally:
        shutil.rmtree(d, ignore_errors=True)

    # Fixture D: unknown probe location must FAIL.
    d = tempfile.mkdtemp(prefix="probe-gate-neg-d-")
    try:
        with open(os.path.join(d, "dxp4800-demo.app.yaml"), "w") as f:
            f.write("app: demo\nentry:\n  probe:\n    kind: command\n"
                    "    location: moon\n    command: 'true'\n")
        sk = tempfile.mkdtemp(prefix="probe-gate-neg-d-skel-")
        try:
            with open(os.path.join(sk, "dxp4800-demo.Containerfile"), "w") as f:
                f.write("FROM docker.io/library/debian:forky-slim\n")
            r = run(d, sk)
            if r.returncode == 0:
                failures.append("fixture D (unknown location) passed; gate is blind")
        finally:
            shutil.rmtree(sk, ignore_errors=True)
    finally:
        shutil.rmtree(d, ignore_errors=True)

    if failures:
        print("self-test failures:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("self-test: A/B/D fail closed, C passes")
    return 0


def main(argv):
    root = repo_root()
    contracts = os.path.join(root, "tools", "tool-images")
    skeleton = contracts
    args = list(argv)
    if "--self-test" in args:
        return self_test()
    while args:
        a = args.pop(0)
        if a == "--root":
            root = args.pop(0)
            contracts = os.path.join(root, "tools", "tool-images")
            skeleton = contracts
        elif a == "--contracts":
            contracts = args.pop(0)
        elif a == "--skeleton":
            skeleton = args.pop(0)
        else:
            print(f"unknown argument: {a}", file=sys.stderr)
            return 2
    problems = check_tree(contracts, skeleton, root)
    if problems:
        print("probe tool gate failures:")
        for p in problems:
            print(f"  - {p}")
        return 1
    print("probe tool gate: all command probes declare a runnable environment")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
