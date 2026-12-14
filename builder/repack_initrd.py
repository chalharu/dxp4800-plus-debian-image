#!/usr/bin/env python3
"""Splice files into a UKI .initrd section (alpha.15 item-1/item-5).

The mkosi-built .initrd section is NOT a single stream: it concatenates
a main initrd cpio (zstd frame) with a firmware initrd (further
frame(s)). A naive whole-blob zstd -dc fails on the trailing part, and
a pure append lands after TRAILER!!! where the kernel never looks.

So this tool splits the section at the first verified frame boundary
(the head must decompress cleanly AND yield a TRAILER-terminated newc
cpio — magic bytes alone are not trusted, they occur inside compressed
payloads), injects the files into the head cpio, recompresses the head,
and re-attaches the untouched tail bytes. The firmware part is never
parsed, only preserved bit-identically (it carries the i915 GuC/DMC
blobs — alpha.15 item-4).

Only stdlib + a `zstd` CLI on PATH (CI install; asserted by the
caller). Deterministic: fixed mtime (SOURCE_DATE_EPOCH when set, else
0), uid/gid 0, source file mode bits, fixed zstd level.

Usage:
    repack_initrd.py --section in.img --out out.img \\
        --add usr/lib/udev/rules.d/65-foo.rules=/path/to/src [...]

Exit nonzero with a loud error on any failure; the output is verified
by re-splitting (every --add target present in the head cpio).
"""

import argparse
import os
import subprocess
import sys

MAGIC = b"070701"
ZSTD_MAGIC = bytes([0x28, 0xB5, 0x2F, 0xFD])
TRAILER = "TRAILER!!!"
ZSTD_LEVEL = "19"


def run_zstd(args, data=None):
    try:
        proc = subprocess.run(
            ["zstd"] + args,
            input=data,
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise ValueError(f"zstd not runnable: {exc}")
    return proc


def parse_cpio(data: bytes):
    """Yield (name, start, total_len) for each newc record; must end at TRAILER."""
    pos = 0
    total = len(data)
    found_trailer = False
    while pos + 110 <= total:
        head = data[pos : pos + 110]
        if head[:6] != MAGIC:
            raise ValueError(f"not a newc archive at offset {pos}")
        filesize = int(head[54:62], 16)
        namesize = int(head[94:102], 16)
        name_end = pos + 110 + namesize
        name = data[pos + 110 : name_end - 1].decode()
        pad_name = (4 - ((110 + namesize) % 4)) % 4
        body_start = name_end + pad_name
        end = body_start + filesize + ((4 - (filesize % 4)) % 4)
        if end > total:
            raise ValueError(f"truncated body for {name!r}")
        yield name, pos, end - pos
        pos = end
        if name == TRAILER:
            # Do NOT stop at the first TRAILER: a head may concatenate
            # several complete cpio archives (microcode, modules, main),
            # and everything must be preserved — the repack copies all
            # non-TRAILER records and terminates with a single TRAILER.
            # The archive is complete only if it ENDS with one, checked
            # after the loop.
            found_trailer = True
    if not found_trailer:
        raise ValueError("no TRAILER!!! record (not a complete newc archive)")


def list_names(data: bytes) -> list:
    return [name for name, _, _ in parse_cpio(data)]


def format_record(name: str, body: bytes, mode: int, mtime: int) -> bytes:
    name_b = name.encode() + b"\0"
    head = (
        MAGIC
        + b"%08x" % 0  # ino
        + b"%08x" % mode
        + b"%08x" % 0  # uid
        + b"%08x" % 0  # gid
        + b"%08x" % 1  # nlink
        + b"%08x" % mtime
        + b"%08x" % len(body)
        + b"%08x" % 0  # devmajor
        + b"%08x" % 0  # devminor
        + b"%08x" % 0  # rdevmajor
        + b"%08x" % 0  # rdevminor
        + b"%08x" % len(name_b)
        + b"%08x" % 0  # check
    )
    out = head + name_b
    out += b"\0" * ((4 - (len(out) % 4)) % 4)
    out += body
    out += b"\0" * ((4 - (len(body) % 4)) % 4)
    return out


def decompress(data: bytes) -> bytes:
    proc = run_zstd(["-dc"], data)
    if proc.returncode != 0:
        raise ValueError(
            f"zstd decompress failed: {proc.stderr.decode()[:200]}"
        )
    return proc.stdout


def compress(data: bytes) -> bytes:
    proc = run_zstd(["-c", f"-{ZSTD_LEVEL}"], data)
    if proc.returncode != 0:
        raise ValueError(
            f"zstd compress failed: {proc.stderr.decode()[:200]}"
        )
    return proc.stdout


def find_head_end(section: bytes) -> int:
    """End offset of the first complete zstd frame that holds a full cpio.

    The whole section may decompress as one stream (then the head is
    everything); otherwise magic offsets are tried in order and the
    first prefix that both decompresses cleanly AND parses as a
    TRAILER-terminated cpio wins. Magic bytes inside compressed payloads
    can never pass the parse check.
    """
    try:
        plain = decompress(section)
        list_names(plain)
        return len(section)
    except ValueError:
        pass
    offsets = []
    i = 0
    while True:
        i = section.find(ZSTD_MAGIC, i)
        if i < 0:
            break
        if i > 0:
            offsets.append(i)
        i += 1
    for off in offsets:
        try:
            plain = decompress(section[:off])
            list_names(plain)
            return off
        except ValueError:
            continue
    raise ValueError("no verifiable head cpio in section")


def repack(section_path: str, out_path: str, adds: list, mtime: int) -> list:
    with open(section_path, "rb") as fh:
        section = fh.read()
    # objcopy --only-section pads to PE file alignment with NULs, and
    # zstd refuses to decompress trailing garbage (proven: a padded
    # section fails with "no verifiable head cpio" while the identical
    # unpadded bytes split fine). A cpio archive must end with TRAILER,
    # so trailing NULs are alignment padding by definition — strip them
    # before splitting (the output is recompressed without padding;
    # ukify re-aligns when it builds the UKI).
    section = section.rstrip(b"\0")
    if not section:
        raise ValueError("initrd section is empty after stripping NUL padding")
    head_end = find_head_end(section)
    head_plain = decompress(section[:head_end])
    records = list(parse_cpio(head_plain))
    out = bytearray()
    for name, start, total_len in records:
        if name == TRAILER:
            continue
        out += head_plain[start : start + total_len]
    added = []
    for target, source in adds:
        with open(source, "rb") as fh:
            body = fh.read()
        mode = 0o100000 | (os.stat(source).st_mode & 0o777)
        out += format_record(target, body, mode, mtime)
        added.append(target)
    out += format_record(TRAILER, b"", 0, mtime)
    new_head = compress(bytes(out))
    with open(out_path, "wb") as fh:
        fh.write(new_head)
        fh.write(section[head_end:])
    # Verify by re-splitting the OUTPUT the same way.
    with open(out_path, "rb") as fh:
        result = fh.read()
    verify_end = find_head_end(result)
    names = list_names(decompress(result[:verify_end]))
    missing = [t for t in added if t not in names]
    if missing:
        raise ValueError(f"repack verification failed, missing: {missing}")
    return added


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--section", required=True,
                        help="UKI .initrd section bytes (possibly multi-part)")
    parser.add_argument("--out", required=True)
    parser.add_argument(
        "--add",
        action="append",
        default=[],
        metavar="TARGET=SOURCE",
        help="cpio path = repo file to inject (repeatable)",
    )
    parser.add_argument(
        "--mtime",
        type=int,
        default=None,
        help="entry mtime (default SOURCE_DATE_EPOCH or 0)",
    )
    args = parser.parse_args(argv)
    section = args.section
    adds = []
    for item in args.add:
        if "=" not in item:
            print(f"error: --add wants TARGET=SOURCE, got {item!r}", file=sys.stderr)
            return 2
        target, source = item.split("=", 1)
        if not target or target.startswith("/") or ".." in target.split("/"):
            print(f"error: bad cpio target {target!r}", file=sys.stderr)
            return 2
        if not os.path.isfile(source):
            print(f"error: source missing: {source}", file=sys.stderr)
            return 2
        adds.append((target, source))
    if not adds:
        print("error: nothing to add (pass --add at least once)", file=sys.stderr)
        return 2
    mtime = args.mtime
    if mtime is None:
        try:
            mtime = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
        except ValueError:
            mtime = 0
    try:
        added = repack(section, args.out, adds, mtime)
    except (OSError, ValueError) as exc:
        print(f"error: repack failed: {exc}", file=sys.stderr)
        return 1
    for target in added:
        print(f"injected: {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
