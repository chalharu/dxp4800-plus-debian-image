#!/usr/bin/env python3
"""Prove the image ships every package the updater requires.

Parses `require <command> <package>` lines from the given shell scripts
(updater/update.sh) and asserts each named package is present in the mkosi
package manifest (ManifestFormat=json). Extra expected packages (host
daemons nothing invokes at deploy time, e.g. zfs-zed) ride along via
--expect. Any miss exits nonzero naming the absent package: that is the
alpha.7 objcopy gap (the deploying host IS this image once it runs, so a
require the image does not ship breaks the NEXT deploy, and the QEMU
slot-apply test never sees it because it deploys FROM the CI host).

`require_ci` lines are deliberately NOT parsed: CI-runner-only tools for
--emit-slot-ukis (ukify/objcopy on the runner; alpha.15 item-5 thin host)
must never become image prerequisites.

Manifest shapes follow builder/build.sh compare_manifests: a dict holding
a "packages"/"Packages" list, or a bare list; entries are {"name": ...}
dicts (or plain name strings).
"""

import argparse
import json
import re
import sys

REQUIRE_RE = re.compile(r"^[ \t]*require[ \t]+(\S+)[ \t]+(\S+)")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manifest",
        required=True,
        help="mkosi manifest JSON (ManifestFormat=json output)",
    )
    parser.add_argument(
        "scripts", nargs="+", help="shell scripts with require <cmd> <pkg> lines"
    )
    parser.add_argument(
        "--expect",
        action="append",
        default=[],
        metavar="PKG",
        help="extra package that must be in the manifest (repeatable)",
    )
    return parser.parse_args()


def required_packages(scripts: list) -> dict:
    required = {}
    for path in scripts:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                match = REQUIRE_RE.match(line)
                if match:
                    required.setdefault(match.group(2), []).append(
                        f"{path}:{match.group(1)}"
                    )
    return required


def manifest_packages(path: str) -> set:
    with open(path, encoding="utf-8") as fh:
        manifest = json.load(fh)
    items = (
        manifest.get("packages", manifest.get("Packages", manifest))
        if isinstance(manifest, dict)
        else manifest
    )
    names = set()
    for entry in items if isinstance(items, list) else []:
        if isinstance(entry, dict):
            names.add(entry.get("name", "?"))
        else:
            names.add(str(entry))
    return names


def main() -> int:
    args = parse_args()
    required = required_packages(args.scripts)
    for extra in args.expect:
        required.setdefault(extra, []).append("--expect")
    if not required:
        print("error: no require lines found in the given scripts", file=sys.stderr)
        return 2
    shipped = manifest_packages(args.manifest)
    print(f"required packages: {len(required)}; manifest packages: {len(shipped)}")
    missing = sorted(set(required) - shipped)
    if missing:
        for name in missing:
            users = ", ".join(required[name])
            print(f"error: manifest lacks '{name}' (required by {users})", file=sys.stderr)
        return 1
    print(f"all required packages ship in the image: {', '.join(sorted(required))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
