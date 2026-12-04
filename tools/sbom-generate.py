#!/usr/bin/env python3
"""Generate an SPDX 2.3 JSON SBOM from an mkosi package manifest.

Reads the JSON manifest produced by mkosi (ManifestFormat=json), which lists
installed package names and versions, plus the image version and SHA256, and
emits a minimal but valid SPDX document. Debian package copyrights belong to
their respective upstreams; this SBOM describes *containment*, and licensing
of the image contents follows each package's own license (see NOTICE).
"""

import argparse
import hashlib
import json
import sys


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True,
                        help="mkosi manifest JSON (ManifestFormat=json output)")
    parser.add_argument("--image-version", required=True)
    parser.add_argument("--image-checksum", required=True,
                        help="SHA256 of the built image artifact")
    parser.add_argument("--output", required=True)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    with open(args.manifest, encoding="utf-8") as fh:
        manifest = json.load(fh)

    # mkosi manifest shape: {"packages": [{"name": ..., "version": ...}, ...]}.
    # Tolerate a bare list as well so CI stays robust across mkosi versions.
    if isinstance(manifest, dict):
        packages = manifest.get("packages", manifest.get("Packages", []))
    elif isinstance(manifest, list):
        packages = manifest
    else:
        print("error: unrecognized manifest shape", file=sys.stderr)
        return 1

    doc_namespace = (
        "https://github.com/chalharu/dxp4800-plus-debian-image"
        f"/sbom/dxp4800-host-{args.image_version}-"
        f"{hashlib.sha256(args.image_checksum.encode()).hexdigest()[:12]}"
    )

    spdx_packages = [
        {
            "SPDXID": "SPDXRef-Image",
            "name": "dxp4800-host",
            "versionInfo": args.image_version,
            "supplier": "NOASSERTION",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "verificationCode": {"packageVerificationCodeValue": args.image_checksum},
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
        }
    ]
    relationships = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relatedSpdxElement": "SPDXRef-Image",
            "relationshipType": "DESCRIBES",
        }
    ]

    for pkg in packages:
        if isinstance(pkg, dict):
            name = pkg.get("name", "unknown")
            version = pkg.get("version", "unknown")
        else:
            name, version = str(pkg), "unknown"
        ref = f"SPDXRef-Package-{name}"
        spdx_packages.append(
            {
                "SPDXID": ref,
                "name": f"debian:{name}",
                "versionInfo": str(version),
                "supplier": "NOASSERTION",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "NOASSERTION",
                "copyrightText": "NOASSERTION",
            }
        )
        relationships.append(
            {
                "spdxElementId": "SPDXRef-Image",
                "relatedSpdxElement": ref,
                "relationshipType": "CONTAINS",
            }
        )

    document = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"dxp4800-host-{args.image_version}",
        "documentNamespace": doc_namespace,
        "creationInfo": {
            "created": "1970-01-01T00:00:00Z",  # placeholder; CI rewrites with build date
            "creators": ["Tool: dxp4800-sbom-generate"],
        },
        "packages": spdx_packages,
        "relationships": relationships,
    }

    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(document, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(f"wrote {args.output} ({len(spdx_packages) - 1} packages)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
