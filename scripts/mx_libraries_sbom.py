#!/usr/bin/env python3
#
# Builds a CycloneDX 1.6 component list from the third-party "libraries"
# declared in the mx suite files (*/mx.*/suite.py). GraalVM's build
# dependencies live there rather than in pom.xml/package.json, so generic
# SBOM tools such as Syft do not see them.
#
# Usage:
#   mx_libraries_sbom.py --root . --output mx.cdx.json [--merge syft.cdx.json]
#
# With --merge, the mx components are appended to an existing CycloneDX
# document (de-duplicated by purl, then by name) and written to --output.

import argparse
import ast
import datetime
import glob
import json
import os
import subprocess
import sys
import uuid

# mx license identifiers -> SPDX license expressions
LICENSE_MAP = {
    "BSD-new": "BSD-3-Clause",
    "BSD-simplified": "BSD-2-Clause",
    "UPL": "UPL-1.0",
    "GPLv2": "GPL-2.0-only",
    "GPLv2-CPE": "GPL-2.0-only WITH Classpath-exception-2.0",
    "Apache-2.0": "Apache-2.0",
    "Apache-2.0-LLVM": "Apache-2.0 WITH LLVM-exception",
    "MIT": "MIT",
    "ICU": "ICU",
    "EPL-1.0": "EPL-1.0",
    "EPL-2.0": "EPL-2.0",
    "MPL-2.0": "MPL-2.0",
    "LGPLv21": "LGPL-2.1-only",
    "CDDL": "CDDL-1.0",
    "PSF-License": "PSF-2.0",
    "zlib": "Zlib",
}


def load_suite(path):
    tree = ast.parse(open(path, encoding="utf-8").read(), filename=path)
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", None) == "suite":
            return ast.literal_eval(node.value)
    return None


def licenses_for(value):
    if not value:
        return None
    ids = value if isinstance(value, list) else [value]
    out = []
    for lic in ids:
        spdx = LICENSE_MAP.get(lic)
        if spdx and " " in spdx:
            out.append({"expression": spdx})
        elif spdx:
            out.append({"license": {"id": spdx}})
        else:
            out.append({"license": {"name": lic}})
    return out


def hashes_for(digest):
    if not digest or ":" not in digest:
        return None
    alg, value = digest.split(":", 1)
    alg_map = {"sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512"}
    return [{"alg": alg_map[alg], "content": value}] if alg in alg_map else None


def component(suite_name, lib_name, lib):
    maven = lib.get("maven")
    props = [
        {"name": "graal:mx:suite", "value": suite_name},
        {"name": "graal:mx:library", "value": lib_name},
    ]
    if maven and isinstance(maven, dict) and "artifactId" in maven:
        group, artifact, version = maven.get("groupId", ""), maven["artifactId"], str(maven.get("version", ""))
        purl = f"pkg:maven/{group}/{artifact}@{version}" if version else f"pkg:maven/{group}/{artifact}"
        if maven.get("classifier"):
            purl += f"?classifier={maven['classifier']}"
        comp = {"type": "library", "group": group, "name": artifact, "purl": purl, "bom-ref": purl}
        if version:
            comp["version"] = version
    elif lib.get("urls"):
        ref = f"mx:{suite_name}:{lib_name}"
        comp = {"type": "library", "name": lib_name, "bom-ref": ref}
        if lib.get("version"):
            comp["version"] = str(lib["version"])
        refs = []
        for u in lib["urls"]:
            u = u.replace("{version}", str(lib.get("version", "")))
            if "{" in u:  # mx placeholder (e.g. {host}) resolved only at build time
                props.append({"name": "graal:mx:url-template", "value": u})
            else:
                refs.append({"type": "distribution", "url": u})
        if refs:
            comp["externalReferences"] = refs
    else:
        return None  # local/test-only or platform-specific placeholder
    if (lic := licenses_for(lib.get("license"))):
        comp["licenses"] = lic
    if (h := hashes_for(lib.get("digest"))):
        comp["hashes"] = h
    comp["properties"] = props
    return comp


def git(*args):
    try:
        return subprocess.check_output(["git", *args], text=True).strip()
    except Exception:
        return ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--output", required=True)
    ap.add_argument("--merge", help="existing CycloneDX JSON to merge into")
    args = ap.parse_args()

    components, seen = [], set()
    graal_version = ""
    for path in sorted(glob.glob(os.path.join(args.root, "*", "mx.*", "suite.py"))):
        suite = load_suite(path)
        if not suite:
            continue
        name = suite.get("name", os.path.basename(os.path.dirname(path))[3:])
        if name == "sdk":
            graal_version = str(suite.get("version", ""))
        for lib_name, lib in sorted(suite.get("libraries", {}).items()):
            if not isinstance(lib, dict):
                continue
            comp = component(name, lib_name, lib)
            if comp and comp["bom-ref"] not in seen:
                seen.add(comp["bom-ref"])
                components.append(comp)

    if args.merge:
        bom = json.load(open(args.merge, encoding="utf-8"))
        existing = bom.setdefault("components", [])
        keys = {c.get("purl") or c.get("name") for c in existing}
        added = [c for c in components if (c.get("purl") or c["name"]) not in keys]
        existing.extend(added)
        print(f"mx libraries: {len(components)} found, {len(added)} added to {args.merge}", file=sys.stderr)
    else:
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "tools": {"components": [{"type": "application", "name": "mx_libraries_sbom.py"}]},
                "component": {
                    "type": "application",
                    "name": "graalvm",
                    "version": graal_version,
                    "bom-ref": "graalvm",
                    "properties": [{"name": "git:commit", "value": git("rev-parse", "HEAD")}],
                },
            },
            "components": components,
        }
        print(f"mx libraries: {len(components)} components", file=sys.stderr)

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(bom, f, indent=2)


if __name__ == "__main__":
    main()
