#!/usr/bin/env python3
"""Reproduce an already-signed APK exactly; no build or signing occurs here."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import zipfile


MAX_APK_BYTES = 256 * 1024 * 1024
MAX_OPERATIONS = 100_000


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def valid_integer(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("patch", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--base-sha256", required=True)
    parser.add_argument("--target-sha256", required=True)
    parser.add_argument("--patch-sha256", required=True)
    args = parser.parse_args()
    for digest in (args.base_sha256, args.target_sha256, args.patch_sha256):
        require(re.fullmatch(r"[0-9a-f]{64}", digest) is not None, "Invalid expected SHA-256")
    require(args.base.stat().st_size <= MAX_APK_BYTES, "Base APK exceeds size limit")
    require(args.patch.stat().st_size <= MAX_APK_BYTES, "Patch exceeds size limit")
    require(not args.output.exists(), "Output already exists")
    base = args.base.read_bytes()
    require(sha256(base) == args.base_sha256, "Base APK SHA-256 mismatch")
    require(sha256(args.patch.read_bytes()) == args.patch_sha256, "Patch SHA-256 mismatch")
    with zipfile.ZipFile(args.patch) as package:
        require(sorted(package.namelist()) == ["literals.bin", "manifest.json"], "Unexpected patch entries")
        require(package.getinfo("manifest.json").file_size <= 16 * 1024 * 1024, "Manifest exceeds size limit")
        require(package.getinfo("literals.bin").file_size <= MAX_APK_BYTES, "Literals exceed size limit")
        manifest = json.loads(package.read("manifest.json"))
        literals = package.read("literals.bin")
    require(isinstance(manifest, dict), "Invalid patch manifest")
    require(manifest.get("format") == "calup-exact-apk-replica-v1", "Unsupported patch format")
    require(manifest.get("base_sha256") == args.base_sha256, "Unexpected base hash in manifest")
    require(manifest.get("target_sha256") == args.target_sha256, "Unexpected target hash in manifest")
    require(manifest.get("base_size") == len(base), "Base size mismatch")
    require(manifest.get("literal_size") == len(literals), "Literal size mismatch")
    require(manifest.get("literal_sha256") == sha256(literals), "Literal SHA-256 mismatch")
    target_size = manifest.get("target_size")
    require(valid_integer(target_size) and target_size <= MAX_APK_BYTES, "Invalid target size")
    operations = manifest.get("operations")
    require(isinstance(operations, list) and 0 < len(operations) <= MAX_OPERATIONS, "Invalid operations")
    output = bytearray()
    for operation in operations:
        require(isinstance(operation, list) and len(operation) == 3, "Invalid operation")
        kind, offset, length = operation
        require(valid_integer(offset) and valid_integer(length) and length > 0, "Invalid byte range")
        require(kind in ("copy", "literal"), "Unknown operation")
        source = base if kind == "copy" else literals
        require(offset <= len(source) and length <= len(source) - offset, "Byte range outside source")
        require(length <= target_size - len(output), "Operations exceed target size")
        output.extend(source[offset:offset + length])
    require(len(output) == target_size, "Reconstructed APK size mismatch")
    actual_sha256 = sha256(output)
    require(actual_sha256 == args.target_sha256, "Reconstructed APK SHA-256 mismatch")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("xb") as destination:
        destination.write(output)
    checksum = args.output.with_name(args.output.name + ".sha256")
    checksum.write_text(f"{actual_sha256}  {args.output.name}\n", encoding="ascii")
    print(f"Verified exact signed APK: {args.output.name} ({len(output)} bytes)")
    print(f"SHA-256: {actual_sha256}")


if __name__ == "__main__":
    main()
