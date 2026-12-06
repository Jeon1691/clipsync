#!/usr/bin/env python3
# Copyright the ClipSync contributors.
# SPDX-License-Identifier: MIT
"""Verify vendored sources against checksum-pinned archives and committed diffs."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
# Path components that must never come from an archive: parent traversal, and
# Git metadata, which would configure the repository `git apply` runs in and
# which the comparison below skips. Compared case-insensitively, because macOS
# and Windows filesystems treat `.GIT` as the same directory as `.git`.
FORBIDDEN_ARCHIVE_PARTS = {"..", ".git"}


def has_forbidden_part(parts):
    """Whether any path component is forbidden, ignoring case."""
    return any(part.casefold() in FORBIDDEN_ARCHIVE_PARTS for part in parts)


def member_destination(member, prefix, work):
    """Return where a crate archive member belongs below work; reject anything else.

    crates.io archives hold only regular files below one `name-version/` prefix.
    Links, directories and devices are refused rather than skipped, and every
    destination must resolve inside work, so no entry can be written elsewhere.
    """
    if not member.isfile():
        raise SystemExit(f"Unsupported archive member type: {member.name}")
    if not member.name.startswith(prefix):
        raise SystemExit(f"Unexpected archive prefix: {member.name}")
    name = member.name[len(prefix):]
    relative = PurePosixPath(name)
    if (not name or relative.is_absolute() or "\\" in name
            or has_forbidden_part(relative.parts)):
        raise SystemExit(f"Unsafe archive path: {member.name}")
    base = work.resolve()
    destination = (base / name).resolve()
    if not destination.is_relative_to(base) or destination == base:
        raise SystemExit(f"Unsafe archive path: {member.name}")
    return name, destination


def extract_archive(archive, prefix, work, excluded):
    """Write the regular files of a crate archive below work, minus excluded names."""
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        members = tar.getmembers()
        destinations = [(member, *member_destination(member, prefix, work)) for member in members]
        for member, name, destination in destinations:
            if name in excluded:
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(tar.extractfile(member).read())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="Use only Cargo's existing archive cache")
    args = parser.parse_args()
    catalog = json.loads((ROOT / "vendor/sources.json").read_text())
    cargo = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    for source in catalog["sources"]:
        filename = f'{source["name"]}-{source["version"]}.crate'
        cached = next((cargo / "registry/cache").glob(f"*/{filename}"), None)
        if cached:
            archive = cached.read_bytes()
        elif args.offline:
            raise SystemExit(f"Missing cached archive: {filename}")
        else:
            with urllib.request.urlopen(source["archive_url"], timeout=30) as response:
                archive = response.read()
        if hashlib.sha256(archive).hexdigest() != source["archive_sha256"]:
            raise SystemExit(f"Archive checksum mismatch: {filename}")
        with tempfile.TemporaryDirectory(prefix="clipsync-source-verification-") as temporary:
            work = Path(temporary)
            prefix = filename.removesuffix(".crate") + "/"
            extract_archive(archive, prefix, work, catalog["excluded_archive_files"])
            subprocess.run(["git", "init", "-q", str(work)], check=True)
            subprocess.run(["git", "-C", str(work), "apply", str(ROOT / "vendor" / source["patch"])], check=True)
            expected = {str(p.relative_to(work)): p.read_bytes() for p in work.rglob("*")
                        if p.is_file() and not has_forbidden_part(p.relative_to(work).parts)}
            actual_root = ROOT / "vendor" / source["name"]
            actual = {str(p.relative_to(actual_root)): p.read_bytes() for p in actual_root.rglob("*") if p.is_file()}
            if actual != expected:
                raise SystemExit(f'Vendored source differs from its patch: {source["name"]}')
        print(f'Verified {source["name"]} {source["version"]} ({source["revision"]})')


if __name__ == "__main__":
    main()
