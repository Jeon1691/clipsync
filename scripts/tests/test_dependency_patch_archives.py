# Copyright the ClipSync contributors.
# SPDX-License-Identifier: MIT
"""Crate archives are extracted only as regular files below the verification tree."""

import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "check-dependency-patches.py"
SPEC = importlib.util.spec_from_file_location("check_dependency_patches", SCRIPT)
PATCHES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PATCHES)

PREFIX = "fixture-1.0.0/"


def archive(*members):
    """Build a gzip tar from (name, type, payload-or-link-target) tuples."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, kind, data in members:
            info = tarfile.TarInfo(name)
            info.type = kind
            if kind == tarfile.REGTYPE:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            else:
                info.linkname = data
                tar.addfile(info)
    return buffer.getvalue()


class DependencyPatchArchiveTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="clipsync-patch-archive-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.work = self.root / "work"
        self.work.mkdir()

    def written(self):
        return sorted(str(path.relative_to(self.root)) for path in self.root.rglob("*"))

    def test_regular_files_are_extracted_below_the_tree_except_excluded_ones(self):
        PATCHES.extract_archive(archive(
            (PREFIX + "Cargo.toml", tarfile.REGTYPE, b"[package]\n"),
            (PREFIX + "src/lib.rs", tarfile.REGTYPE, b"pub fn f() {}\n"),
            (PREFIX + "Cargo.lock", tarfile.REGTYPE, b"# unused\n"),
        ), PREFIX, self.work, ["Cargo.lock"])
        self.assertEqual(self.written(), ["work", "work/Cargo.toml", "work/src", "work/src/lib.rs"])
        self.assertEqual((self.work / "src/lib.rs").read_bytes(), b"pub fn f() {}\n")

    def test_a_malicious_member_is_rejected_before_any_file_is_written(self):
        hostile = [
            (PREFIX + "../escape", tarfile.REGTYPE, b"x"),
            (PREFIX + "src/../../escape", tarfile.REGTYPE, b"x"),
            (PREFIX + "/tmp/escape", tarfile.REGTYPE, b"x"),
            (PREFIX + "..\\escape", tarfile.REGTYPE, b"x"),
            (PREFIX + ".git/config", tarfile.REGTYPE, b"[core]\n"),
            (PREFIX + "src/.git/hooks/post-checkout", tarfile.REGTYPE, b"x"),
            (PREFIX + ".GIT/config", tarfile.REGTYPE, b"[core]\n"),
            (PREFIX + "src/.Git/hooks/post-checkout", tarfile.REGTYPE, b"x"),
            (PREFIX, tarfile.REGTYPE, b"x"),
            (PREFIX + ".", tarfile.REGTYPE, b"x"),
            ("other-1.0.0/src/lib.rs", tarfile.REGTYPE, b"x"),
            ("/abs/" + PREFIX + "src/lib.rs", tarfile.REGTYPE, b"x"),
            (PREFIX + "link", tarfile.SYMTYPE, "../../escape"),
            (PREFIX + "hard", tarfile.LNKTYPE, "/etc/passwd"),
            (PREFIX + "src", tarfile.DIRTYPE, ""),
            (PREFIX + "fifo", tarfile.FIFOTYPE, ""),
        ]
        for member in hostile:
            with self.subTest(member=member[:2]):
                payload = archive((PREFIX + "Cargo.toml", tarfile.REGTYPE, b"[package]\n"), member)
                with self.assertRaises(SystemExit):
                    PATCHES.extract_archive(payload, PREFIX, self.work, [])
                self.assertEqual(self.written(), ["work"])


if __name__ == "__main__":
    unittest.main()
