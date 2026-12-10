# Copyright the ClipSync contributors.
# SPDX-License-Identifier: MIT
"""Check input parsing and accessibility traversal without a relay or X server."""
import importlib.util
import io
import os
from pathlib import Path
import time
import unittest


def script(name):
    path = Path(__file__).resolve().parents[1] / name
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@unittest.skipUnless(os.name == "posix", "brew integration helpers use POSIX ptys")
class BrewHelpersTest(unittest.TestCase):
    def test_pairing_code_ignores_partial_json_and_other_messages(self):
        brew = script("e2e-brew.py")
        self.assertIsNone(brew.extract_pairing_code('header\n{"pairing_code":'))
        self.assertEqual(
            brew.extract_pairing_code('status\n{"not_ready":true}\n{"pairing_code":"000001"}'),
            "000001",
        )

    def test_joiner_sas_keeps_leading_zeroes_and_ignores_unrelated_lines(self):
        brew = script("e2e-brew.py")
        stdout = io.StringIO("progress\nverification code: 00-12\n")
        self.assertEqual(brew.read_joiner_sas(stdout, time.time() + 1), "0012")


class DesktopHelpersTest(unittest.TestCase):
    def test_traversal_ignores_absent_children_and_caps_depth(self):
        desktop = script("test-linux-desktop.py")

        class Node(list):
            def __init__(self, name, *children):
                super().__init__(children)
                self.name = name

            def getRoleName(self):
                return "label"

        root = Node("ignored")
        for index in reversed(range(9)):
            root = Node(str(index), None, root)
        self.assertEqual(desktop.atspi_names(root), [("label", str(index)) for index in range(9)])
