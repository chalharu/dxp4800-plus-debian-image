#!/usr/bin/env python3
"""Fixture tests for builder/repack_initrd.py (alpha.15 item-1/item-5).

Hermetic: builds tiny newc cpios in-process (compressed with the real
zstd CLI when present, else plain), repacks a synthetic two-part
section, verifies injection + tail preservation + determinism.
Exit nonzero on failure.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(REPO_ROOT, "builder"))

import repack_initrd


def has_zstd():
    try:
        subprocess.run(["zstd", "--version"], capture_output=True, check=False)
        return True
    except OSError:
        return False


ZSTD = has_zstd()


def make_cpio(files):
    out = bytearray()
    for name, body in files:
        out += repack_initrd.format_record(name, body, 0o100644, 0)
    out += repack_initrd.format_record("TRAILER!!!", b"", 0, 0)
    return bytes(out)


def zstd_compress(data):
    proc = subprocess.run(["zstd", "-c", "-19"], input=data,
                          capture_output=True, check=False)
    if proc.returncode != 0:
        raise unittest.SkipTest("zstd unavailable")
    return proc.stdout


class RepackCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _src(self, text):
        path = os.path.join(self.tmp, "new.rules")
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def _section(self, head_files, tail_files):
        head = make_cpio(head_files)
        tail = make_cpio(tail_files)
        if ZSTD:
            return zstd_compress(head) + zstd_compress(tail)
        return head + tail

    def test_inject_head_preserve_tail(self):
        if not ZSTD:
            self.skipTest("zstd CLI unavailable")
        section = os.path.join(self.tmp, "section.img")
        with open(section, "wb") as fh:
            fh.write(self._section([("a.txt", b"aaa")], [("fw.bin", b"FW")]))
        out = os.path.join(self.tmp, "out.img")
        added = repack_initrd.repack(
            section, out,
            [("usr/lib/x.rules", self._src("RULE\n"))], 0)
        self.assertEqual(added, ["usr/lib/x.rules"])
        with open(out, "rb") as fh:
            result = fh.read()
        # Re-split the OUTPUT: head holds the injection, tail is
        # bit-identical to the input tail.
        with open(section, "rb") as fh:
            original = fh.read()
        head_end = repack_initrd.find_head_end(result)
        names = repack_initrd.list_names(
            repack_initrd.decompress(result[:head_end]))
        self.assertIn("usr/lib/x.rules", names)
        self.assertIn("a.txt", names)
        self.assertEqual(result[head_end:], original[len(original) - len(result[head_end:]):])
        # Tail bytes preserved exactly (find original tail start).
        orig_head_end = repack_initrd.find_head_end(original)
        self.assertEqual(result[head_end:], original[orig_head_end:])

    def test_single_stream_section(self):
        if not ZSTD:
            self.skipTest("zstd CLI unavailable")
        plain = make_cpio([("a.txt", b"aaa")])
        section = os.path.join(self.tmp, "single.img")
        with open(section, "wb") as fh:
            fh.write(zstd_compress(plain))
        out = os.path.join(self.tmp, "out.img")
        repack_initrd.repack(
            section, out, [("n.txt", self._src("N\n"))], 0)
        with open(out, "rb") as fh:
            result = fh.read()
        names = repack_initrd.list_names(repack_initrd.decompress(result))
        self.assertIn("n.txt", names)

    def test_deterministic(self):
        if not ZSTD:
            self.skipTest("zstd CLI unavailable")
        section = os.path.join(self.tmp, "s.img")
        with open(section, "wb") as fh:
            fh.write(self._section([("a", b"a")], [("b", b"b")]))
        o1 = os.path.join(self.tmp, "o1.img")
        o2 = os.path.join(self.tmp, "o2.img")
        repack_initrd.repack(section, o1, [("n", self._src("N"))], 1234)
        repack_initrd.repack(section, o2, [("n", self._src("N"))], 1234)
        self.assertEqual(open(o1, "rb").read(), open(o2, "rb").read())

    def test_bad_target_rejected(self):
        section = os.path.join(self.tmp, "s.img")
        with open(section, "wb") as fh:
            fh.write(make_cpio([("a", b"a")]))
        with self.assertRaises(ValueError):
            repack_initrd.repack(
                section, os.path.join(self.tmp, "o.img"),
                [("/abs", self._src("x"))], 0)

    def test_truncated_archive_rejected(self):
        bad = os.path.join(self.tmp, "bad.img")
        with open(bad, "wb") as fh:
            fh.write(b"070701" + b"0" * 20)
        with self.assertRaises(ValueError):
            repack_initrd.repack(
                bad, os.path.join(self.tmp, "o.img"),
                [("n", self._src("x"))], 0)


    def test_multi_archive_head_preserved(self):
        # The repack must preserve every archive in a multi-part head,
        # not just the first: UKI .initrd sections concatenate
        # microcode/modules/main cpios, each TRAILER-terminated, and
        # dropping any of them would ship a broken initrd that still
        # verifies (the old parse stopped at the first TRAILER).
        if not ZSTD:
            self.skipTest("zstd CLI unavailable")
        first = make_cpio([("first.txt", b"1st")])
        second = make_cpio([("second.txt", b"2nd")])
        head_plain = first + second
        tail = make_cpio([("fw.bin", b"FW")])
        section = os.path.join(self.tmp, "multi.img")
        with open(section, "wb") as fh:
            fh.write(zstd_compress(head_plain) + zstd_compress(tail))
        out = os.path.join(self.tmp, "multi-out.img")
        added = repack_initrd.repack(
            section, out, [("n.txt", self._src("N\n"))], 0)
        self.assertEqual(added, ["n.txt"])
        with open(out, "rb") as fh:
            result = fh.read()
        head_end = repack_initrd.find_head_end(result)
        names = repack_initrd.list_names(repack_initrd.decompress(result[:head_end]))
        self.assertIn("first.txt", names)
        self.assertIn("second.txt", names)
        self.assertIn("n.txt", names)

    def test_padded_section_repacks(self):
        # objcopy --only-section pads to PE file alignment with NULs;
        # zstd refuses trailing garbage, so the repack strips padding
        # before splitting (proven: padded bytes fail with "no
        # verifiable head cpio" while identical unpadded bytes work).
        if not ZSTD:
            self.skipTest("zstd CLI unavailable")
        section = os.path.join(self.tmp, "padded.img")
        with open(section, "wb") as fh:
            fh.write(self._section([("a.txt", b"aaa")], [("fw.bin", b"FW")]) + b"\0" * 511)
        out = os.path.join(self.tmp, "padded-out.img")
        added = repack_initrd.repack(
            section, out, [("n.txt", self._src("N\n"))], 0)
        self.assertEqual(added, ["n.txt"])

if __name__ == "__main__":
    unittest.main()


