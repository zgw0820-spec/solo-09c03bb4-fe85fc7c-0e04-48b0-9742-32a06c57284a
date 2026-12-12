"""Tests for the "fill from archive" feature: GNU ar parsing, minimum-set
selection, streaming multipart, the HTTP endpoint, RSS growth and the
conflict/rollback rules.

The archive writer used here is pure Python (no ``ar`` binary) so the suite
is hermetic.
"""

import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app import ar as AR  # noqa: E402
from app import elf as E  # noqa: E402
from app import elfwriter as W  # noqa: E402
from app import library as LIB  # noqa: E402
from app import linker as L  # noqa: E402
from app import multipart as MP  # noqa: E402
from app import pack as P  # noqa: E402
from app import samples as S  # noqa: E402
from app import server as SRV  # noqa: E402

SAMPLES_DIR = os.path.join(tempfile.gettempdir(), "gsb-library-samples")
SAMPLES = {info["id"]: info for info in S.build_samples(SAMPLES_DIR)}

HOST = {
    "code": (0xFFFFFFFF81000000, 0xFFFFFFFF82000000),
    "data": (0xFFFFFFFF82000000, 0xFFFFFFFF8C000000),
    "symbols": {"host_memcpy": 0xFFFFFFFF81201000},
}
HOST_JSON = {
    "code": ["0xffffffff81000000", "0xffffffff82000000"],
    "data": ["0xffffffff82000000", "0xffffffff8c000000"],
    "symbols": {"host_memcpy": "0xffffffff81201000"},
}


# --------------------------------------------------------------------------
# minimal GNU ar writer
# --------------------------------------------------------------------------
def _ar_header(name_field: str, size: int) -> bytes:
    return (
        name_field.ljust(16)
        + "0".ljust(12)
        + "0".ljust(6)
        + "0".ljust(6)
        + "100644".ljust(8)
        + str(size).ljust(10)
        + "`\n"
    ).encode("ascii")


def write_archive(path: str, entries, include_symtab=True):
    """entries: ordered list of (name, bytes).  Emits a GNU-style archive
    with a symbol table and, when needed, a // long-name table."""
    # Long-name table content is independent of member layout.
    longtab = b""
    long_offsets = {}
    for name, _ in entries:
        if len(name) > 15 and name not in long_offsets:
            long_offsets[name] = len(longtab)
            longtab += name.encode("utf-8") + b"/\n"

    # Symbol table body (big-endian per ar(5)): count, data offsets, names.
    # Offsets are filled once the sequential layout below is known.
    name_blob = b"".join(n.encode("utf-8") + b"\x00" for n, _ in entries)
    symtab_body_size = 4 + 4 * len(entries) + len(name_blob)

    out = bytearray(AR.AR_MAGIC)
    member_data_offsets = []

    if include_symtab:
        out += _ar_header("/", symtab_body_size)
        symtab_data_at = len(out)
        out += b"\x00" * symtab_body_size
        if symtab_body_size % 2:
            out += b"\n"
    if longtab:
        out += _ar_header("//", len(longtab))
        out += longtab
        if len(longtab) % 2:
            out += b"\n"

    for name, data in entries:
        field = ("/%d" % long_offsets[name]) if len(name) > 15 else name + "/"
        out += _ar_header(field, len(data))
        member_data_offsets.append(len(out))
        out += data
        if len(data) % 2:
            out += b"\n"

    if include_symtab:
        struct.pack_into(">I", out, symtab_data_at, len(entries))
        for i, off in enumerate(member_data_offsets):
            struct.pack_into(">I", out, symtab_data_at + 4 + 4 * i, off)
        out[symtab_data_at + 4 + 4 * len(entries):
            symtab_data_at + symtab_body_size] = name_blob

    with open(path, "wb") as fh:
        fh.write(out)
    return bytes(out)


def sample_bytes(sid):
    with open(SAMPLES[sid]["path"], "rb") as fh:
        return fh.read()


def _read(path):
    with open(path, "rb") as fh:
        return fh.read()


def _write(path, data):
    with open(path, "wb") as fh:
        fh.write(data)


def make_object(defs=(), undefs=(), name_text=b"\x90" * 16):
    """Tiny ET_REL object defining global ``defs`` and referencing ``undefs``."""
    symbols = [
        W.SymbolDef(d, ".text", 0, 1, E.STB_GLOBAL, 2) for d in defs
    ] + [
        W.SymbolDef(u, "", 0, 0, E.STB_GLOBAL, 0) for u in undefs
    ]
    relocs = [
        W.RelocDef(".text", i * 4, u, E.R_X86_64_PLT32, -4)
        for i, u in enumerate(undefs)
    ]
    return W.build(
        [W.SectionDef(".text", E.SHT_PROGBITS,
                      E.SHF_ALLOC | E.SHF_EXECINSTR, name_text, align=16)],
        symbols,
        relocs,
    )


class ArParserTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gsb-ar-test-")

    def _path(self, name):
        return os.path.join(self.tmp, name)

    def test_short_names_and_offsets(self):
        p = self._path("s.a")
        b_big, b_b = sample_bytes("big"), sample_bytes("valid-b")
        write_archive(p, [("module_big.o", b_big), ("module_b.o", b_b)])
        members = AR.parse_archive(p)
        self.assertEqual([m.name for m in members],
                         ["module_big.o", "module_b.o"])
        self.assertEqual([m.ordinal for m in members], [1, 2])
        self.assertEqual([m.index for m in members], [0, 1])
        self.assertEqual(members[0].size, len(b_big))
        self.assertEqual(members[1].size, len(b_b))
        for m in members:
            self.assertGreaterEqual(m.data_offset, m.header_offset + 60)
            self.assertLessEqual(m.data_offset + m.size, os.path.getsize(p))

    def test_long_names_via_double_slash_table(self):
        p = self._path("long.a")
        write_archive(p, [
            ("this_is_a_very_long_module_b_name.o", sample_bytes("valid-b")),
            ("another_quite_long_module_c_name.o", sample_bytes("valid-c")),
        ])
        members = AR.parse_archive(p)
        self.assertEqual(
            [m.name for m in members],
            ["this_is_a_very_long_module_b_name.o",
             "another_quite_long_module_c_name.o"],
        )

    def test_duplicate_member_names(self):
        p = self._path("dup.a")
        write_archive(p, [
            ("dup_name.o", sample_bytes("valid-b")),
            ("dup_name.o", sample_bytes("valid-b")),
        ])
        members = AR.parse_archive(p)
        self.assertEqual(len(members), 2)
        self.assertEqual({m.name for m in members}, {"dup_name.o"})
        self.assertNotEqual(members[0].data_offset, members[1].data_offset)

    def test_bad_magic_reports_offset_zero(self):
        p = self._path("magic.a")
        write_archive(p, [("m.o", sample_bytes("valid-b"))])
        raw = bytearray(_read(p))
        raw[0:8] = b"!<AR_X>\n"
        _write(p, raw)
        with self.assertRaises(E.PackError) as cm:
            AR.parse_archive(p)
        self.assertEqual(cm.exception.kind, "bad_magic")
        self.assertEqual(cm.exception.offset, 0)

    def test_truncated_member_reports_archive_offset(self):
        p = self._path("trunc.a")
        raw = write_archive(p, [("module_big.o", sample_bytes("big")),
                                ("module_b.o", sample_bytes("valid-b"))])
        with open(p, "wb") as fh:
            fh.write(raw[: len(raw) - 400])
        with self.assertRaises(E.PackError) as cm:
            AR.parse_archive(p)
        self.assertEqual(cm.exception.kind, "truncated")
        self.assertIsNotNone(cm.exception.offset)
        self.assertGreater(cm.exception.offset, 0)

    def test_bad_header_fmag(self):
        p = self._path("fmag.a")
        raw = bytearray(write_archive(p, [("m.o", sample_bytes("valid-b"))]))
        raw[8 + 58] = ord("X")
        _write(p, bytes(raw))
        with self.assertRaises(E.PackError) as cm:
            AR.parse_archive(p)
        self.assertEqual(cm.exception.kind, "bad_header")
        self.assertEqual(cm.exception.offset, 8 + 58)

    def test_long_name_reference_out_of_bounds(self):
        p = self._path("loob.a")
        raw = bytearray(write_archive(p, [
            ("this_is_a_very_long_module_b_name.o", sample_bytes("valid-b")),
        ]))
        idx = raw.find(b"/0", len(AR.AR_MAGIC))
        self.assertGreater(idx, 0)
        raw[idx:idx + 16] = (b"/999999" + b" " * 9)[:16]
        _write(p, bytes(raw))
        with self.assertRaises(E.PackError) as cm:
            AR.parse_archive(p)
        self.assertEqual(cm.exception.kind, "long_name_oob")
        self.assertEqual(cm.exception.offset, idx)

    def test_elf_section_table_beyond_member(self):
        p = self._path("elfoob.a")
        data = bytearray(sample_bytes("valid-b"))
        struct.pack_into("<Q", data, 40, len(data) + 4096)
        write_archive(p, [("module_b.o", bytes(data))])
        members = AR.parse_archive(p)
        with self.assertRaises(E.PackError) as cm:
            AR.load_member_modules(p, members, "lib:x")
        self.assertEqual(cm.exception.kind, "bad_member")
        # offset must be absolute inside the archive
        self.assertEqual(cm.exception.offset,
                         members[0].data_offset + 40)

    def test_more_than_twelve_members_rejected(self):
        p = self._path("thirteen.a")
        tiny = sample_bytes("valid-c")
        write_archive(p, [("m%02d.o" % i, tiny) for i in range(13)])
        with self.assertRaises(E.PackError) as cm:
            AR.parse_archive(p)
        self.assertEqual(cm.exception.kind, "too_many_members")

    def test_twelve_members_accepted(self):
        p = self._path("twelve.a")
        tiny = sample_bytes("valid-c")
        write_archive(p, [("m%02d.o" % i, tiny) for i in range(12)])
        self.assertEqual(len(AR.parse_archive(p)), 12)

    def test_slice_reader_offsets_are_member_relative(self):
        p = self._path("slice.a")
        write_archive(p, [("module_big.o", sample_bytes("big")),
                          ("module_b.o", sample_bytes("valid-b"))])
        members = AR.parse_archive(p)
        mods = AR.load_member_modules(p, members, "lib:s")
        self.assertEqual(len(mods), 2)
        mod = mods[1]
        self.assertEqual(mod.size, members[1].size)
        self.assertEqual(mod.base, members[1].data_offset)
        with mod.reader() as r:
            self.assertEqual(r.read_at(0, 4), E.ELF_MAGIC)
            self.assertEqual(r.size, members[1].size)


class FillSearchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gsb-fill-test-")

    def _lib(self, entries, name="lib.a"):
        path = os.path.join(self.tmp, name)
        write_archive(path, entries)
        members = AR.parse_archive(path)
        return path, members, AR.load_member_modules(path, members, "lib:t")

    def test_picks_smallest_member_and_skips_irrelevant_big(self):
        base = E.load_module(SAMPLES["valid-a"]["path"], "a", "module_a.o")
        path, members, mods = self._lib([
            ("module_big.o", sample_bytes("big")),
            ("module_b.o", sample_bytes("valid-b")),
        ])
        chosen = LIB.search_fill([base], mods, HOST)
        self.assertEqual(chosen, [1])
        result = L.link([base] + [mods[i] for i in chosen], HOST)
        self.assertTrue(result["ok"], result["errors"])

    def test_transitive_chain_needs_both_members(self):
        base_obj = make_object(undefs=("need1",))
        m1 = make_object(defs=("need1",), undefs=("need2",))
        m2 = make_object(defs=("need2",))
        path, members, mods = self._lib([
            ("provider_chain1.o", m1),
            ("provider_chain2.o", m2),
            ("unrelated.o", make_object(defs=("other",))),
        ])
        with open(os.path.join(self.tmp, "base.o"), "wb") as fh:
            fh.write(base_obj)
        base = E.load_module(fh.name, "base", "base.o")
        chosen = LIB.search_fill([base], mods, HOST)
        self.assertEqual(chosen, [0, 1])

    def test_tie_prefers_lexicographically_smallest_index_list(self):
        base_obj = make_object(undefs=("need1",))
        first = make_object(defs=("need1",))
        second = make_object(defs=("need1",))
        path, members, mods = self._lib([
            ("unrelated.o", make_object(defs=("other",))),
            ("provider_x.o", first),
            ("provider_y.o", second),
        ])
        with open(os.path.join(self.tmp, "base.o"), "wb") as fh:
            fh.write(base_obj)
        base = E.load_module(fh.name, "base", "base.o")
        chosen = LIB.search_fill([base], mods, HOST)
        self.assertEqual(chosen, [1])  # not [2]

    def test_no_solution_raises_and_reports_missing(self):
        base_obj = make_object(undefs=("need1",))
        path, members, mods = self._lib([
            ("unrelated.o", make_object(defs=("other",))),
        ])
        with open(os.path.join(self.tmp, "base.o"), "wb") as fh:
            fh.write(base_obj)
        base = E.load_module(fh.name, "base", "base.o")
        with self.assertRaises(LIB.NoSolution) as cm:
            LIB.search_fill([base], mods, HOST)
        self.assertIn("cannot be repaired", cm.exception.reason)

    def test_unrepairable_base_failure_has_no_solution(self):
        # an out-of-window failure cannot be fixed by appending members
        base = E.load_module(SAMPLES["out-of-window"]["path"], "o",
                             "module_out_of_window.o")
        path, members, mods = self._lib([
            ("module_b.o", sample_bytes("valid-b")),
        ])
        with self.assertRaises(LIB.NoSolution):
            LIB.search_fill([base], mods, HOST)


class MultipartTests(unittest.TestCase):
    def test_round_trip_streams_file_to_disk(self):
        boundary = "----gsbunit"
        # the file content itself contains a boundary-shaped byte sequence
        # without the required CRLF prefix: it must survive as data
        payload = (
            ("--%s\r\nContent-Disposition: form-data; name=\"modules\"\r\n"
             "\r\n[\"sample:valid-a\"]\r\n" % boundary).encode()
            + ("--%s\r\nContent-Disposition: form-data; name=\"archive\"; "
               "filename=\"lib.a\"\r\nContent-Type: application/octet-stream"
               "\r\n\r\n" % boundary).encode()
            + b"abc" + marker_b(boundary) + b"XYZbinary"
            + b"\r\n" + marker_b(boundary) + b"--\r\n"
        )
        with tempfile.TemporaryDirectory() as td:
            fields, files = MP.parse_multipart(
                io.BytesIO(payload), len(payload),
                "multipart/form-data; boundary=" + boundary, td,
            )
            self.assertEqual(fields["modules"], '["sample:valid-a"]')
            part = files["archive"]
            self.assertEqual(part["filename"], "lib.a")
            self.assertEqual(
                _read(part["path"]),
                b"abc" + marker_b(boundary) + b"XYZbinary",
            )

    def test_large_part_streams_without_buffering_whole_body(self):
        boundary = "----gsbbig"
        blob = bytes((i * 37 + 11) & 0xFF for i in range(4 * 1024 * 1024))
        payload = (
            ("--%s\r\nContent-Disposition: form-data; name=\"archive\"; "
             "filename=\"big.a\"\r\nContent-Type: application/octet-stream"
             "\r\n\r\n" % boundary).encode()
            + blob + b"\r\n" + marker_b(boundary) + b"--\r\n"
        )
        with tempfile.TemporaryDirectory() as td:
            _, files = MP.parse_multipart(
                io.BytesIO(payload), len(payload),
                "multipart/form-data; boundary=" + boundary, td,
            )
            self.assertEqual(_read(files["archive"]["path"]), blob)
            self.assertEqual(files["archive"]["size"], len(blob))

    def test_truncated_body_raises(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(MP.MultipartError):
                MP.parse_multipart(
                    io.BytesIO(b"--x\r\nContent-Disposition: form-data; "
                               b"name=\"f\"; filename=\"a\"\r\n\r\nabc"),
                    60, "multipart/form-data; boundary=x", td,
                )


def marker_b(boundary: str) -> bytes:
    return ("--%s" % boundary).encode()


def _multipart_body(fields, files):
    boundary = "----gsbhttp"
    buf = io.BytesIO()
    for k, v in fields.items():
        buf.write(('--%s\r\nContent-Disposition: form-data; name="%s"\r\n'
                   '\r\n%s\r\n' % (boundary, k, v)).encode())
    for k, (fname, data) in files.items():
        buf.write(('--%s\r\nContent-Disposition: form-data; name="%s"; '
                   'filename="%s"\r\nContent-Type: application/octet-stream'
                   '\r\n\r\n' % (boundary, k, fname)).encode())
        buf.write(data)
        buf.write(b"\r\n")
    buf.write(("--%s--\r\n" % boundary).encode())
    return boundary, buf.getvalue()


class HttpFillTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="gsb-http-fill-")
        cls.proc = subprocess.Popen(
            [sys.executable, "-m", "app.server"],
            cwd=ROOT,
            env=dict(os.environ, PORT="8097", HOST="127.0.0.1",
                     GSB_QUIET="1",
                     GSB_SAMPLES_DIR=os.path.join(cls.tmp, "samples")),
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        cls.base = "http://127.0.0.1:8097"
        for _ in range(100):
            try:
                urllib.request.urlopen(cls.base + "/api/health", timeout=0.2)
                break
            except Exception:
                time.sleep(0.05)
        else:
            raise RuntimeError("server did not start")
        cls.pid = json.load(urllib.request.urlopen(
            cls.base + "/api/health"))["pid"]
        cls.archive = os.path.join(cls.tmp, "lib.a")
        write_archive(cls.archive, [
            ("module_big.o", sample_bytes("big")),
            ("module_b.o", sample_bytes("valid-b")),
        ])

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.proc.kill()

    def _request(self, method, path, body=None, ctype="application/json",
                 raw=None):
        data = raw if raw is not None else json.dumps(body).encode()
        req = urllib.request.Request(
            self.base + path, data=data,
            headers={"Content-Type": ctype}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                payload = r.read()
                ct = r.headers.get("Content-Type", "")
                return r.status, (json.loads(payload) if "json" in ct
                                  else payload)
        except urllib.error.HTTPError as e:
            payload = e.read()
            try:
                return e.code, json.loads(payload)
            except ValueError:
                return e.code, payload

    def _fill(self, archive_path=None, modules=None):
        with open(archive_path or self.archive, "rb") as fh:
            blob = fh.read()
        boundary, body = _multipart_body(
            {"modules": json.dumps(modules or ["sample:valid-a"]),
             "host": json.dumps(HOST_JSON)},
            {"archive": ("lib.a", blob)},
        )
        return self._request(
            "POST", "/api/library/complete",
            ctype="multipart/form-data; boundary=" + boundary, raw=body)

    def _rss_kib(self):
        with open("/proc/%d/statm" % self.pid) as fh:
            return int(fh.read().split()[1]) * 4096 // 1024

    def test_preflight_reports_missing_before_fill(self):
        code, res = self._request(
            "POST", "/api/preflight",
            {"modules": ["sample:valid-a"], "host": HOST_JSON})
        self.assertEqual(code, 422)
        self.assertTrue(
            any(e["kind"] == "missing_symbol" for e in res["errors"]))

    def test_fill_end_to_end_minimum_set_and_catalog(self):
        code, res = self._fill()
        self.assertEqual(code, 200, res)
        self.assertTrue(res["ok"])
        self.assertEqual(res["fill"]["selected_indices"], [1])
        self.assertEqual(res["fill"]["selected_ordinals"], [2])
        self.assertEqual(res["fill"]["appended_count"], 1)
        self.assertEqual(
            [(m["index"], m["selected"]) for m in res["fill"]["archive_members"]],
            [(0, False), (1, True)],
        )
        mods = json.load(urllib.request.urlopen(
            self.base + "/api/modules"))["modules"]
        libmods = [m for m in mods if m["source"] == "library"]
        self.assertEqual(len(libmods), 1)
        self.assertEqual(libmods[0]["name"], "module_b.o")
        self.assertTrue(libmods[0]["in_use"])
        self.assertEqual(libmods[0]["library_ordinal"], 2)
        last = json.load(urllib.request.urlopen(self.base + "/api/last"))
        self.assertEqual(last["in_use"],
                         ["sample:valid-a", libmods[0]["id"]])

    def test_rss_peak_growth_under_12mib(self):
        baseline = self._rss_kib()
        peak = baseline
        stop = threading.Event()

        def monitor():
            while not stop.is_set():
                peak_holder[0] = max(peak_holder[0], self._rss_kib())
                time.sleep(0.005)

        peak_holder = [baseline]
        t = threading.Thread(target=monitor)
        t.start()
        try:
            code, res = self._fill()
        finally:
            stop.set()
            t.join()
        self.assertEqual(code, 200, res)
        peak_holder[0] = max(peak_holder[0], self._rss_kib())
        growth = peak_holder[0] - baseline
        self.assertLessEqual(
            growth, 12 * 1024,
            "server RSS grew by %d KiB during upload+fill" % growth)

    def test_pack_after_fill_matches_manual_append(self):
        code, res = self._fill()
        self.assertEqual(code, 200, res)
        last = json.load(urllib.request.urlopen(self.base + "/api/last"))
        code, bundle = self._request(
            "POST", "/api/pack",
            {"modules": last["in_use"], "host": HOST_JSON})
        self.assertEqual(code, 200)
        out = os.path.join(self.tmp, "bundle.o")
        _write(out, bundle)
        report = P.verify_bundle(out)
        self.assertTrue(report["ok"], report["mismatches"])
        manual = L.link([
            E.load_module(SAMPLES["valid-a"]["path"], "a", "module_a.o"),
            E.load_module(SAMPLES["valid-b"]["path"], "b", "module_b.o"),
        ], HOST)
        expected = {(r["module"], r["name"]): (r["vaddr"], r["digest"])
                    for r in manual["sections"]}
        actual = {(r["module"], r["section"]): (r["vaddr"], r["digest"])
                  for r in report["sections"]}
        self.assertEqual(expected, actual)

    def test_damaged_archives_change_nothing_and_keep_service_up(self):
        before = json.load(urllib.request.urlopen(
            self.base + "/api/modules"))["modules"]
        cases = []
        # bad magic
        p = os.path.join(self.tmp, "bad-magic.a")
        raw = bytearray(_read(self.archive))
        raw[0:8] = b"!<AR_X>\n"
        _write(p, bytes(raw))
        cases.append(("bad_magic", p, 0))
        # truncated
        p = os.path.join(self.tmp, "trunc.a")
        _write(p, _read(self.archive)[:-300])
        cases.append(("truncated", p, None))
        # ELF section table beyond member
        p = os.path.join(self.tmp, "elf-oob.a")
        members = AR.parse_archive(self.archive)
        data = bytearray(_read(self.archive))
        struct.pack_into(
            "<Q", data, members[1].data_offset + 40,
            members[1].size + 4096)
        _write(p, bytes(data))
        cases.append(("bad_member", p, members[1].data_offset + 40))
        for kind, path, want_offset in cases:
            code, res = self._fill(path)
            self.assertEqual(code, 400, (kind, res))
            self.assertEqual(res["errors"][0]["kind"], kind, res)
            self.assertIsNotNone(res["errors"][0]["offset"])
            if want_offset is not None:
                self.assertEqual(res["errors"][0]["offset"], want_offset)
        after = json.load(urllib.request.urlopen(
            self.base + "/api/modules"))["modules"]
        self.assertEqual(
            [(m["id"], m["name"]) for m in after],
            [(m["id"], m["name"]) for m in before])
        health = json.load(urllib.request.urlopen(
            self.base + "/api/health"))
        self.assertTrue(health["ok"])

    def test_no_solution_adds_nothing(self):
        p = os.path.join(self.tmp, "nosol.a")
        write_archive(p, [("module_c.o", sample_bytes("valid-c"))])
        before = {m["id"] for m in json.load(urllib.request.urlopen(
            self.base + "/api/modules"))["modules"]}
        code, res = self._fill(p)
        self.assertEqual(code, 422)
        self.assertEqual(res["errors"][0]["kind"], "no_solution")
        after = {m["id"] for m in json.load(urllib.request.urlopen(
            self.base + "/api/modules"))["modules"]}
        self.assertEqual(before, after)

    def test_other_clients_preflight_while_fill_runs(self):
        # A second client must keep getting preflight responses during the
        # fill request.  Its preflights fail (missing symbol) so they never
        # change the in-use set and cannot cause a conflict.
        observed = []

        def other_client():
            for _ in range(15):
                code, _ = self._request(
                    "POST", "/api/preflight",
                    {"modules": ["sample:valid-a"], "host": HOST_JSON})
                observed.append(code)
                time.sleep(0.005)

        th = threading.Thread(target=other_client)
        th.start()
        code, res = self._fill()
        th.join()
        self.assertEqual(code, 200, res)
        self.assertTrue(observed, "the other client never got a response")
        # every concurrent preflight was answered (422 = rejected, not hung)
        self.assertTrue(all(c == 422 for c in observed), observed)
        self.assertTrue(res["ok"])


class InProcessConflictTests(unittest.TestCase):
    """Exercise the conflict/rollback branch against the module-level state."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gsb-conflict-")
        self.archive = os.path.join(self.tmp, "lib.a")
        write_archive(self.archive, [
            ("module_big.o", sample_bytes("big")),
            ("module_b.o", sample_bytes("valid-b")),
        ])
        # establish a known in-use set containing module A
        code, _ = SRV.run_preflight({
            "modules": ["sample:valid-a", "sample:valid-b"],
            "host": HOST_JSON,
        })
        self.assertEqual(code, 200)

    def tearDown(self):
        SRV.FILL_HOOK = None

    def test_foreign_preflight_mid_fill_conflicts_and_rolls_back(self):
        foreign = ["sample:valid-a", "sample:valid-b", "sample:valid-c"]
        before_lib = {
            mid for mid, info in SRV.STATE.modules.items()
            if info.get("source") == "library"
        }

        def hook():
            code, _ = SRV.run_preflight({
                "modules": foreign,
                "host": HOST_JSON,
            })
            self.assertEqual(code, 200)

        SRV.FILL_HOOK = hook
        with self.assertRaises(SRV.ConflictError):
            SRV.complete_from_library(
                self.archive, ["sample:valid-a"],
                SRV.parse_host({"host": HOST_JSON}))
        # the failed fill registered nothing of its own
        after_lib = {
            mid for mid, info in SRV.STATE.modules.items()
            if info.get("source") == "library"
        }
        self.assertEqual(after_lib, before_lib)
        self.assertEqual(SRV.STATE.in_use, foreign)

    def test_failing_concurrent_preflights_do_not_conflict(self):
        # Rejected preflights never touch the in-use set or the generation,
        # so they keep being served while the fill completes successfully.
        codes = []

        def hammer():
            for _ in range(10):
                # module_a alone fails (missing a_external) -> 422
                code, _ = SRV.run_preflight({
                    "modules": ["sample:valid-a"],
                    "host": HOST_JSON,
                })
                codes.append(code)
                time.sleep(0.002)

        t = threading.Thread(target=hammer)
        t.start()
        result = SRV.complete_from_library(
            self.archive, ["sample:valid-a"],
            SRV.parse_host({"host": HOST_JSON}))
        t.join()
        self.assertTrue(codes)
        self.assertTrue(all(c == 422 for c in codes), codes)
        self.assertTrue(result["ok"])
        self.assertEqual(result["fill"]["selected_indices"], [1])

    def test_successful_concurrent_preflight_is_detected_even_on_revert(self):
        # A foreign preflight that changes in-use and then a second one that
        # restores the original list still bumps the generation twice, so the
        # conflict is not masked by the list ending up equal again.
        def hook():
            gen = SRV.STATE.preflight_generation
            SRV.run_preflight({
                "modules": ["sample:valid-a", "sample:valid-b",
                            "sample:valid-c"],
                "host": HOST_JSON,
            })
            SRV.run_preflight({
                "modules": ["sample:valid-a", "sample:valid-b"],
                "host": HOST_JSON,
            })
            self.assertGreater(SRV.STATE.preflight_generation, gen)

        SRV.FILL_HOOK = hook
        try:
            with self.assertRaises(SRV.ConflictError):
                SRV.complete_from_library(
                    self.archive, ["sample:valid-a"],
                    SRV.parse_host({"host": HOST_JSON}))
        finally:
            SRV.FILL_HOOK = None


if __name__ == "__main__":
    unittest.main()
