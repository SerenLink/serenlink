"""Tests for tools/verify_evidence.py: the committed vectors pass, and changed evidence is refused
with REFUSED, never a traceback.

    uv run -q --with cbor2==6.3.0 --with cryptography==51.0.1 --with slh-dsa==0.2.5 \
        --with zstandard==0.25.0 python -I -m unittest discover -s tools
"""
import contextlib
import hashlib
import importlib.util
import io
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from unittest import mock
from pathlib import Path

import cbor2
import zstandard
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

TOOLS = Path(__file__).resolve().parent
VECTORS = TOOLS.parent / "crates" / "sl-proto" / "vectors"
PIN = (VECTORS / "trust-store.pin").read_text().strip()

spec = importlib.util.spec_from_file_location("verify_evidence", TOOLS / "verify_evidence.py")
ve = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ve)


def run(d, pin=PIN, options=(), **kw):
    out = subprocess.run(
        [sys.executable, "-I", *options, str(TOOLS / "verify_evidence.py"), str(d), pin],
        capture_output=True, text=True, check=False, **kw,
    )
    return out.returncode, out.stdout, out.stderr


def statement_parts(data):
    protected, unprotected, payload, sig = cbor2.loads(data).value
    return protected, dict(unprotected), payload, sig


def statement(protected, unprotected, payload, sig):
    return cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, payload, sig]))


class Vectors(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)
        for f in VECTORS.iterdir():
            if f.is_file():  # wire/ holds protocol messages, which the verifier does not read
                shutil.copy(f, self.d)

    def tearDown(self):
        self.tmp.cleanup()

    def refused(self, why=""):
        code, out, err = run(self.d)
        self.assertEqual(code, 1, out + err)
        self.assertTrue(out.startswith("REFUSED: "), out + err)
        self.assertEqual(err, "")
        self.assertIn(why, out)

    def edit_receipts(self, name, change):
        """Apply change(receipt parts as a list) to each receipt of a statement."""
        p, u, payload, sig = statement_parts((self.d / name).read_bytes())
        receipts = []
        for r in u[ve.RECEIPTS]:
            parts = [*cbor2.loads(r).value]
            parts[1] = {ve.VDP: {-1: [*parts[1][ve.VDP][-1]]}}
            change(parts)
            receipts.append(cbor2.dumps(cbor2.CBORTag(18, parts)))
        u[ve.RECEIPTS] = receipts
        (self.d / name).write_bytes(statement(p, u, payload, sig))

    def edit_proof(self, name, change):
        def proof(parts):
            size, index, path = cbor2.loads(parts[1][ve.VDP][-1][0])
            parts[1][ve.VDP][-1][0] = cbor2.dumps(change([size, index, list(path)]))
        self.edit_receipts(name, proof)

    def test_vectors_verify(self):
        code, out, err = run(self.d)
        self.assertEqual(code, 0, out + err)
        self.assertTrue(out.endswith("OK\n"))
        # Worked out from the vectors' README and tests/common/mod.rs: the frame is three blocks of
        # boot 1, of three samples each and nothing else, so it has no anchor, gap or entry.
        lines = out.splitlines()
        for line in (
            "device       07070707070707070707070707070707  serial 3",
            'hardware     claimed by the device, not proven: "signalk-wasm"',
            "key          software-held (no attestation)",
            "data         no UTC range: no sample has a UTC time from a valid time anchor",
            "unanchored   9 of 9 samples have no UTC time",
            "registered   1796000001000 ms (2026-11-30T00:53:21.000Z), leaf 2 of 3; "
            "checkpoint 1796000060000 ms (2026-11-30T00:54:20.000Z); "
            "device certificate 1796000000500 ms (2026-11-30T00:53:20.500Z)",
            "lag          none: no sample has a UTC time",
            "gaps         0",
            "entries      0",
            "limits       receipts prevent fabrication after the fact; nothing prevents a live false feed into a software-key device",
        ):
            self.assertIn(line, lines)
        # A day after T0, with two tokens, which are not checked: so they prove no time.
        anchored = next(line for line in lines if line.startswith("anchor "))
        self.assertIn("checkpoint 4 at 1796086400000 ms (2026-12-01T00:53:20.000Z)", anchored)
        self.assertIn("2 RFC 3161 token(s), not verified here: the times are still SerenLink's claim", anchored)
        self.assertEqual(sum(line.startswith("token ") for line in lines), 2)

    def test_without_an_anchor(self):
        (self.d / "anchor.cbor").unlink()
        code, out, err = run(self.d)
        self.assertEqual(code, 0, out + err)
        self.assertIn("anchor       none: the times are SerenLink's claim", out.splitlines())

    def test_a_refusal_cannot_forge_a_line(self):
        # A signer's algorithm may be any CBOR, so text; the refusal names it. Nothing is signed.
        for text, shown in (("x\nOK", "x\\nOK"), ("\x1b[2J\u202eKO", "\\x1b[2J\\u202eKO"), ("\xe9", "\\xe9")):
            with self.subTest(text=text):
                tagged = cbor2.loads((VECTORS / "identity-cert.cose").read_bytes())
                body, unprotected, payload, signers = tagged.value
                signers = [[cbor2.dumps({1: text, 4: bytes(16)}), {}, b"s"], *signers[1:]]
                (self.d / "identity-cert.cose").write_bytes(cbor2.dumps(cbor2.CBORTag(98, [body, unprotected, payload, signers])))
                # An ASCII terminal, where printing the last text would raise.
                code, out, err = run(self.d, options=("-X", "utf8=0"), env={**os.environ, "LC_ALL": "C"})
                self.assertEqual((code, err), (1, ""), out)
                self.assertEqual(out, f"REFUSED: Refused: unknown algorithm {shown}\n")

    def test_a_signer_it_does_not_know_still_has_a_byte_string_signature(self):
        # As v2_signed.rs: the release key's own signatures are untouched, and still count.
        body, unprotected, payload, signers = cbor2.loads((VECTORS / "identity-cert.cose").read_bytes()).value

        def add_signer(sig):
            unknown = [cbor2.dumps({1: ve.ED25519, 4: b"\xff" * 16}), {}, sig]
            (self.d / "identity-cert.cose").write_bytes(
                cbor2.dumps(cbor2.CBORTag(98, [body, unprotected, payload, [*signers, unknown]])))

        for sig in (b"", b"s", bytes(64)):  # its length is not a rule
            with self.subTest(sig=sig):
                add_signer(sig)
                code, out, err = run(self.d)
                self.assertEqual(code, 0, out + err)
        for sig in (None, "s", 1):
            with self.subTest(sig=sig):
                add_signer(sig)
                self.refused("signature is not a")

    def test_changed_byte(self):
        p = self.d / "evidence.cose"
        b = bytearray(p.read_bytes())
        b[-70] ^= 1
        p.write_bytes(b)
        self.refused("bad frame signature")

    def test_a_frame_over_264_kib(self):
        # Rust's signed::open_one refuses a frame over MAX_FRAME_BYTES before reading it.
        p, u, payload, sig = statement_parts((self.d / "evidence.cose").read_bytes())
        overhead = len(statement(p, {}, b"", sig)) + 4  # a payload of 64 KiB or more has a 5-byte head

        def signed_frame_of(size):
            (self.d / "evidence.cose").write_bytes(statement(p, u, bytes(size - overhead), sig))
            self.assertEqual(len(statement(p, {}, bytes(size - overhead), sig)), size)
        signed_frame_of(ve.MAX_FRAME)
        self.refused("bad frame signature")
        signed_frame_of(ve.MAX_FRAME + 1)
        self.refused("frame over 264 KiB")

    def test_wrong_pin(self):
        code, out, _ = run(self.d, "00")
        self.assertEqual(code, 1)
        self.assertIn("does not match the pin", out)

    def test_missing_file(self):
        (self.d / "identity-cert.cose").unlink()
        self.refused("FileNotFoundError")

    def test_negative_leaf_index(self):
        # The proof is unsigned; a negative index once still reached the root and made
        # "certificate logged before the frame" always true.
        self.edit_proof("device-cert.evidence.cose", lambda p: [p[0], p[1] - p[0] - 1, p[2]])
        self.refused("leaf index")

    def test_short_path_hash(self):
        self.edit_proof("evidence.cose", lambda p: [p[0], p[1], [p[2][0][:31], *p[2][1:]]])
        self.refused("proof hash")

    def test_receipt_header_not_a_map(self):
        def change(parts):
            parts[0] = b"\x80"
        self.edit_receipts("evidence.cose", change)
        self.refused("protected header is not a map")

    def test_registration_time_as_bool(self):
        p, u, payload, sig = statement_parts((self.d / "evidence.cose").read_bytes())
        u[ve.REGISTERED_MS] = True
        (self.d / "evidence.cose").write_bytes(statement(p, u, payload, sig))
        self.refused("registration time")

    def test_garbage_store_successor(self):
        (self.d / "trust-store.1.cose").write_bytes(b"\xd8\x62\x84\x40\xa0\x40\x80")
        self.refused()

    def test_anchor_nesting(self):
        # Spec 1.2: the anchor is held to the payload bound. {1: …, 2: …, 3: …} gains
        # 1000: `levels - 1` one-element arrays around 0, so it is `levels` deep.
        anchor = (self.d / "anchor.cbor").read_bytes()
        self.assertEqual(anchor[0], 0xa3)

        def with_extension(levels):
            (self.d / "anchor.cbor").write_bytes(b"\xa4" + anchor[1:] + b"\x19\x03\xe8" + b"\x81" * (levels - 1) + b"\x00")

        with_extension(16)
        code, out, err = run(self.d)
        self.assertEqual(code, 0, out + err)
        with_extension(17)
        self.refused("nested more than 16 levels")

    def test_no_traceback_on_any_one_bit_flip_of_a_receipt(self):
        data = (self.d / "device-cert.evidence.cose").read_bytes()
        for i in range(0, len(data), max(1, len(data) // 40)):
            b = bytearray(data)
            b[i] ^= 0x80
            (self.d / "device-cert.evidence.cose").write_bytes(b)
            with self.subTest(byte=i):
                self.refused()


def raises(test, why, f, *args):
    with test.assertRaises(ve.Refused) as e:
        f(*args)
    test.assertIn(why, str(e.exception))


def protected(over=None, kind="frame"):
    """A frame's body header by default, its labels in bytewise order (cbor2's canonical mode
    sorts length-first, which puts a text label before -65538)."""
    h = {1: ve.ED25519, 2: [ve.FORMAT], 3: ve.CONTENT[kind], 4: bytes(16), ve.FORMAT: 2}
    h.update(over or {})
    return ve.deterministic(dict(sorted(h.items(), key=lambda kv: ve.deterministic(kv[0]))))


class Cbor(unittest.TestCase):
    def test_bytewise_key_order_inside_a_tag(self):
        # -1 (0x20) before 394 (0x19 01 8a) is RFC 7049 length-first order, not RFC 8949's.
        raises(self, "deterministic order", ve.canonical, bytes.fromhex("d2a2200119018a02"))
        self.assertEqual(ve.canonical(bytes.fromhex("d2a219018a022001")).tag, 18)

    def test_extension_values_may_be_anything(self):
        # Keys from 1000 are ignored, whatever their value (CDDL `extensions`).
        m = ve.payload_map(cbor2.dumps({1: 1, 1000: True, 1001: 1.5, 1002: None}, canonical=True), "x", (1,))
        self.assertEqual(m[1], 1)

    def test_bool_and_float_never_pass_for_an_integer(self):
        raises(self, "unsigned integer", ve.uint, True, "x")
        raises(self, "unsigned integer", ve.uint, 2.0, "x")
        raises(self, "key", ve.payload_map, cbor2.dumps({True: 1}), "x", (1,))
        raises(self, "format is not an integer", ve.header, protected({ve.FORMAT: 2.0}), "frame")
        # Bytewise order puts `true` (0xf5) last; cbor2's canonical mode would put it first.
        e = cbor2.dumps
        h = b"\xa4" + e(2) + e([ve.FORMAT]) + e(3) + e(ve.CONTENT["frame"]) + e(ve.FORMAT) + e(2) + e(True) + e(-19)
        raises(self, "not a map of labels", ve.header, h, "frame")
        raises(self, "critical labels", ve.header, cbor2.dumps({2: [float(ve.FORMAT)], 3: ve.CONTENT["frame"], ve.FORMAT: 2}, canonical=True), "frame")

    def test_unknown_critical_label(self):
        raises(self, "critical labels", ve.header, protected({2: [ve.FORMAT, -70000]}), "frame")


CHECKPOINT = {2: [ve.FORMAT, ve.TREE_SIZE, ve.CHECKPOINT_MS], ve.VDS: 1, ve.TREE_SIZE: 5, ve.CHECKPOINT_MS: 7}


def checkpoint_header(over=None):
    return ve.header(protected({**CHECKPOINT, **(over or {})}, "receipt"), "receipt", (ve.TREE_SIZE, ve.CHECKPOINT_MS), (ve.VDS,))


class BodyHeader(unittest.TestCase):
    """Spec 1.2: `crit` once each and in deterministic order; only the labels the kind lists."""

    def test_well_formed(self):
        ve.header(protected(), "frame")
        checkpoint_header()

    def test_another_format_is_refused_before_anything_else_in_the_header(self):
        # As v2_signed.rs: what a later format may put in its header is not what it is refused for.
        def sign1(h):
            return statement(h, {}, b"", b"")

        def openers(h):
            yield ve.header, h, "frame"
            yield ve.open_sign1, sign1(h), "frame", bytes(32)
            yield ve.open_sign, cbor2.dumps(cbor2.CBORTag(98, [h, {}, b"", []])), "frame", [], ve.ROLE_TRUST, 1
            yield ve.receipts_for, statement(h, {ve.RECEIPTS: []}, b"", b""), None, []

        edits = ({}, {2: [ve.FORMAT, -65600], -65600: 1}, {2: [500, ve.FORMAT]}, {2: []}, {2: 0},
                 {3: "application/x.serenlink.new+cbor"}, {1: -999, 3: -1})
        for edit in edits:
            for version, why in ((0, "unsupported format 0"), (3, "unsupported format 3"), (-2, "unsupported format -2"),
                                 ("3", "format is not an integer"), (3.0, "format is not an integer"),
                                 (1 << 64, "format is not an integer")):  # a bignum, as Rust reads it
                for opener, *args in openers(protected({**edit, ve.FORMAT: version})):
                    with self.subTest(edit=edit, version=version, opener=opener):
                        raises(self, why, opener, *args)
        raises(self, "unsupported format 3", checkpoint_header, {2: [*CHECKPOINT[2], -65600], -65600: 1, ve.FORMAT: 3})
        # Its encoding comes first: a header out of deterministic order is refused for that.
        e = cbor2.dumps
        h = b"\xa3" + e(3) + e(ve.CONTENT["frame"]) + e(2) + e([ve.FORMAT]) + e(ve.FORMAT) + e(3)
        for opener, *args in openers(h):
            raises(self, "deterministic order", opener, *args)

    def test_crit_repeated(self):
        raises(self, "repeated or not in deterministic order", ve.header, protected({2: [ve.FORMAT, ve.FORMAT]}), "frame")
        raises(self, "repeated or not in deterministic order", checkpoint_header,
               {2: [ve.FORMAT, ve.TREE_SIZE, ve.TREE_SIZE, ve.CHECKPOINT_MS]})

    def test_crit_out_of_order(self):
        # -65539 (0x3a 00010002) before -65540 (0x3a 00010003): ascending magnitude.
        raises(self, "repeated or not in deterministic order", checkpoint_header,
               {2: [ve.FORMAT, ve.CHECKPOINT_MS, ve.TREE_SIZE]})

    def test_a_label_the_kind_does_not_list(self):
        for label in (7, ve.VDS, -70000, "x"):
            with self.subTest(label=label):
                raises(self, "does not list", ve.header, protected({label: 1}), "frame")
        raises(self, "does not list", checkpoint_header, {-70000: 1})
        # A COSE_Sign body carries no alg or kid: they are its signers'.
        raises(self, "does not list", ve.header, protected(kind="trust-store"), "trust-store")

    def test_a_body_header_out_of_order(self):
        # Every protected header is deterministic CBOR as received, whatever labels it holds.
        e = cbor2.dumps
        h = b"\xa4" + e(3) + e(ve.CONTENT["frame"]) + e(2) + e([ve.FORMAT]) + e(1) + e(ve.ED25519) + e(ve.FORMAT) + e(2)
        raises(self, "deterministic order", ve.header, h, "frame")


def signer(kid, alg, extra=None, sig=b"s"):
    h = {1: alg, 4: kid}
    h.update(extra or {})
    return [cbor2.dumps(h, canonical=True), {}, sig]


def cose_sign(signers, kind="trust-store"):
    body = cbor2.dumps({2: [ve.FORMAT], 3: ve.CONTENT[kind], ve.FORMAT: 2})
    return cbor2.dumps(cbor2.CBORTag(98, [body, {}, b"\xa0", signers]))


class Signers(unittest.TestCase):
    def refuses(self, signers, why):
        raises(self, why, ve.open_sign, cose_sign(signers), "trust-store", [], ve.ROLE_TRUST, 1)

    def test_unknown_key_still_needs_a_known_algorithm(self):
        self.refuses([signer(bytes(16), -8)], "unknown algorithm")

    def test_order_and_repeats(self):
        a, b = bytes(16), bytes([1]) * 16
        self.refuses([signer(a, ve.SLH_DSA), signer(a, ve.ED25519)], "ascending")
        self.refuses([signer(b, ve.ED25519), signer(a, ve.ED25519)], "ascending")
        self.refuses([signer(a, ve.ED25519), signer(a, ve.ED25519)], "ascending")

    def test_header_is_exactly_alg_and_kid(self):
        self.refuses([signer(bytes(16), ve.ED25519, {3: "x"})], "other than alg and kid")
        self.refuses([signer(bytes(16), ve.ED25519, {-70000: 1})], "other than alg and kid")
        self.refuses([signer(bytes(15), ve.ED25519)], "kid")

    def test_header_in_deterministic_order(self):
        e = cbor2.dumps
        self.refuses([[b"\xa2" + e(4) + e(bytes(16)) + e(1) + e(ve.ED25519), {}, b"s"]], "deterministic order")

    def test_unknown_keys_are_skipped(self):
        a, b = bytes(16), bytes([1]) * 16
        self.refuses([signer(a, ve.ED25519), signer(a, ve.SLH_DSA), signer(b, ve.ED25519)], "threshold not met")

    def test_an_unknown_keys_signature_is_a_byte_string(self):
        for sig in (None, "s", 1, True, [b"s"], {}, cbor2.CBORTag(24, b"s"), 1 << 64):
            with self.subTest(sig=sig):
                self.refuses([signer(bytes(16), ve.ED25519, sig=sig)], "signature is not a")

    def test_a_signer_is_an_array_of_three(self):
        s = signer(bytes(16), ve.ED25519)
        for bad in (s[:2], [*s, b""], [], None, b"s", {}):
            with self.subTest(signer=bad):
                self.refuses([bad], "signer is not an array")

    def test_every_signers_shape_comes_before_what_any_header_says(self):
        # As v2_signed.rs: what is not a COSE_Sign is malformed, whatever else is wrong with it.
        a, b = bytes(16), bytes([1]) * 16
        for bad, why in ((signer(a, ve.ED25519, sig=None), "signature is not a"),
                         (signer(a, ve.ED25519)[:2], "signer is not an array")):
            self.refuses([signer(a, -8), bad], why)
            self.refuses([signer(b, ve.ED25519), bad], why)  # and out of order
            raises(self, why, ve.open_sign, cose_sign([bad], "identity-cert"), "trust-store", [], ve.ROLE_TRUST, 1)
        # That there is a signer at all is checked after the body's header.
        self.refuses([], "signatures is not an array of 1")
        raises(self, "content type", ve.open_sign, cose_sign([], "identity-cert"), "trust-store", [], ve.ROLE_TRUST, 1)


def uv(n):
    """`n` as a LEB128 varint, in its shortest form."""
    out = b""
    while n >= 0x80:
        out += bytes([n & 0x7F | 0x80])
        n >>= 7
    return out + bytes([n])


def zz(x):
    return (x << 1 ^ x >> 63) & (1 << 64) - 1


def packed(values, width=None):
    """A bit-packed run, at the smallest width unless `width` is given."""
    width = max(values, default=0).bit_length() if width is None else width
    acc = sum(v << i * width for i, v in enumerate(values))
    return bytes([width]) + acc.to_bytes((len(values) * width + 7) // 8, "little")


def series(values):
    if not values:
        return b""
    return uv(zz(values[0])) + packed([zz(ve.wrap64(b - a)) for a, b in zip(values, values[1:])])


def column(local_id, value_type, body, n, scale=None, flag=None, times=None):
    """A column of `n` samples at times 0, 1, ... unless given; `body` is its values as written."""
    flag = bytes([flag]) if flag is not None else b"\x00" if scale is None else bytes([1, scale & 0xFF])
    return uv(local_id) + bytes([value_type]) + uv(n) + flag + series(list(range(n)) if times is None else times) + body


def ints(local_id, values):
    return column(local_id, ve.I64, series(values), len(values))


def scaled(local_id, units, scale=-2, value_type=ve.F64):
    return column(local_id, value_type, series(units), len(units), scale)


def f64s(local_id, values):
    raw, prev = b"", 0
    for x in values:
        bits = int.from_bytes(struct.pack("<d", x), "little")
        raw += (bits ^ prev).to_bytes(8, "little")
        prev = bits
    return column(local_id, ve.F64, raw, len(values))


def section(*records):
    return uv(len(records)) + b"".join(records)


def define(value_type=ve.F64, scale=0x80, kind=0, path=b"p", local_id=1):
    return uv(local_id) + uv(2) + uv(len(path)) + path + uv(3) + bytes([value_type]) + uv(1) + b"m" + bytes([kind, scale & 0xFF]) + uv(60_000)


def anchor(source=1, flags=1, mono=10, utc=20):
    return uv(mono) + uv(utc) + bytes([source, 3, flags])


def gap(reason=1, lost_class=0, boot=2, start=10, end=20):
    return bytes([reason, lost_class]) + uv(boot) + uv(start) + uv(end) + uv(0) + uv(0)


def entry(kind=2, text=b"serviced", attachments=1):
    return uv(5) + uv(6) + bytes([kind]) + uv(len(text)) + text + uv(attachments) + bytes(32) * attachments


def block(*columns, boot=1, version=2, base=1_000, defines=(), anchors=(), gaps=(), entries=()):
    head = bytes([version]) + uv(boot) + uv(1) + uv(base)
    return head + section(*defines) + section(*anchors) + section(*gaps) + section(*entries) + section(*columns)


def records(b):
    return ve.decode_block(b, ve.MAX_FRAME_RECORDS)["records"]


def frame(blocks, compression=0, first=0, end=0, chain=bytes(32), after=bytes(32), boots=(1,)):
    return {4: first, 5: end, 6: chain, 7: after, 8: compression, 9: list(boots), 10: blocks}


def chained(*blocks, first=0, boots=(1,)):
    """A frame of `blocks`, given as (count, encoded), with the sequence and chain they give."""
    seq, chain, body = first, bytes(32), b""
    for count, encoded in blocks:
        block_hash = ve.sha(b"serenlink/v2/block\0", encoded)
        chain = ve.sha(b"serenlink/v2/chain\0", chain, seq.to_bytes(8, "little"), count.to_bytes(4, "little"), block_hash)
        body += uv(count) + uv(len(encoded)) + encoded
        seq += count
    return frame(body, first=first, end=seq, after=chain, boots=boots)


def zstd_header(window, size=None):
    """A zstd frame's magic and header: its window byte, and its content size if it states one."""
    if size is None:
        return b"\x28\xb5\x2f\xfd\x00" + bytes([window])
    return b"\x28\xb5\x2f\xfd\x80" + bytes([window]) + size.to_bytes(4, "little")


def zstd_block(kind, size, content, last=False):
    """A zstd block of type `kind` (0 raw, 1 RLE, 2 compressed), its size field `size`."""
    return (size << 3 | kind << 1 | last).to_bytes(3, "little") + content


ONE = block(ints(1, [7]))  # one record: a sample


class Chain(unittest.TestCase):
    def test_no_blocks(self):
        raises(self, "empty", ve.check_blocks, frame(b""))

    def test_zstd_is_exactly_one_frame(self):
        """Spec 3.3, the cases of compressed_blocks_are_exactly_one_zstd_frame in v2_frame.rs, on
        frames with and without a stated content size and a checksum."""
        def skippable(magic, data):
            return struct.pack("<II", magic, len(data)) + data
        f = chained((1, ONE), (1, ONE))
        body, half = f[10], len(f[10]) // 2
        f[8] = 1
        # A zstd v0.7 frame: window byte, one raw block with a big-endian size, the end mark.
        legacy = b"\x27\xb5\x2f\xfd\x00\x38\x40" + len(body).to_bytes(2, "big") + body + b"\xc0\x00\x00"
        not_a_frame, after, cut = "not a zstd frame", "data after the zstd frame", "a cut zstd frame"
        for sized in (True, False):
            for checksum in (True, False):
                z = zstandard.ZstdCompressor(level=1, write_content_size=sized, write_checksum=checksum).compress
                one = z(body)
                self.assertEqual(zstandard.get_frame_parameters(one).content_size,
                                 len(body) if sized else zstandard.CONTENTSIZE_UNKNOWN)
                self.assertEqual(len(ve.check_blocks({**f, 10: one})), 2)
                for name, packed, why in (
                    ("two frames", z(body[:half]) + z(body[half:]), after),
                    ("the frame twice", one + one, after),
                    ("an empty second frame", one + z(b""), after),
                    ("an empty first frame", z(b"") + one, after),
                    ("a skippable frame before", skippable(0x184D2A50, b"note") + one, not_a_frame),
                    ("an empty skippable frame before", skippable(0x184D2A5F, b"") + one, not_a_frame),
                    ("a skippable frame after", one + skippable(0x184D2A50, b"note"), after),
                    ("an empty skippable frame after", one + skippable(0x184D2A5F, b""), after),
                    ("a skippable frame alone", skippable(0x184D2A50, body), not_a_frame),
                    ("one trailing byte", one + b"\x00", after),
                    ("trailing bytes", one + b"trailing", after),
                    ("a pre-1.0 frame", legacy, not_a_frame),
                    ("no frame", b"", not_a_frame),
                    *((f"cut at {n}", one[:n], cut) for n in range(4, len(one))),
                ):
                    with self.subTest(name, sized=sized, checksum=checksum):
                        raises(self, "bad zstd payload", ve.check_blocks, {**f, 10: packed})
                        raises(self, why, ve.check_blocks, {**f, 10: packed})

    def test_a_zstd_frame_ends_with_its_last_block(self):
        """RFC 8878, 3.1.1: blocks up to the one marked last, then the checksum if the header has one."""
        def piece(kind, size, content, last=False):
            return (size << 3 | kind << 1 | last).to_bytes(3, "little") + content
        raw, rle, compressed, reserved = range(4)
        for name, header in (("no size", b"\x00\x00"), ("a size of 8", b"\x20\x08")):
            start = b"\x28\xb5\x2f\xfd" + header
            # An RLE block's size is what it decodes to: its content is one byte.
            whole = start + piece(raw, 3, b"abc") + piece(rle, 5, b"d") + piece(raw, 0, b"", last=True)
            with self.subTest(name):
                self.assertEqual(ve.unzstd(whole), b"abcddddd")
                raises(self, "data after the zstd frame", ve.unzstd, whole + b"\t")
                raises(self, "data after the zstd frame", ve.unzstd, whole + whole)
                raises(self, "a cut zstd frame", ve.unzstd, whole[:-3])  # no block marked last
                raises(self, "bad zstd payload", ve.unzstd, start + piece(reserved, 1, b"a", last=True))
                raises(self, "bad zstd payload", ve.unzstd, start + piece(compressed, 3, b"\xff\xff\xff", last=True))
        # A size of 0, which python-zstandard takes at its word without reading the blocks.
        empty = b"\x28\xb5\x2f\xfd\x20\x00"
        self.assertEqual(ve.unzstd(empty + piece(raw, 0, b"", last=True)), b"")
        raises(self, "a cut zstd frame", ve.unzstd, empty)
        raises(self, "bad zstd payload", ve.unzstd, empty + piece(raw, 3, b"abc", last=True))
        # A stated size must match, also when the last block is empty.
        for size, refused in ((2, True), (3, False), (4, True)):
            packed = zstd_header(0x38, size) + piece(raw, 3, b"abc") + piece(raw, 0, b"", last=True)
            with self.subTest(size=size):
                if refused:
                    raises(self, "bad zstd payload", ve.unzstd, packed)
                else:
                    self.assertEqual(ve.unzstd(packed), b"abc")
        # A checksum is part of the frame, and must match.
        summed = zstandard.ZstdCompressor(write_content_size=False, write_checksum=True).compress(b"abc")
        self.assertEqual(ve.unzstd(summed), b"abc")
        raises(self, "bad zstd payload", ve.unzstd, summed[:-1] + bytes([summed[-1] ^ 1]))

    def test_zstd_output_over_256_kib(self):
        # A frame header stating its content size: python-zstandard would allocate it whole,
        # whatever limit it is given. Single segment, an 8-byte size, one empty raw block.
        def claiming(size):
            return b"\x28\xb5\x2f\xfd\xe0" + size.to_bytes(8, "little") + b"\x01\x00\x00"
        for size in (ve.MAX_BLOCKS + 1, 64 << 20, 1 << 40):
            with self.subTest(size=size):
                raises(self, "zstd frame over 256 KiB", ve.check_blocks, frame(claiming(size), compression=1))
        raises(self, "bad zstd payload", ve.check_blocks, frame(claiming(5), compression=1))
        # Without a stated size, decompression stops just past the cap, with the same reason.
        over = "zstd frame over 256 KiB"
        for checksum in (True, False):
            unsized = zstandard.ZstdCompressor(write_content_size=False, write_checksum=checksum)
            with self.subTest(checksum=checksum):
                self.assertEqual(ve.unzstd(unsized.compress(bytes(ve.MAX_BLOCKS))), bytes(ve.MAX_BLOCKS))
                packed = unsized.compress(bytes(ve.MAX_BLOCKS + 1))
                raises(self, over, ve.check_blocks, frame(packed, compression=1))
                raises(self, "data after the zstd frame", ve.check_blocks, frame(packed + b"\t", compression=1))
        # As many RLE blocks of 128 KiB as a frame holds: 8 GiB, if decompressed whole.
        bomb = b"\x28\xb5\x2f\xfd\x00\x68" + b"\x02\x00\x10a" * (ve.MAX_BLOCKS // 4) + b"\x01\x00\x00"
        raises(self, over, ve.check_blocks, frame(bomb, compression=1))
        f = chained((1, ONE))
        f[8], f[10] = 1, unsized.compress(f[10])
        ve.check_blocks(f)

    def test_a_zstd_window_is_at_most_8_mib(self):
        """Spec 3.3, the cases of a_zstd_window_is_at_most_8_mib in v2_frame.rs."""
        f = chained((1, ONE), (1, ONE))
        f[8], body = 1, f[10]

        def raw(descriptor, fields):
            """The magic, the frame header, and the body as one last raw block."""
            return b"\x28\xb5\x2f\xfd" + bytes([descriptor]) + fields + (len(body) << 3 | 1).to_bytes(3, "little") + body

        def opens(packed):
            self.assertEqual(len(ve.check_blocks({**f, 10: packed})), 2)

        def over(packed):
            raises(self, "zstd window over 8 MiB", ve.check_blocks, {**f, 10: packed})
        for window in range(256):  # past what libzstd supports included
            base = 1 << (10 + (window >> 3))
            size = base + base // 8 * (window & 7)
            with self.subTest(size=size):
                (opens if size <= 8 * 1024 * 1024 else over)(raw(0, bytes([window])))
        # The last window accepted is 8 MiB itself; the next one a header can state is 9 MiB.
        opens(raw(0, b"\x68"))
        over(raw(0, b"\x69"))
        # A small content size beside it does not excuse the window.
        size = len(body).to_bytes(4, "little")
        opens(raw(0x80, b"\x68" + size))
        over(raw(0x80, b"\x69" + size))
        # A single-segment frame states no window byte: its window is its content size, and the
        # byte in that place is the size's first (0xe9 here, over the limit if read as a window).
        opens(raw(0xA0, size))
        self.assertEqual(ve.unzstd(b"\x28\xb5\x2f\xfd\x20\xe9\x49\x07\x00" + bytes(0xE9)), bytes(0xE9))
        # Over the limit is said first, whatever follows the header; a header cut before its
        # window is malformed.
        over(b"\x28\xb5\x2f\xfd\x00\x69")
        raises(self, "bad zstd payload", ve.check_blocks, {**f, 10: b"\x28\xb5\x2f\xfd\x00"})

    def test_a_zstd_block_is_at_most_the_window_and_128_kib(self):
        """RFC 8878, 3.1.1.2.4, the cases of a_zstd_block_is_at_most_the_window_and_128_kib in
        v2_frame.rs."""
        for window, limit in ((0, 1024), (0x38, 128 * 1024), (0x68, 128 * 1024)):
            for rle in (False, True):
                def packed(size, sized):
                    return zstd_header(window, size if sized else None) + zstd_block(
                        int(rle), size, b"a" * (1 if rle else size), last=True)
                with self.subTest(window=window, rle=rle):
                    for sized in (False, True):
                        self.assertEqual(ve.unzstd(packed(limit, sized)), b"a" * limit)
                        raises(self, "bad zstd payload", ve.unzstd, packed(limit + 1, sized))
            # A compressed block's own size is held to the limit too. Of `size` bytes, it is a 3-byte
            # literals header (raw, 20-bit length), the literals, and no sequences: it decompresses
            # to 4 bytes less than its size.
            def compressed(size, sized):
                literals = (size - 4 << 4 | 0b1100).to_bytes(3, "little") + b"a" * (size - 4)
                return zstd_header(window, size - 4 if sized else None) + zstd_block(2, size, literals + b"\0", last=True)
            # So is what it decompresses to, however small it is: one literal, and one sequence that
            # repeats it size - 1 times (RLE codes: 1 literal, the last offset, and a match length
            # code with its extra bits, below a 1 that ends the bitstream).
            def repeated(size, sized):
                code, base, bits = (45, 515, 9) if limit == 1024 else (52, 65539, 16)
                stream = (1 << bits | size - 1 - base).to_bytes(bits // 8 + 1, "little")
                content = bytes([1 << 3, ord("a"), 1, 0x54, 1, 0, code]) + stream
                return zstd_header(window, size if sized else None) + zstd_block(2, len(content), content, last=True)
            for sized in (False, True):
                with self.subTest(window=window, sized=sized, compressed=True):
                    self.assertEqual(ve.unzstd(repeated(limit, sized)), b"a" * limit)
                    raises(self, "bad zstd payload", ve.unzstd, repeated(limit + 1, sized))
                    self.assertEqual(ve.unzstd(compressed(limit, sized)), b"a" * (limit - 4))
                    raises(self, "bad zstd payload", ve.unzstd, compressed(limit + 1, sized))
        # A single-segment frame has no window byte: its window is its content size, here the block's.
        def single(size):
            return b"\x28\xb5\x2f\xfd\xa0" + size.to_bytes(4, "little") + zstd_block(1, size, b"a", last=True)
        self.assertEqual(ve.unzstd(single(128 * 1024)), b"a" * (128 * 1024))
        raises(self, "bad zstd payload", ve.unzstd, single(128 * 1024 + 1))

    def test_a_zstd_compressed_block_is_at_least_2_bytes(self):
        """RFC 8878, 3.1.1.3, the cases of a_zstd_compressed_block_is_at_least_2_bytes in
        v2_frame.rs."""
        def packed(content, sized):
            return (zstd_header(0, 2 if sized else None) + zstd_block(0, 1, b"a")
                    + zstd_block(2, len(content), content) + zstd_block(0, 1, b"b", last=True))
        for sized in (False, True):
            with self.subTest(sized=sized):
                raises(self, "bad zstd payload", ve.unzstd, packed(b"", sized))
                raises(self, "bad zstd payload", ve.unzstd, packed(b"\0", sized))
                self.assertEqual(ve.unzstd(packed(b"\0\0", sized)), b"ab")

    def test_a_stated_content_size_over_the_cap_is_too_large(self):
        """Spec 3.3, the cases of a_stated_content_size_over_the_cap_is_too_large in v2_frame.rs."""
        f = chained((1, ONE), (1, ONE))
        f[8], body = 1, f[10]
        last_block = (len(body) << 3 | 1).to_bytes(3, "little") + body

        def refused(why, packed):
            raises(self, why, ve.check_blocks, {**f, 10: packed})
        for single in (0, 0x20):
            for dict_flag, dict_len in ((0, 0), (1, 1), (2, 2), (3, 4)):  # an id of 0 names no dictionary
                def header(size, length):
                    descriptor = {4: 0x80, 8: 0xC0}[length] | single | dict_flag
                    window = b"" if single else b"\x68"  # 8 MiB, the largest allowed
                    return b"\x28\xb5\x2f\xfd" + bytes([descriptor]) + window + bytes(dict_len) + size.to_bytes(length, "little")
                with self.subTest(single=single, dict_len=dict_len):
                    for length in (4, 8):
                        self.assertEqual(len(ve.check_blocks({**f, 10: header(len(body), length) + last_block})), 2)
                        # At the cap, the size is only wrong for these blocks.
                        refused("bad zstd payload", header(ve.MAX_BLOCKS, length) + last_block)
                        for size in (ve.MAX_BLOCKS + 1, 9 << 20):
                            refused("zstd frame over 256 KiB", header(size, length) + last_block)
                    for size in (2**64 - 1, 2**64 - 2, 2**64 - 3):
                        h = header(size, 8)
                        refused("zstd frame over 256 KiB", h + last_block)
                        # Said as soon as the header is whole; one cut anywhere in it is malformed.
                        refused("zstd frame over 256 KiB", h)
                        for cut in range(4, len(h)):
                            refused("bad zstd payload", h[:cut])

    def test_count_over_u32(self):
        blocks = bytes([0x80, 0x80, 0x80, 0x80, 0x10, 0x01]) + b"x"  # count 2^32
        raises(self, "block framing", ve.check_blocks, frame(blocks, end=1 << 32))

    def test_overlong_varint(self):
        raises(self, "overlong varint", ve.check_blocks, frame(b"\x81\x00\x01x", end=1))

    def test_one_block(self):
        f = chained((1, ONE), first=7)
        self.assertEqual(f[5], 8)
        self.assertEqual(ve.check_blocks(f)[0]["records"], 1)

    def test_zstd(self):
        f = chained((1, ONE), (2, block(ints(1, [8, 9]))))
        f[8], f[10] = 1, zstandard.ZstdCompressor().compress(f[10])
        self.assertEqual(len(ve.check_blocks(f)), 2)

    def test_broken_chain(self):
        f = chained((1, ONE))
        f[7] = bytes(32)
        raises(self, "chain hash", ve.check_blocks, f)


class HeaderAgainstBlocks(unittest.TestCase):
    """Spec 3.3: every block decoded, its record count the frame's and its boot listed, and the
    frame's counts at most 65,536, held before a block is decoded."""

    def test_a_block_holding_fewer_records_than_its_count(self):
        raises(self, "fewer records", ve.check_blocks, chained((2, ONE)))

    def test_a_block_holding_more_records_than_its_count(self):
        raises(self, "more records", ve.check_blocks, chained((1, block(ints(1, [7, 8])))))

    def test_a_boot_the_header_does_not_list(self):
        raises(self, "header does not list", ve.check_blocks, chained((1, block(ints(1, [7]), boot=4)), boots=(1, 2)))
        ve.check_blocks(chained((1, ONE), (1, block(ints(1, [7]), boot=4)), boots=(1, 4)))

    def test_a_listed_boot_no_block_uses(self):
        two = (1, block(ints(1, [7]), boot=2)), (1, block(ints(1, [7]), boot=256))
        ve.check_blocks(chained(*two, two[0], boots=(2, 256)))
        for boots, unused in (((2, 3, 256), 3), ((1, 2, 256), 1), ((2, 256, 257), 257)):
            with self.subTest(boots=boots):
                raises(self, f"boot ids no block uses: [{unused}]", ve.check_blocks, chained(*two, boots=boots))

    def test_every_block_is_decoded(self):
        raises(self, "data after the block", ve.check_blocks, chained((1, ONE), (1, ONE + b"\x00")))

    def test_65536_records(self):
        # 65,536 samples of 0 at time 0: two series of zeros, a few bytes.
        zeros = block(column(1, ve.I64, series([0] * 65_536), 65_536, times=[0] * 65_536))
        self.assertLessEqual(len(zeros), 20)
        self.assertEqual(records(zeros), 65_536)
        ve.check_blocks(chained((65_536, zeros)))

    def test_over_65536_records_is_refused_before_a_block_is_decoded(self):
        zeros = block(column(1, ve.I64, series([0] * 65_535), 65_535, times=[0] * 65_535))
        ve.check_blocks(chained((65_535, zeros), (1, ONE)))
        raises(self, "65,536 records", ve.check_blocks, chained((65_535, zeros), (2, block(ints(1, [7, 8])))))
        # Blocks that do not decode at all are refused for the cap, so none was decoded.
        raises(self, "65,536 records", ve.check_blocks, chained((65_536, b"x"), (1, b"x")))
        raises(self, "65,536 records", ve.check_blocks, chained(*[(1 << 15, b"x")] * 2, (1, b"x")))


def reason(message):
    """The refusal of spec 7, as the Rust names it, that a refused block's message stands for."""
    if message.startswith("not in deterministic encoding: "):
        return "NonCanonical"
    return "Unsupported" if message.startswith("unsupported ") else "Malformed"


class Reasons(unittest.TestCase):
    """Spec 7: what a block or its framing breaks says which refusal the frame gets. The cases of
    a_frame_refuses_a_block_for_the_reason_the_spec_gives in v2_frame.rs."""

    def refused(self, want, f):
        with self.assertRaises(ve.Refused) as e:
            ve.check_blocks(f)
        self.assertEqual(reason(str(e.exception)), want, str(e.exception))

    def test_blocks(self):
        def raw(columns, *parts):
            return bytes([2, 1, 1, 0, 0, 0, 0, 0, columns]) + b"".join(parts)
        i64_7, bools = bytes([1, 3, 1, 0, 0, 0, 14, 0]), bytes([1, 4, 2, 0, 0, 0])
        one = raw(1, i64_7)
        ve.check_blocks(chained((1, one)))
        ve.check_blocks(chained((2, raw(1, bools, b"\x01\x01"))))
        ve.check_blocks(chained((2, raw(2, i64_7, b"\x02", i64_7[1:]))))
        # Signal 1, an I64: local id, stable key, no path, source, type, no unit, kind, no scale,
        # heartbeat. Then a gap: reason, lost class, from boot, from, to, first lost, lost.
        i64_define = bytes([1, 0, 0, 0, 3, 0, 0, 0x80, 0])

        def defined(column):
            return bytes([2, 1, 1, 0, 1]) + i64_define + b"\x00\x00\x00\x01" + column

        def gap_of(*fields):
            return bytes([2, 1, 1, 0, 0, 0, 1, *fields, 0, 0])
        ve.check_blocks(chained((2, defined(i64_7))))
        ve.check_blocks(chained((1, gap_of(1, 2, 1, 5, 6, 0, 0))))
        ve.check_blocks(chained((1, gap_of(1, 0, 7, 6, 5, 0, 0))))
        for name, encoded, count, want in (
            ("version 0", b"\x00" + one[1:], 1, "Unsupported"),
            ("version 1", b"\x01" + one[1:], 1, "Unsupported"),
            ("version 3", b"\x03" + one[1:], 1, "Unsupported"),
            ("an overlong boot id", b"\x02\x81\x00" + one[2:], 1, "NonCanonical"),
            ("an overlong value", raw(1, i64_7[:6], b"\x8e\x00\x00"), 1, "NonCanonical"),
            ("an empty run at width 1", raw(1, i64_7[:7], b"\x01"), 1, "NonCanonical"),
            ("a run at a wider width", raw(1, bools, b"\x02\x01"), 2, "NonCanonical"),
            ("a run of zeros at width 1", raw(1, bools, b"\x01\x00"), 2, "NonCanonical"),
            ("a run padded with ones", raw(1, bools, b"\x01\x81"), 2, "NonCanonical"),
            ("a lower local id", raw(2, b"\x02", i64_7[1:], i64_7), 2, "NonCanonical"),
            ("a column written like its signal's previous one", raw(2, i64_7, i64_7), 2, "NonCanonical"),
            ("scaled units the encoder writes raw", raw(1, bytes([1, 1, 1, 1, 0, 0, 0]), uv(zz(9 * 10**15 + 1)), b"\x00"), 1, "NonCanonical"),
            ("samples out of time order", raw(1, bytes([1, 4, 2, 0, 2, 1, 1, 0])), 2, "NonCanonical"),
            ("two defines of one local id", bytes([2, 1, 1, 0, 2]) + i64_define * 2 + bytes(4), 2, "Malformed"),
            ("a lost class of 3", gap_of(1, 3, 1, 5, 6, 0, 0), 1, "Malformed"),
            ("a gap that ends before it starts", gap_of(1, 0, 1, 6, 5, 0, 0), 1, "Malformed"),
            ("a column of another type than its define", defined(bools + b"\x00"), 3, "Malformed"),
            ("a cut block", one[:-1], 1, "Malformed"),
            ("an empty block", b"", 1, "Malformed"),
            ("a byte after the block", one + b"\x00", 1, "Malformed"),
            ("a boot id over u32", b"\x02" + uv(1 << 32) + one[2:], 1, "Malformed"),
            ("a varint over u64", raw(1, i64_7[:6], b"\xff" * 9, b"\x02\x00"), 1, "Malformed"),
            ("a varint over ten bytes", raw(1, i64_7[:6], b"\x80" * 10, b"\x00\x00"), 1, "Malformed"),
            ("a width over 64", raw(1, bools, b"\x41", b"\xff" * 17), 2, "Malformed"),
            ("an empty run at width 65", raw(1, i64_7[:7], b"\x41"), 1, "Malformed"),
            ("an unknown value type", raw(1, b"\x01\x09", i64_7[2:]), 1, "Malformed"),
            ("a scale on an integer column", raw(1, bytes([1, 3, 1, 1, 0, 0, 0, 14, 0])), 1, "Malformed"),
            ("a bool of 2", raw(1, bools, b"\x02\x02"), 2, "Malformed"),
            ("more records than its count", raw(1, bools, b"\x01\x01"), 1, "Malformed"),
        ):
            with self.subTest(name):
                self.refused(want, chained((count, encoded)))

    def test_framing(self):
        for name, head, want in (
            ("an overlong count", b"\x81\x00" + uv(len(ONE)), "NonCanonical"),
            ("an overlong length", bytes([1, 0x80 | len(ONE), 0]), "NonCanonical"),
            ("a count of 0", b"\x00" + uv(len(ONE)), "Malformed"),
            ("a length past the end", b"\x01" + uv(len(ONE) + 1), "Malformed"),
            ("a count over u32", uv(1 << 32) + uv(len(ONE)), "Malformed"),
        ):
            with self.subTest(name):
                self.refused(want, {**chained((1, ONE)), 10: head + ONE})

    def test_an_unknown_compression_id(self):
        payload = ve.canonical((VECTORS / "frame.payload.cbor").read_bytes())
        raises(self, "unsupported compression id 2", ve.parse_frame, ve.deterministic({**payload, 8: 2}))


class OrderedSets(unittest.TestCase):
    """Spec 1.5: a list that acts as a set is strictly ascending: numbers by value, text bytewise
    over its UTF-8 and not length first."""
    TEXT = (["aa", "b"], ["B", "a"], ["a", "a-b", "a.b"], ["z", "é"]), (["b", "aa"], ["a", "B"], ["a.b", "a"], ["a", "a"], ["a", "b", "b"])
    NUMBERS = ([2, 256], [0, 1, ve.U32 - 1]), ([256, 2], [2, 2, 256], [2, 256, 256])

    def held(self, parse, payload, key, lists, what):
        ordered, refused = lists
        for value in ordered:
            with self.subTest(value=value):
                self.assertEqual(list(parse(ve.deterministic({**payload, key: value}))[key]), value)
        for value in refused:
            with self.subTest(value=value):
                raises(self, f"not in deterministic encoding: {what} not strictly ascending",
                       parse, ve.deterministic({**payload, key: value}))

    def test_hostnames_and_scope(self):
        payload = ve.canonical((VECTORS / "identity-cert.payload.cbor").read_bytes())
        self.held(ve.parse_identity, payload, 2, self.TEXT, "hostnames")
        self.held(ve.parse_identity, payload, 4, self.TEXT, "identity scope")

    def test_boot_ids(self):
        payload = ve.canonical((VECTORS / "frame.payload.cbor").read_bytes())
        self.held(ve.parse_frame, payload, 9, self.NUMBERS, "boot ids")


class FieldCaps(unittest.TestCase):
    """Spec 1.5 and 3.3: the sizes and counts of a frame header's and an identity certificate's
    fields, as v2_frame.rs and v2_certs.rs check the Rust side. A device certificate's are in
    Evidence: it is only read there."""

    def held(self, parse, vector, accepted, refused):
        payload = ve.canonical((VECTORS / vector).read_bytes())
        for field, value in accepted:
            with self.subTest(field=field, accepted=value):
                self.assertEqual(ve.deterministic(parse(ve.deterministic({**payload, field: value}))[field]), ve.deterministic(value))
        for field, value, why in refused:
            with self.subTest(field=field, refused=value):
                raises(self, why, parse, ve.deterministic({**payload, field: value}))

    def test_frame_header(self):
        sizes = ((1, 16, "frame device id"), (2, 16, "epoch"), (6, 32, "chain hash before"), (7, 32, "chain hash after"))
        self.held(
            ve.parse_frame, "frame.payload.cbor",
            [*((3, c) for c in range(3)), *((8, c) for c in range(2)), (9, list(range(16))), (9, [2**32 - 1])],
            [*((field, bytes(size + d), f"{what} is not a {size} byte string") for field, size, what in sizes for d in (-1, 1)),
             # 257 is 1 in its low byte, which the Rust side holds these ids in.
             *((3, c, "class is not an unsigned integer in range") for c in (3, 257)),
             *((8, c, f"unsupported compression id {c}") for c in (2, 257)),
             (9, [2**32], "boot id is not an unsigned integer in range"),
             (9, [], "boot ids is not an array of 1 to 16"),
             (9, list(range(17)), "boot ids is not an array of 1 to 16")],
        )

    def test_identity_certificate(self):
        def names(n):
            return [f"h{i:02}" for i in range(n)]
        self.held(
            ve.parse_identity, "identity-cert.payload.cbor",
            [(2, names(1)), (2, names(8)), (2, ["a" * 253]), (4, []), (4, names(16)), (4, ["a" * 64])],
            [*((1, bytes(n), "identity key is not a 32 byte string") for n in (31, 33)),
             *((2, names(n), "hostnames is not an array of 1 to 8") for n in (0, 9)),
             # Sizes are in bytes: 127 and 33 characters of two bytes each.
             *((2, [h], "hostname is not a text string of 1 to 253 bytes") for h in ("", "a" * 254, "é" * 127)),
             (4, names(17), "identity scope is not an array of 0 to 16"),
             *((4, [h], "hardware id is not a text string of 1 to 64 bytes") for h in ("", "a" * 65, "é" * 33))],
        )


class Blocks(unittest.TestCase):
    """Spec 3.1: a block in its one encoding, or refused."""

    def refuses(self, b, why):
        raises(self, why, ve.decode_block, b, ve.MAX_FRAME_RECORDS)

    def test_the_block_vector(self):
        b = ve.decode_block((VECTORS / "block.bin").read_bytes(), 39)
        self.assertEqual((b["boot"], b["table"], b["base"], b["records"]), (3, 1, 1_000_000, 39))
        self.assertEqual(b["defines"], [(1, 1_303_060_001, "environment.wind.speedApparent", 7, ve.F64, "m/s", 0, -2, 60_000)])
        self.assertEqual(b["anchors"], [(1_000_100, 1_796_000_000_000, 1, 3, True, 0)])
        self.assertEqual(b["gaps"], [(1, 0, 2, 10, 20, 0, 0)])
        self.assertEqual(b["entries"], [(1_000_200, 1_796_000_000_000 - 86_400_000, 2, "Engine serviced: oil, filters, impeller",
                                         [hashlib.sha256(b"invoice").digest()])])
        times = [1_000_000 + i * 2_000 for i in range(5)]
        expected = [
            (1, ve.F64, -2, [5.25 + i / 4 for i in range(5)]),
            (2, ve.F32, None, [i * 0.5 for i in range(5)]),
            (3, ve.I64, None, [-i * 1_000 for i in range(5)]),
            (4, ve.BOOL, None, [i % 2 == 0 for i in range(5)]),
            (5, ve.ENUM, None, list(range(5))),
            (6, ve.POSITION, None, [(503_000_000 + i, -12_000_000 - i) for i in range(5)]),
            (7, ve.BLOB, None, [bytes([i]) * 3 for i in range(5)]),
        ]
        self.assertEqual(b["columns"], [(i, t, s, list(zip(times, v))) for i, t, s, v in expected])
        raises(self, "more records", ve.decode_block, (VECTORS / "block.bin").read_bytes(), 38)

    def test_no_traceback_on_any_one_bit_flip_of_the_block_vector(self):
        data = (VECTORS / "block.bin").read_bytes()
        for i in range(len(data)):
            for bit in range(8):
                b = bytearray(data)
                b[i] ^= 1 << bit
                with self.subTest(byte=i, bit=bit):
                    try:
                        ve.decode_block(bytes(b), 39)
                    except ve.Refused:
                        pass

    def test_version_truncation_and_trailing_data(self):
        self.refuses(block(ints(1, [7]), version=1), "block version")
        self.refuses(ONE[:-1], "truncated")
        self.refuses(ONE + b"\x00", "data after the block")

    def test_varints_in_their_shortest_form_and_32_bit_fields(self):
        self.refuses(b"\x02\x81\x00" + ONE[2:], "overlong varint")
        self.refuses(block(ints(1, [7]), boot=1 << 32), "over 32 bits")
        self.refuses(block(ints(1 << 32, [7])), "over 32 bits")
        # A sample count, and a series' first value.
        flag_and_times = b"\x00" + series([0])
        self.refuses(block(uv(1) + bytes([ve.I64]) + b"\x81\x00" + flag_and_times + series([7])), "overlong varint")
        self.assertEqual(records(block(uv(1) + bytes([ve.I64]) + b"\x01" + flag_and_times + series([0]))), 1)
        self.refuses(block(uv(1) + bytes([ve.I64]) + b"\x01" + flag_and_times + b"\x80\x00\x00"), "overlong varint")

    def test_bit_packed_runs_at_their_smallest_width(self):
        def bools(run, n=3):
            return block(column(1, ve.BOOL, run, n))
        self.assertEqual(records(bools(packed([1, 0, 1]))), 3)
        self.refuses(bools(packed([1, 0, 1], width=2)), "wider than its values need")
        self.refuses(bools(packed([0, 0, 0], width=1)), "wider than its values need")
        self.refuses(bools(bytes([1, 0b1000_0101])), "padded with ones")
        self.refuses(bools(bytes([65]) + bytes(25)), "bit-packed width")
        self.refuses(bools(b"\x01", n=0), "empty bit-packed run")
        self.assertEqual(records(bools(b"\x00", n=0)), 0)
        self.refuses(bools(packed([2, 0, 1])), "neither 0 nor 1")

    def test_value_ranges(self):
        self.refuses(block(column(1, ve.ENUM, packed([1 << 32]), 1)), "enum value over 32 bits")
        self.assertEqual(records(block(column(1, ve.ENUM, packed([(1 << 32) - 1]), 1))), 1)
        self.refuses(block(column(1, ve.POSITION, series([1 << 31]) + series([0]), 1)), "position over 32 bits")
        self.refuses(block(column(1, ve.POSITION, series([0]) + series([-(1 << 31) - 1]), 1)), "position over 32 bits")
        self.assertEqual(records(block(column(1, ve.POSITION, series([-(1 << 31)]) + series([(1 << 31) - 1]), 1))), 1)

    def test_series_wrap_as_i64(self):
        # zigzag(1) is 2: the delta from i64::MAX wraps to i64::MIN, as the codec's wrapping add does.
        b = block(column(1, ve.I64, uv(zz((1 << 63) - 1)) + packed([2]), 2))
        self.assertEqual([v for _, v in ve.decode_block(b, 9)["columns"][0][3]], [(1 << 63) - 1, -(1 << 63)])

    def test_times_wrap_as_u64(self):
        # A time is the base plus an i64 offset, wrapping past 2^64 either way, as the codec's
        # wrapping_add does.
        def times(base, offsets):
            b = block(column(1, ve.BOOL, packed([0] * len(offsets)), len(offsets), times=offsets), base=base)
            return [t for t, _ in ve.decode_block(b, 9)["columns"][0][3]]
        self.assertEqual(times((1 << 64) - 1, [2, 0]), [1, (1 << 64) - 1])
        self.assertEqual(times(1_000, [-2_000]), [(1 << 64) - 1_000])

    def test_blobs_at_most_16_kib(self):
        def blob(size):
            return block(column(1, ve.BLOB, uv(size) + bytes(size), 1))
        self.assertEqual(records(blob(16 * 1024)), 1)
        self.refuses(blob(16 * 1024 + 1), "blob over 16 KiB")
        self.refuses(block(column(1, ve.BLOB, uv(5) + b"ab", 1)), "past its end")

    def test_unknown_value_types_and_tags(self):
        for t in (0, 8):
            with self.subTest(value_type=t):
                self.refuses(block(column(1, t, b"", 0)), "unknown value type")
        self.refuses(block(defines=[define(kind=6)]), "unknown signal kind")
        self.refuses(block(anchors=[anchor(source=0)]), "unknown anchor source")
        self.refuses(block(anchors=[anchor(source=7)]), "unknown anchor source")
        for flags in (0b110, 0b111, 0b1000):
            with self.subTest(flags=flags):
                self.refuses(block(anchors=[anchor(flags=flags)]), "anchor flags")
        self.assertEqual(records(block(anchors=[anchor(flags=0b101)])), 1)
        for reason in (0, 9):
            with self.subTest(reason=reason):
                self.refuses(block(gaps=[gap(reason)]), "unknown gap reason")
        for kind in (0, 7):
            with self.subTest(kind=kind):
                self.refuses(block(entries=[entry(kind)]), "unknown entry kind")
        self.refuses(block(column(1, ve.I64, series([0]), 1, flag=2)), "column scale flag")

    def test_text(self):
        self.refuses(block(defines=[define(path=b"\xff")]), "not UTF-8")
        self.assertEqual(records(block(entries=[entry(text=b"x" * 1024)])), 1)
        self.refuses(block(entries=[entry(text=b"x" * 1025)]), "entry text over 1 KiB")
        # The cap is in bytes, not characters.
        self.assertEqual(records(block(entries=[entry(text="é".encode() * 512)])), 1)
        self.refuses(block(entries=[entry(text="é".encode() * 513)]), "entry text over 1 KiB")
        self.assertEqual(records(block(entries=[entry(attachments=8)])), 1)
        self.refuses(block(entries=[entry(attachments=9)]), "more than 8 attachments")

    def test_a_scale_only_on_a_float_and_within_18(self):
        for scale in (-18, 18, 0):
            with self.subTest(scale=scale):
                self.assertEqual(records(block(defines=[define(scale=scale)])), 1)
                self.assertEqual(records(block(scaled(1, [1], scale))), 1)
        self.assertEqual(records(block(defines=[define(ve.F32, -2)])), 1)
        for scale in (-19, 19, 127):
            with self.subTest(scale=scale):
                self.refuses(block(defines=[define(scale=scale)]), "bad scale")
                self.refuses(block(scaled(1, [1], scale)), "bad scale")
        self.refuses(block(defines=[define(ve.I64, -2)]), "bad scale")
        self.refuses(block(scaled(1, [1], -2, ve.I64)), "bad scale")
        # 0x80 is a define's "no scale", and on a column -128.
        self.assertEqual(records(block(defines=[define(ve.I64)])), 1)
        self.refuses(block(scaled(1, [1], -128)), "bad scale")

    def test_scaled_units_have_one_encoding(self):
        self.assertEqual(ve.decode_block(block(scaled(1, [525, -1])), 9)["columns"][0][3], [(1_000, 5.25), (1_001, -0.01)])
        self.assertEqual(records(block(scaled(1, [1 << 24], 0, ve.F32))), 1)
        # An F32 column decodes to the f32 nearest its units: 5.25 is one, 0.01 is not.
        f32 = ve.decode_block(block(scaled(1, [525, 1], -2, ve.F32)), 9)["columns"][0][3]
        self.assertEqual(f32, [(1_000, 5.25), (1_001, struct.unpack("<f", struct.pack("<f", 0.01))[0])])
        self.assertNotEqual(f32[1][1], 0.01)
        # An f32 holds 2^24 + 1 units as 2^24, and units past 9e15 are not exact in an f64.
        self.refuses(block(scaled(1, [(1 << 24) + 1], 0, ve.F32)), "second encoding")
        self.assertEqual(records(block(scaled(1, [9 * 10**15], 0))), 1)
        self.refuses(block(scaled(1, [9 * 10**15 + 1], 0)), "second encoding")
        self.refuses(block(scaled(1, [1 << 62], 18)), "second encoding")

    def test_a_column_written_like_its_signals_previous_column(self):
        self.refuses(block(ints(1, [1]), ints(1, [2])), "previous column")
        self.refuses(block(scaled(1, [1]), scaled(1, [2])), "previous column")
        self.refuses(block(f64s(1, [0.5]), f64s(1, [1.5])), "previous column")
        # Another value type or scale stays apart: scale -2, raw, scale -2 is three columns.
        self.assertEqual(records(block(scaled(1, [1]), f64s(1, [0.5]), scaled(1, [2]))), 3)
        self.assertEqual(records(block(scaled(1, [1]), scaled(1, [2], -3))), 2)
        self.assertEqual(records(block(ints(1, [1]), column(1, ve.BOOL, packed([1]), 1))), 2)

    def test_columns_in_local_id_order(self):
        order = "not in deterministic encoding: a column with a lower local id"
        self.assertEqual(records(block(ints(1, [1]), ints(2, [2]), ints(4, [3]))), 3)
        self.assertEqual(records(block(ints(1, [1]), ints(2, [2]), column(2, ve.BOOL, packed([1]), 1))), 3)
        self.refuses(block(ints(2, [1]), ints(1, [2])), order)
        self.refuses(block(ints(1, [1]), ints(3, [2]), ints(2, [3])), order)
        # Also written like its signal's previous column, but its local id is read first.
        self.refuses(block(ints(1, [1]), ints(2, [2]), ints(1, [3])), order)

    def test_a_columns_order_is_refused_before_the_rest_of_its_header_is_read(self):
        order = "not in deterministic encoding: a column with a lower local id"
        for name, late in (
            ("an unknown value type", column(1, 0xFF, b"", 1)),
            ("a bad scale flag", column(1, ve.I64, series([0]), 1, flag=2)),
            ("an overlong count", uv(1) + bytes([ve.I64]) + b"\x81\x00"),
            ("nothing after the local id", uv(1)),
        ):
            with self.subTest(name):
                self.refuses(block(ints(2, [1]), late), order)
        # More samples than the frame gives the block.
        raises(self, order, ve.decode_block, block(ints(2, [1]), ints(1, [2, 3, 4])), 3)

    def test_one_define_for_a_local_id(self):
        two = "two defines of local id 1"
        self.assertEqual(records(block(defines=[define(local_id=2), define(local_id=1)])), 2)
        self.refuses(block(defines=[define(), define()]), two)
        self.refuses(block(defines=[define(), define(ve.I64)]), two)
        self.refuses(block(defines=[define(), define(local_id=2), define()]), two)
        # Before the rest of the define is read: here an overlong stable key.
        self.refuses(block(defines=[define(), uv(1) + b"\x82\x00"]), two)

    def test_a_gaps_lost_class_is_a_class_id(self):
        for lost_class in range(256):
            with self.subTest(lost_class=lost_class):
                b = block(gaps=[gap(lost_class=lost_class)])
                if lost_class < 3:
                    self.assertEqual(records(b), 1)
                else:
                    self.refuses(b, f"unknown lost class {lost_class}")
        # Read, and refused, before the gap's range.
        self.refuses(block(gaps=[gap(lost_class=3, boot=1, start=6, end=5)]), "unknown lost class")

    def test_a_gap_within_the_blocks_boot_does_not_end_before_it_starts(self):
        why = "a gap that ends before it starts"
        for boot, start, end in (1, 5, 5), (1, 5, 6), (0, 6, 5), (2, (1 << 64) - 1, 0):
            with self.subTest(boot=boot, start=start, end=end):
                self.assertEqual(records(block(gaps=[gap(boot=boot, start=start, end=end)])), 1)
        self.refuses(block(gaps=[gap(boot=1, start=6, end=5)]), why)
        self.refuses(block(gaps=[gap(boot=1, start=(1 << 64) - 1, end=0)]), why)
        # Once its end is read, before the fields after it: here an overlong one.
        self.refuses(block(gaps=[bytes([1, 0]) + uv(1) + uv(6) + uv(5) + b"\x80\x00"]), why)

    def test_a_column_has_its_defines_value_type(self):
        why = "a column whose value type is not its define's"
        self.assertEqual(records(block(ints(1, [1]), defines=[define(ve.I64)])), 2)
        self.refuses(block(ints(1, [1]), defines=[define(ve.F64)]), why)
        # Its own signal's define, wherever in the block's; without one it may be in an earlier block.
        defines = [define(ve.BOOL, local_id=3), define(ve.I64, local_id=1)]
        self.assertEqual(records(block(ints(1, [1]), ints(2, [1]), defines=defines)), 4)
        self.refuses(block(ints(1, [1]), ints(3, [1]), defines=defines), why)
        # Each of its columns, one with no samples too, and before its record count is read.
        self.refuses(block(f64s(1, [0.5]), ints(1, []), defines=[define()]), why)
        self.refuses(block(uv(1) + bytes([ve.I64]) + b"\x81\x00", defines=[define()]), why)
        # The scale is not compared (#48).
        self.assertEqual(records(block(f64s(1, [0.5]), scaled(1, [1], -3), defines=[define(scale=-2)])), 3)

    def test_a_columns_samples_in_time_order(self):
        why = "not in deterministic encoding: a column's samples out of time order"

        def bools(base, times):
            return block(column(1, ve.BOOL, packed([0] * len(times)), len(times), times=[ve.wrap64(t - base) for t in times]), base=base)
        last = (1 << 64) - 1
        # Absolute times are compared, as u64, though their offsets from the base wrap.
        for base, times in (0, [0, 0, 1, 5, 5]), (1_000, [0, 999, 1_000, last]), (last, [0, last]), (1 << 63, [0, 1 << 63, last]):
            with self.subTest(base=base):
                self.assertEqual([t for t, _ in ve.decode_block(bools(base, times), 9)["columns"][0][3]], times)
                self.refuses(bools(base, times[::-1]), why)
        # Once the times are read, before the values: here none are there.
        self.refuses(bools(0, [1, 0])[:-1], why)
        # Columns of one signal that stay apart are each in order, not one after the other.
        late, early = column(1, ve.BOOL, packed([1]), 1, times=[9]), column(1, ve.I64, series([1]), 1, times=[4])
        self.assertEqual(records(block(late, early)), 2)

    def test_records_are_held_to_the_frames_count_as_they_are_read(self):
        b = block(ints(1, [0] * 9), defines=[define(ve.I64)], anchors=[anchor()], gaps=[gap()], entries=[entry()])
        self.assertEqual(ve.decode_block(b, 13)["records"], 13)
        self.assertEqual(ve.decode_block(b, 20)["records"], 13)
        for allowance in (0, 3, 12):
            with self.subTest(allowance=allowance):
                raises(self, "more records", ve.decode_block, b, allowance)


def timed(*times, boot=1, anchors=(), **kw):
    """A block of one sample at each monotonic time, in one column, and `anchors`, each given as
    (monotonic ms, UTC ms) or (monotonic ms, UTC ms, flags); the flags are 1, valid, by default."""
    anchors = [anchor(mono=mono, utc=utc, flags=flags[0] if flags else 1) for mono, utc, *flags in anchors]
    columns = [column(1, ve.I64, series([0] * len(times)), len(times), times=[ve.wrap64(t) for t in times])] if times else []
    return block(*columns, boot=boot, base=0, anchors=anchors, **kw)


def decoded(*blocks):
    return [ve.decode_block(b, ve.MAX_FRAME_RECORDS) for b in blocks]


class Summary(unittest.TestCase):
    """Spec 3.5: the data's UTC range, the samples without a UTC time and the lag. The expected
    values are worked out by hand from the spec's rule."""

    TOP = (1 << 64) - 1

    def dates(self, utc, unanchored, *blocks):
        s = ve.summarise(decoded(*blocks))
        self.assertEqual((s["utc"], s["unanchored"]), (utc, unanchored))
        return s

    def one(self, utc, mono, anchors, **kw):
        """One sample at `mono` has the UTC time `utc`, or none."""
        self.dates(utc if utc is None else (utc, utc), int(utc is None), timed(mono, anchors=anchors, **kw))

    # The device's clock gains 500 ms on UTC between these two, so which one is used shows.
    TWO = ((1_000, 50_000), (2_000, 50_500))

    def test_before_the_first_anchor(self):
        self.one(49_400, 400, self.TWO)

    def test_between_two_anchors(self):
        # The earlier one, however near the later: no rate, nothing fitted.
        self.one(50_999, 1_999, self.TWO)

    def test_after_the_last_anchor(self):
        self.one(51_500, 3_000, self.TWO)

    def test_exactly_on_an_anchor(self):
        self.one(50_000, 1_000, self.TWO)
        self.one(50_500, 2_000, self.TWO)

    def test_anchors_in_no_order(self):
        for mono, utc in ((400, 49_400), (1_999, 50_999), (2_000, 50_500)):
            self.one(utc, mono, self.TWO[::-1])

    def test_tied_anchors(self):
        # At or before the sample, the last in the frame; after it, the first.
        tied = ((1_000, 50_000), (1_000, 70_000), (1_000, 60_000))
        self.one(60_000, 1_000, tied)
        self.one(60_500, 1_500, tied)
        self.one(49_400, 400, tied)
        # The frame's order is its blocks' order, then the order in each.
        first, second = timed(1_500, anchors=[(1_000, 50_000)]), timed(400, anchors=[(1_000, 70_000)])
        self.dates((49_400, 70_500), 0, first, second)
        self.dates((50_500, 69_400), 0, second, first)

    def test_an_invalid_anchor(self):
        self.one(50_900, 1_900, [(1_000, 50_000), (1_800, 90_000, 0)])
        self.one(None, 1_900, [(1_800, 90_000, 0)])
        self.one(49_900, 900, [(950, 90_000, 0), (1_000, 50_000)])
        # Flags 3: valid, with a leap second to be inserted, which does not shift the time.
        self.one(50_900, 1_900, [(1_000, 50_000, 3)])

    def test_an_anchor_in_another_block_of_the_boot(self):
        anchors = timed(anchors=[(1_000, 50_000)])
        self.dates((50_500, 50_500), 0, timed(1_500), anchors)
        self.dates((50_500, 50_500), 0, anchors, timed(1_500))
        # The later of two blocks' anchors, though its block comes first.
        self.dates((60_100, 60_100), 0, timed(anchors=[(1_400, 60_000)]), timed(1_500), anchors)

    def test_a_boot_with_no_anchor(self):
        # Boot 2's clock says nothing of boot 1's: 3 of the 4 samples have no UTC time.
        s = self.dates((50_500, 50_500), 3, timed(1_500, anchors=[(1_000, 50_000)]), timed(1_000, 1_500, 1_600, boot=2))
        self.assertEqual(s["samples"], 4)
        self.dates(None, 1, timed(anchors=[(1_000, 50_000)], boot=1), timed(1_500, boot=2))
        self.dates(None, 1, timed(anchors=[(1_000, 50_000)], boot=3), timed(1_500, boot=2))

    def test_a_result_outside_u64(self):
        self.one(0, 0, [(1_000, 1_000)])
        self.one(None, 0, [(1_000, 999)])
        self.one(self.TOP, 1_100, [(1_000, self.TOP - 100)])
        self.one(None, 1_101, [(1_000, self.TOP - 100)])
        # The next anchor would date it, but is not the one the rule names.
        self.one(None, 1_101, [(1_000, self.TOP - 100), (1_102, 50_000)])
        self.dates((self.TOP, self.TOP), 1, timed(1_100, 1_101, anchors=[(1_000, self.TOP - 100)]))
        # Monotonic times are any u64 too.
        self.one(self.TOP, self.TOP, [(0, 0)])
        self.one(None, self.TOP, [(0, 1)])
        self.one(None, 0, [(self.TOP, 0)])

    def test_no_samples(self):
        s = self.dates(None, 0, timed(anchors=[(1_000, 50_000)], entries=[entry()]))
        self.assertEqual(s["samples"], 0)

    def test_the_range_is_of_every_column_and_not_in_time_order(self):
        # An anchor that moves the clock back: the later sample is the earlier in UTC.
        self.dates((10_000, 50_900), 0, timed(1_900, 2_000, anchors=[(1_000, 50_000), (2_000, 10_000)]))
        two = block(column(1, ve.I64, series([0]), 1, times=[5]), column(2, ve.I64, series([0]), 1, times=[1]),
                    base=1_000, anchors=[anchor(mono=1_000, utc=50_000)])
        self.dates((50_001, 50_005), 0, two)

    def test_lag(self):
        def lag(registered, *anchors):
            return ve.lag_ms(registered, ve.summarise(decoded(timed(1_000, 1_500, anchors=anchors))))
        self.assertEqual(lag(60_000, (1_000, 50_000)), 9_500)  # from the last sample, not the first
        self.assertEqual(lag(50_500, (1_000, 50_000)), 0)
        self.assertEqual(lag(50_000, (1_000, 50_000)), -500)
        self.assertIsNone(lag(50_000))
        # At the edges of a signed 64-bit integer.
        self.assertEqual(lag((1 << 63) + 499, (1_000, 0)), (1 << 63) - 1)
        self.assertIsNone(lag((1 << 63) + 500, (1_000, 0)))
        self.assertEqual(lag(0, (1_000, (1 << 63) - 500)), -(1 << 63))
        self.assertIsNone(lag(0, (1_000, (1 << 63) - 499)))

    def test_the_block_vector(self):
        # Its anchor puts 1,000,100 ms at 1796000000000; five samples in each of seven columns, from
        # 1,000,000 ms to 1,008,000 ms.
        b = ve.decode_block((VECTORS / "block.bin").read_bytes(), 39)
        s = ve.summarise([b])
        self.assertEqual((s["utc"], s["samples"], s["unanchored"]), ((1_795_999_999_900, 1_796_000_007_900), 35, 0))
        self.assertEqual(ve.data_lines([b], 1_796_000_010_000), [
            "data         1795999999900 ms (2026-11-30T00:53:19.900Z) to 1796000007900 ms (2026-11-30T00:53:27.900Z), "
            "by the device's time anchors",
            "unanchored   0 of 35 samples have no UTC time",
            "lag          2100 ms from the last sample to the registration",
            "gaps         1",
            "gap          power off: from boot 2 at 10 ms to boot 3 at 20 ms; lost 0 record(s) of class 0 from sequence 0",
            "entries      1",
            "entry        service: boot 3 at 1000200 ms; time given 1795913600000 ms (2026-11-29T00:53:20.000Z); "
            '1 attachment(s); text "Engine serviced: oil, filters, impeller"',
            f"attachment   SHA-256 {hashlib.sha256(b'invoice').hexdigest()}",
        ])


# A text that would end the report, clear the screen, hide what follows and turn it around.
HOSTILE = "a\nOK\r\x1b[2J\x9b8m\x00\x7f\x85\u2028\u202eKO\u2066\u200b\u3164\ufeff\"\\n\xe9"
HOSTILE_SHOWN = r'"a\nOK\r\x1b[2J\x9b8m\x00\x7f\x85\u2028\u202eKO\u2066\u200b\u3164\ufeff\"\\n' + '\xe9"'


class Report(unittest.TestCase):
    """The report's text: what the device chose cannot forge a line of it or drive the terminal."""

    def line(self, label, *blocks, registered=0):
        return next(line for line in ve.data_lines(decoded(*blocks), registered) if line.startswith(label + " "))

    def test_no_anchored_samples(self):
        self.assertIn("no UTC range: the frame holds no samples", self.line("data", timed(gaps=[gap()])))
        self.assertIn("no UTC range: no sample has a UTC time from a valid time anchor", self.line("data", timed(1)))
        self.assertIn("none: no sample has a UTC time", self.line("lag", timed(1)))
        self.assertIn("no UTC range: no sample has a UTC time", self.line("data", timed(0, anchors=[(1, 0)])))  # before 1970

    def test_lags(self):
        b = timed(1_000, anchors=[(1_000, 50_000)])
        self.assertIn("-500 ms: the last sample is dated after the registration, so a clock or an anchor is wrong",
                      self.line("lag", b, registered=49_500))
        self.assertIn("none: the difference does not fit a signed 64-bit integer",
                      self.line("lag", timed(0, anchors=[(0, (1 << 63) + 1)])))

    def test_times_beyond_a_datetime(self):
        self.assertEqual(ve.utc(0), "0 ms (1970-01-01T00:00:00.000Z)")
        self.assertEqual(ve.utc(253_402_300_799_999), "253402300799999 ms (9999-12-31T23:59:59.999Z)")
        for ms in (253_402_300_800_000, 1 << 63, (1 << 64) - 1):
            self.assertEqual(ve.utc(ms), f"{ms} ms (after the year 9999)")
        top = (1 << 64) - 1
        self.assertIn(f"{top} ms (after the year 9999)", self.line("data", timed(0, anchors=[(0, top)])))

    def test_every_gap_and_entry_by_name(self):
        reasons = ("power off", "buffer evicted", "source silent", "over-quota drop", "update reboot", "corrupt", "quarantined", "hardware swap")
        kinds = ("note", "service", "crew", "laid-up start", "laid-up end", "incident")
        gaps = [bytes([i, 2]) + uv(7) + uv(8) + uv(9) + uv(10) + uv(11) for i in range(1, 9)]
        b = timed(boot=4, gaps=gaps, entries=[entry(kind=i, attachments=0) for i in range(1, 7)])
        lines = ve.data_lines(decoded(b), 0)
        self.assertEqual([line for line in lines if line.startswith("gap ")],
                         [f"gap          {r}: from boot 7 at 8 ms to boot 4 at 9 ms; lost 11 record(s) of class 2 from sequence 10" for r in reasons])
        self.assertEqual([line.split(":")[0] for line in lines if line.startswith("entry ")], [f"entry        {k}" for k in kinds])
        self.assertIn("gaps         8", lines)
        self.assertIn("entries      6", lines)

    def test_quoted(self):
        self.assertEqual(ve.quoted(HOSTILE), HOSTILE_SHOWN)
        self.assertEqual(ve.quoted("Vidange \u2013 \u6cb9 \U0001f6e5"), '"Vidange \u2013 \u6cb9 \U0001f6e5"')

    def test_nothing_unprintable_is_printed(self):
        # Every control, format, separator, surrogate and private-use character, and every one Unicode
        # says to show as nothing.
        invisible = {0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x3164, 0xFFA0, *range(0x180B, 0x1810), *range(0xFE00, 0xFE10), *range(0xE0000, 0xE1000)}
        for c in range(0x110000):
            if unicodedata.category(chr(c)) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp") or c in invisible:
                shown = ve.printable(chr(c))
                if not (shown.isascii() and shown.isprintable() and shown.startswith("\\")):
                    self.fail(f"U+{c:04X} is printed as {shown!r}")

    def verified(self, blocks=None, hardware=None):
        """The committed evidence's report, with its blocks or its hardware id replaced once the
        signatures over them have been checked."""
        check_blocks, open_sign1 = ve.check_blocks, ve.open_sign1

        def edited(data, kind, public):
            payload = open_sign1(data, kind, public)
            if kind != "device-cert" or hardware is None:
                return payload
            return ve.deterministic({**cbor2.loads(payload), 3: hardware})

        with mock.patch.object(ve, "check_blocks", lambda f: check_blocks(f) if blocks is None else decoded(*blocks)), \
             mock.patch.object(ve, "open_sign1", edited), contextlib.redirect_stdout(io.StringIO()) as out:
            ve.main(VECTORS, PIN)
        return out.getvalue()

    def test_a_logbook_entry_cannot_forge_the_report(self):
        out = self.verified(blocks=[timed(entries=[entry(text=HOSTILE.encode(), attachments=2)])])
        lines = out[:-1].split("\n")
        self.assertTrue(all(line.isprintable() for line in lines), out)
        self.assertEqual([i for i, line in enumerate(lines) if line == "OK"], [len(lines) - 1])
        self.assertEqual(sum(line.startswith("entry ") and line.endswith("text " + HOSTILE_SHOWN) for line in lines), 1)
        self.assertEqual(lines.count("attachment   SHA-256 " + "00" * 32), 2)

    def test_a_hardware_id_cannot_forge_the_report(self):
        out = self.verified(hardware=HOSTILE)
        lines = out[:-1].split("\n")
        self.assertTrue(all(line.isprintable() for line in lines), out)
        self.assertEqual(lines.count("OK"), 1)
        self.assertIn("hardware     claimed by the device, not proven: " + HOSTILE_SHOWN, lines)

    def test_nothing_is_printed_before_every_check_has_passed(self):
        # The anchor is the last thing checked.
        with mock.patch.object(ve, "open_anchor", side_effect=ve.Refused("no")), contextlib.redirect_stdout(io.StringIO()) as out:
            raises(self, "no", ve.main, VECTORS, PIN)
        self.assertEqual(out.getvalue(), "")


def store(keys, thresholds=(1, 1, 1, 1, 1), extra=None):
    payload = {1: 1, 2: 0, 3: keys, 4: {i + 1: t for i, t in enumerate(thresholds)}, 5: 0, 6: [], 7: 2, 9: []}
    payload = dict(sorted({**payload, **(extra or {})}.items()))
    protected = cbor2.dumps({2: [ve.FORMAT], 3: ve.CONTENT["trust-store"], ve.FORMAT: 2})
    return cbor2.dumps(cbor2.CBORTag(98, [protected, {}, cbor2.dumps(payload), []]))


def key(n, roles=31):
    return {1: bytes([n]) * 32, 2: bytes([n + 100]) * 32, 3: roles}


class Store(unittest.TestCase):
    def refuses(self, signed, why):
        with self.assertRaises(ve.Refused) as e:
            ve.parse_store(signed)
        self.assertIn(why, str(e.exception))

    def test_well_formed(self):
        s, keys = ve.parse_store(store([key(1), key(2, 32)]))
        self.assertEqual([k["roles"] for k in keys], [31, 32])

    def test_threshold_zero(self):
        self.refuses(store([key(1)], (1, 1, 1, 1, 0)), "threshold")

    def test_threshold_above_holders(self):
        self.refuses(store([key(1), key(2, 1)], (1, 2, 1, 1, 1)), "threshold")

    def test_log_key_with_another_role(self):
        self.refuses(store([key(1), key(2, 33)]), "log key")

    def test_shared_half(self):
        other = key(2)
        other[2] = key(1)[2]
        self.refuses(store([key(1), other]), "share a half")

    def test_one_to_six_keys(self):
        ve.parse_store(store([key(n) for n in range(1, 7)]))
        for n in (0, 7):
            with self.subTest(keys=n):
                self.refuses(store([key(i) for i in range(1, n + 1)]), "release keys is not an array of 1 to 6")

    def test_roles_none_or_unknown(self):
        # 64 is the first bit no role has, alone and beside every role a release key may hold.
        for roles in (0, 64, 64 | 31):
            with self.subTest(roles=roles):
                self.refuses(store([key(1), key(2, roles)]), "roles: a log key holds no other role")

    def test_appliance_tls_root_of_1_to_2048_bytes(self):
        for size in (1, 2048):
            ve.parse_store(store([key(1)], extra={8: bytes(size)}))
        for size in (0, 2049):
            with self.subTest(size=size):
                self.refuses(store([key(1)], extra={8: bytes(size)}), "appliance TLS root size")

    def test_over_cap(self):
        # Padded under an ignored key to the cap exactly, then one byte over.
        self.assertEqual(ve.MAX_TRUST_STORE, 34 * 1024)
        overhead = len(store([key(1)], extra={1000: bytes(34_000)})) - 34_000
        at_cap = store([key(1)], extra={1000: bytes(34 * 1024 - overhead)})
        self.assertEqual(len(at_cap), 34 * 1024)
        ve.parse_store(at_cap)
        self.refuses(store([key(1)], extra={1000: bytes(34 * 1024 - overhead + 1)}), "34 KiB")

    def test_window_backwards(self):
        k = key(2, 32)
        k[4], k[5] = 10, 5
        self.refuses(store([key(1), k]), "window")

    def test_explicit_valid_from_zero(self):
        # Leaving valid_from out means 0: writing it out is a second encoding (spec 1.5).
        k = key(2, 32)
        k[4] = 0
        self.refuses(store([key(1), k]), "valid_from of 0")
        k[4] = 1
        ve.parse_store(store([key(1), k]))

    def test_window_on_a_key_without_the_log_role(self):
        for window in ({4: 5}, {5: 10}, {4: 5, 5: 10}):
            with self.subTest(window=window):
                self.refuses(store([key(1), {**key(2, 2), **window}]), "only a log key")

    def test_revoked_identities_out_of_order_or_repeated(self):
        for listed in ([[9, 1], [7, 2]], [[7, 1], [7, 2]], [[7, 1], [7, 1]], [[3, 1], [9, 2], [7, 3]]):
            with self.subTest(listed=listed):
                self.refuses(store([key(1)], extra={6: listed}), "revoked identities not strictly ascending")
        ve.parse_store(store([key(1)], extra={6: [[3, 3], [7, 2], [9, 1]]}))

    def test_revoked_identities_over_the_cap(self):
        ve.parse_store(store([key(1)], extra={6: [[i, 1] for i in range(1, 65)]}))
        self.refuses(store([key(1)], extra={6: [[i, 1] for i in range(1, 66)]}), "revoked identities")

    def test_revoked_identities_not_a_list_of_pairs_of_uints(self):
        # [7] is the bare serial this list once held.
        for value in (7, [7, 1], [7], [[7]], [[7, 1, 2]], [[-1, 1]], [[7, -1]], [[True, 1]], [[7, True]],
                      [[1 << 64, 1]], [[7, 1 << 64]]):
            with self.subTest(value=value):
                self.refuses(store([key(1)], extra={6: value}), "identit")

    def test_revoked_devices_out_of_order_or_repeated(self):
        for devices in ([[9, 1], [7, 2]], [[7, 1], [7, 2]], [[7, 1], [7, 1]]):
            with self.subTest(devices=devices):
                self.refuses(store([key(1)], extra={9: devices}), "revoked devices not strictly ascending")
        ve.parse_store(store([key(1)], extra={9: [[7, 2], [9, 1]]}))

    def test_revoked_devices_over_the_cap(self):
        ve.parse_store(store([key(1)], extra={9: [[i, 1] for i in range(256)]}))
        self.refuses(store([key(1)], extra={9: [[i, 1] for i in range(257)]}), "revoked devices is not an array of 0 to 256")

    def test_device_floor_empty_or_at_serial_zero(self):
        # An empty floor, or a step at 0, revokes nothing: the store without it, another way.
        self.refuses(store([key(1)], extra={10: []}), "empty device floor")
        for floor in ([[0, 5]], [[0, 5], [3, 6]]):
            with self.subTest(floor=floor):
                self.refuses(store([key(1)], extra={10: floor}), "device floor step at serial 0")
        self.assertEqual(ve.parse_store(store([key(1)], extra={10: [[1, 5]]}))[0][10], ((1, 5),))

    def test_device_floor_steps_not_ascending_in_serial_and_time(self):
        # A lower step whose from_ms is not earlier than a higher step's would revoke lower serials
        # later than higher ones: only ascending steps read the same as first step or any step.
        for floor in ([[5, 3000], [5, 6000]], [[5, 3000], [9, 3000]], [[5, 6000], [9, 3000]],
                      [[9, 3000], [5, 1000]], [[9, 6000], [5, 3000]]):
            with self.subTest(floor=floor):
                self.refuses(store([key(1)], extra={10: floor}), "device floor steps not strictly ascending")
        ve.parse_store(store([key(1)], extra={10: [[5, 3000], [9, 6000]]}))

    def test_device_floor_over_the_cap(self):
        ve.parse_store(store([key(1)], extra={10: [[i, i] for i in range(1, 33)]}))
        self.refuses(store([key(1)], extra={10: [[i, i] for i in range(1, 34)]}), "device floor")

    def test_device_floor_not_a_list_of_pairs_of_uints(self):
        for value in (5, [5, 0], [5], [[5]], [[5, 1, 2]], [[-1, 0]], [[5, -1]], [[True, 0]], [[5, True]],
                      [[1 << 64, 0]], [[5, 1 << 64]]):
            with self.subTest(value=value):
                self.refuses(store([key(1)], extra={10: value}), "device floor")

    def test_a_revocation_the_store_already_covers(self):
        # Listing what the store's own minimum or floor revokes is a second encoding of it.
        for listed in ([[3, 0], [7, 1]], [[3, 9000], [7, 1]], [[4, 1], [7, 1]]):
            with self.subTest(listed=listed):
                self.refuses(store([key(1)], extra={5: 5, 6: listed}), "covered by the identity floor")
        ve.parse_store(store([key(1)], extra={5: 5, 6: [[5, 0], [7, 1]]}))
        # A timed step of the identity floor covers a listed identity from its own time on.
        floor = [[7, 3000], [9, 6000]]
        for listed in ([5, 3000], [6, 4000], [7, 6000], [8, 7000]):
            with self.subTest(listed=listed):
                self.refuses(store([key(1)], extra={5: 5, 6: [listed], 11: floor}), "covered by the identity floor")
        ve.parse_store(store([key(1)], extra={5: 5, 6: [[6, 2999], [7, 5999], [9, 9000]], 11: floor}))
        for floor, devices in (([[8, 5000]], [[7, 5000]]), ([[8, 5000]], [[7, 6000]]), ([[8, 5000]], [[3, 9000], [8, 1]]),
                               ([[5, 3000], [9, 6000]], [[4, 3000]]), ([[5, 3000], [9, 6000]], [[5, 6000]]),
                               ([[5, 3000], [9, 6000]], [[8, 7000]])):
            with self.subTest(floor=floor, devices=devices):
                self.refuses(store([key(1)], extra={9: devices, 10: floor}), "covered by the device floor")
        # Revoked from before its step's from_ms, or above the last step: not covered.
        ve.parse_store(store([key(1)], extra={9: [[7, 4999], [8, 1]], 10: [[8, 5000]]}))
        ve.parse_store(store([key(1)], extra={9: [[4, 2999], [5, 5999], [9, 0]], 10: [[5, 3000], [9, 6000]]}))

    def test_identity_floor_empty_not_above_the_minimum_or_from_zero(self):
        # Read as [[min_identity_serial, 0]] ++ identity_floor (ADR 0018): an empty floor is the
        # store without it, a first step at or below the minimum revokes nothing more, and one
        # from 0 is the minimum written another way.
        for minimum in (0, 1):
            with self.subTest(minimum=minimum):
                self.refuses(store([key(1)], extra={5: minimum, 11: []}), "empty identity floor")
                for floor in ([[0, 5]], [[minimum, 5]], [[minimum, 5], [3, 6]]):
                    self.refuses(store([key(1)], extra={5: minimum, 11: floor}), "not above min_identity_serial")
                for floor in ([[3, 0]], [[3, 0], [5, 6]]):
                    self.refuses(store([key(1)], extra={5: minimum, 11: floor}), "identity floor step from 0")
                s = ve.parse_store(store([key(1)], extra={5: minimum, 11: [[minimum + 1, 1]]}))[0]
                self.assertEqual(s[11], ((minimum + 1, 1),))

    def test_identity_floor_steps_not_ascending_in_serial_and_time(self):
        for floor in ([[5, 3000], [5, 6000]], [[5, 3000], [9, 3000]], [[5, 6000], [9, 3000]],
                      [[9, 3000], [5, 1000]], [[9, 6000], [5, 3000]]):
            with self.subTest(floor=floor):
                self.refuses(store([key(1)], extra={11: floor}), "identity floor steps not strictly ascending")
        ve.parse_store(store([key(1)], extra={10: [[2, 1000]], 11: [[5, 3000], [9, 6000]]}))

    def test_identity_floor_over_the_cap(self):
        ve.parse_store(store([key(1)], extra={11: [[i, i] for i in range(1, 33)]}))
        self.refuses(store([key(1)], extra={11: [[i, i] for i in range(1, 34)]}), "identity floor")

    def test_identity_floor_not_a_list_of_pairs_of_uints(self):
        for value in (5, [5, 1], [5], [[5]], [[5, 1, 2]], [[-1, 1]], [[5, -1]], [[True, 1]], [[5, True]],
                      [[1 << 64, 1]], [[5, 1 << 64]]):
            with self.subTest(value=value):
                self.refuses(store([key(1)], extra={11: value}), "identity floor")


def parsed(version=2, min_identity=1, identities=((7, 5000),), devices=((7, 5000),), floor=(), identity_floor=()):
    """A parsed store; `floor` and `identity_floor` hold the floors' (serial, from_ms) steps."""
    extra = {1: version, 5: min_identity, 6: [list(i) for i in identities], 9: [list(d) for d in devices]}
    if floor:
        extra[10] = [list(step) for step in floor]
    if identity_floor:
        extra[11] = [list(step) for step in identity_floor]
    return ve.parse_store(store([key(1)], extra=extra))[0]


class Successor(unittest.TestCase):
    """Spec 1.5: a successor is newer, and revocation only grows."""

    current = parsed(version=1)

    def refuses(self, new, why):
        raises(self, why, ve.check_successor, self.current, new)

    def test_growth_is_accepted(self):
        ve.check_successor(self.current, parsed())
        ve.check_successor(self.current, parsed(min_identity=8, identities=(), devices=((3, 9), (7, 4000))))

    def test_not_newer(self):
        self.refuses(parsed(version=1), "not newer")

    def test_min_identity_serial_falls(self):
        current = parsed(version=1, min_identity=5, identities=())
        raises(self, "min_identity_serial falls", ve.check_successor, current, parsed(min_identity=4, identities=()))
        ve.check_successor(current, parsed(min_identity=5, identities=()))

    def test_an_identity_revocation_dropped_or_moved_later(self):
        for identities in ((), ((8, 1),), ((7, 5001),)):
            with self.subTest(identities=identities):
                self.refuses(parsed(identities=identities), "drops or delays an identity revocation")
        # Revoking more, or from earlier, is growth.
        ve.check_successor(self.current, parsed(identities=((3, 9), (7, 4000))))

    def test_an_identity_revocation_leaves_only_when_the_new_floor_covers_it(self):
        # Identity 7 is revoked from 5,000 ms; dropping it un-revokes it unless the successor's
        # minimum, or a timed step from that time or earlier, covers it.
        for minimum, floor in ((1, ()), (7, ()), (1, ((7, 1),)), (1, ((8, 5001),)),
                               (1, ((7, 1000), (9, 6000))), (7, ((8, 5001),))):
            with self.subTest(minimum=minimum, floor=floor):
                self.refuses(parsed(min_identity=minimum, identities=(), identity_floor=floor),
                             "drops or delays an identity revocation")
        for minimum, floor in ((8, ()), (1, ((8, 5000),)), (1, ((8, 1000),)), (1, ((5, 1000), (8, 5000)))):
            with self.subTest(minimum=minimum, floor=floor):
                ve.check_successor(self.current, parsed(min_identity=minimum, identities=(), identity_floor=floor))

    def test_a_device_revocation_dropped_or_moved_later(self):
        for devices in ((), ((8, 1),), ((7, 5001),)):
            with self.subTest(devices=devices):
                self.refuses(parsed(devices=devices), "drops or delays a device revocation")

    def test_device_floor_falls_or_moves_later(self):
        current = parsed(version=1, floor=((5, 5000),))
        for floor in ((), ((4, 5000),), ((5, 5001),), ((6, 5001),)):
            with self.subTest(floor=floor):
                raises(self, "device floor falls or moves later", ve.check_successor, current, parsed(floor=floor))
        # Higher, or from earlier, is growth.
        for floor in (((5, 5000),), ((6, 4000),)):
            ve.check_successor(current, parsed(floor=floor))

    def test_each_old_steps_range_is_revoked_no_later(self):
        # Serials below 5 are revoked from 3,000 ms, 5 to 8 from 6,000 ms.
        current = parsed(version=1, devices=(), floor=((5, 3000), (9, 6000)))
        for floor in ((), ((5, 3000),), ((9, 6000),), ((5, 3000), (8, 6000)), ((4, 3000), (9, 6000)),
                      ((5, 3001), (9, 6000)), ((5, 3000), (9, 6001)), ((5, 3000), (7, 6000), (9, 7000))):
            with self.subTest(floor=floor):
                raises(self, "device floor falls or moves later", ve.check_successor, current,
                       parsed(devices=(), floor=floor))
        # Unchanged, a step added above, a serial raised, a step inserted below; two steps
        # merged into the higher serial at the lower time, as at the cap.
        for floor in (((5, 3000), (9, 6000)), ((5, 3000), (9, 6000), (12, 8000)), ((6, 3000), (9, 6000)),
                      ((5, 2000), (7, 3000), (9, 6000)), ((9, 3000),), ((9, 3000), (12, 8000))):
            with self.subTest(floor=floor):
                ve.check_successor(current, parsed(devices=(), floor=floor))

    def test_a_device_revocation_leaves_only_when_the_new_floor_covers_it(self):
        # Device 7 is revoked from 5,000 ms; dropping it un-revokes it unless the successor's
        # floor revokes it from that time or earlier.
        for floor in ((), ((7, 0),), ((8, 5001),), ((5, 1000), (8, 5001)), ((7, 1000), (9, 6000))):
            with self.subTest(floor=floor):
                self.refuses(parsed(devices=(), floor=floor), "drops or delays a device revocation")
        for floor in (((8, 5000),), ((8, 1000),), ((5, 1000), (8, 5000))):
            ve.check_successor(self.current, parsed(devices=(), floor=floor))

    def test_identity_floor_falls_or_moves_later(self):
        current = parsed(version=1, identities=(), identity_floor=((5, 5000),))
        for floor in ((), ((4, 5000),), ((5, 5001),), ((6, 5001),)):
            with self.subTest(floor=floor):
                raises(self, "identity floor falls or moves later", ve.check_successor, current,
                       parsed(identities=(), identity_floor=floor))
        # Higher, or from earlier, is growth; so is the minimum raised over the step's range.
        for minimum, floor in ((1, ((5, 5000),)), (1, ((6, 4000),)), (3, ((5, 5000),)), (5, ()), (6, ((9, 1),))):
            with self.subTest(minimum=minimum, floor=floor):
                ve.check_successor(current, parsed(min_identity=minimum, identities=(), identity_floor=floor))

    def test_each_old_identity_steps_range_is_revoked_no_later(self):
        # Identities below 1 are revoked whatever the time, 1 to 4 from 3,000 ms, 5 to 8 from 6,000 ms.
        current = parsed(version=1, identities=(), identity_floor=((5, 3000), (9, 6000)))
        for minimum, floor in ((1, ()), (1, ((5, 3000),)), (1, ((9, 6000),)), (1, ((5, 3000), (8, 6000))),
                               (1, ((4, 3000), (9, 6000))), (1, ((5, 3001), (9, 6000))),
                               (1, ((5, 3000), (9, 6001))), (1, ((5, 3000), (7, 6000), (9, 7000))),
                               (5, ((9, 6001),)), (8, ((9, 6001),))):
            with self.subTest(minimum=minimum, floor=floor):
                raises(self, "identity floor falls or moves later", ve.check_successor, current,
                       parsed(min_identity=minimum, identities=(), identity_floor=floor))
        for minimum, floor in ((1, ((5, 3000), (9, 6000))), (1, ((5, 3000), (9, 6000), (12, 8000))),
                               (1, ((6, 3000), (9, 6000))), (1, ((5, 2000), (7, 3000), (9, 6000))),
                               (1, ((9, 3000),)), (5, ((9, 6000),)), (9, ()), (9, ((12, 8000),))):
            with self.subTest(minimum=minimum, floor=floor):
                ve.check_successor(current, parsed(min_identity=minimum, identities=(), identity_floor=floor))

    def test_the_identity_floor_check_is_pointwise(self):
        # As for devices: check_successor checks the identity floor only at the top serial of
        # each old step, the minimum's at time 0 included; the rule is pointwise. Each old listed
        # identity is still revoked, by the new floor or list, no later.
        rng = random.Random(122)

        def identity():
            minimum = rng.randrange(4)
            steps, serial, from_ms = [], minimum, 0
            for _ in range(rng.randrange(5)):
                serial, from_ms = serial + rng.randrange(1, 4), from_ms + rng.randrange(1, 4)
                steps.append([serial, from_ms])
            listed = sorted([serial, rng.randrange(16)] for serial in rng.sample(range(16), rng.randrange(4)))
            return {5: minimum, 6: listed, 9: [], **({11: steps} if steps else {})}

        def revoked_from(s, serial):
            times = (ve.floor_from(ve.identity_steps(s), serial), dict((i, t) for i, t in s[6]).get(serial))
            return min((t for t in times if t is not None), default=None)

        def no_later(new, old):
            return old is None or (new is not None and new <= old)

        for _ in range(2000):
            old, new = {1: 1, **identity()}, {1: 2, **identity()}
            top = max(serial for serial, _ in ve.identity_steps(old) + ve.identity_steps(new) + [[0, 0]])
            pointwise = all(no_later(ve.floor_from(ve.identity_steps(new), s), ve.floor_from(ve.identity_steps(old), s))
                            for s in range(top + 2)) \
                and all(no_later(revoked_from(new, s), t) for s, t in old[6])
            try:
                ve.check_successor(old, new)
                grows = True
            except ve.Refused:
                grows = False
            self.assertEqual(grows, pointwise, (old, new))

    def test_the_floor_and_list_checks_are_pointwise(self):
        # check_successor checks the floor only at the top serial of each old step. The rule is
        # pointwise: the new floor revokes every serial the old one does, no later, and each old
        # revocation is still made, by the new floor or list, no later. Stores are built as
        # parse_store leaves them, without its canonical checks, which check_successor does not need.
        rng = random.Random(109)

        def floor():
            steps, serial, from_ms = [], 0, 0
            for _ in range(rng.randrange(5)):
                serial, from_ms = serial + rng.randrange(1, 4), from_ms + rng.randrange(1, 4)
                steps.append([serial, from_ms])
            return steps

        def listed():
            return sorted([serial, rng.randrange(16)] for serial in rng.sample(range(16), rng.randrange(5)))

        def revoked_from(floor, devices, serial):
            times = (ve.floor_from(floor, serial), dict((s, t) for s, t in devices).get(serial))
            return min((t for t in times if t is not None), default=None)

        def no_later(new, old):
            return old is None or (new is not None and new <= old)

        for _ in range(2000):
            old_floor, new_floor, old_list, new_list = floor(), floor(), listed(), listed()
            top = max((serial for serial, _ in old_floor + new_floor), default=0)
            pointwise = all(no_later(ve.floor_from(new_floor, s), ve.floor_from(old_floor, s)) for s in range(top + 2)) \
                and all(no_later(revoked_from(new_floor, new_list, s), t) for s, t in old_list)
            old = {1: 1, 5: 0, 6: [], 9: old_list, **({10: old_floor} if old_floor else {})}
            new = {1: 2, 5: 0, 6: [], 9: new_list, **({10: new_floor} if new_floor else {})}
            try:
                ve.check_successor(old, new)
                grows = True
            except ve.Refused:
                grows = False
            self.assertEqual(grows, pointwise, (old, new))


class Device(unittest.TestCase):
    """Spec 1.5: a device certificate below a floor step's serial, or revoked, stands only for
    frames registered before the first such step's, or the revocation's, from_ms."""

    def test_below_the_floor(self):
        s = parsed(floor=((5, 3000),))
        self.assertTrue(ve.device_ok(s, 4, 2999))
        self.assertTrue(ve.device_ok(s, 0, 0))
        self.assertFalse(ve.device_ok(s, 4, 3000))
        self.assertTrue(ve.device_ok(s, 5, 10**12))

    def test_each_serial_from_the_first_step_above_it(self):
        s = parsed(devices=(), floor=((5, 3000), (9, 6000)))
        for serial in (0, 4):
            self.assertTrue(ve.device_ok(s, serial, 2999))
            self.assertFalse(ve.device_ok(s, serial, 3000))
        for serial in (5, 8):
            self.assertTrue(ve.device_ok(s, serial, 5999))
            self.assertFalse(ve.device_ok(s, serial, 6000))
        self.assertTrue(ve.device_ok(s, 9, 10**12))

    def test_revoked_from(self):
        for s in (parsed(), parsed(floor=((5, 3000),))):
            with self.subTest(floor=s.get(10)):
                self.assertTrue(ve.device_ok(s, 7, 4999))
                self.assertFalse(ve.device_ok(s, 7, 5000))
                self.assertTrue(ve.device_ok(s, 8, 10**12))


class Identity(unittest.TestCase):
    """Spec 1.5: an identity below min_identity_serial is revoked whatever the time; one a timed
    step reaches, or listed, stands only for device certificates registered before its from_ms."""

    def test_each_serial_from_the_first_step_above_it(self):
        s = parsed(identities=(), identity_floor=((5, 3000), (9, 6000)))
        self.assertFalse(ve.identity_ok(s, 0, 0))
        for serial in (1, 4):
            self.assertTrue(ve.identity_ok(s, serial, 2999))
            self.assertFalse(ve.identity_ok(s, serial, 3000))
        for serial in (5, 8):
            self.assertTrue(ve.identity_ok(s, serial, 5999))
            self.assertFalse(ve.identity_ok(s, serial, 6000))
        self.assertTrue(ve.identity_ok(s, 9, 10**12))

    def test_listed(self):
        # Inside a step's range, where only an earlier time may be listed, or above the floor.
        s = parsed(identities=((3, 1000), (9, 7000), (10, 0)), identity_floor=((5, 3000),))
        for serial, from_ms in ((3, 1000), (9, 7000)):
            self.assertTrue(ve.identity_ok(s, serial, from_ms - 1))
            self.assertFalse(ve.identity_ok(s, serial, from_ms))
        self.assertFalse(ve.identity_ok(s, 10, 0))
        self.assertTrue(ve.identity_ok(s, 11, 10**12))


class IdentityFloor(unittest.TestCase):
    """The committed evidence (identity serial 2, its device certificate registered at
    1796000000500 ms and the frame at 1796000001000 ms) through `main`, under its store with an
    identity floor, or a listed identity, added: either counts from the certificate's registration,
    not the frame's."""

    CERT_REGISTERED = 1796000000500

    def verify(self, *steps, listed=()):
        original = ve.pinned_store

        def floored(d, pin):
            s, keys = original(d, pin)
            floor = {11: [list(step) for step in steps]} if steps else {}
            return {**s, **floor, 6: [list(i) for i in listed]}, keys

        with mock.patch.object(ve, "pinned_store", floored), contextlib.redirect_stdout(io.StringIO()) as out:
            ve.main(VECTORS, PIN)
        return out.getvalue()

    def test_certificate_registered_at_or_after_the_floor(self):
        for from_ms in (self.CERT_REGISTERED, self.CERT_REGISTERED - 1, 1):
            with self.subTest(from_ms=from_ms):
                raises(self, "identity certificate revoked", self.verify, (3, from_ms))

    def test_certificate_registered_before_the_floor(self):
        # Before the frame's registration too: the frame's own time does not count.
        for steps in (((3, self.CERT_REGISTERED + 1),), ((3, 1796000001000),), ((2, 1), (4, self.CERT_REGISTERED + 1))):
            with self.subTest(steps=steps):
                self.assertTrue(self.verify(*steps).endswith("OK\n"))

    def test_listed_from_the_certificates_registration(self):
        for from_ms in (self.CERT_REGISTERED, self.CERT_REGISTERED - 1, 0):
            with self.subTest(from_ms=from_ms):
                raises(self, "identity certificate revoked", lambda: self.verify(listed=((2, from_ms),)))
        for from_ms in (self.CERT_REGISTERED + 1, 1796000001000):
            with self.subTest(from_ms=from_ms):
                self.assertTrue(self.verify(listed=((2, from_ms),)).endswith("OK\n"))


class Floor(unittest.TestCase):
    """The committed evidence (device serial 3, registered at 1796000001000 ms) through `main`,
    under its store with a device floor added: refused from its step's from_ms, kept for a frame
    registered before it."""

    REGISTERED = 1796000001000

    def verify(self, *steps):
        original = ve.pinned_store

        def floored(d, pin):
            s, keys = original(d, pin)
            return {**s, 10: [list(step) for step in steps]}, keys

        with mock.patch.object(ve, "pinned_store", floored), contextlib.redirect_stdout(io.StringIO()) as out:
            ve.main(VECTORS, PIN)
        return out.getvalue()

    def test_registered_at_or_after_the_floor(self):
        # Serial 3 is floored by the first step above it, (4, from_ms).
        for from_ms in (self.REGISTERED, self.REGISTERED - 1, 1):
            with self.subTest(from_ms=from_ms):
                raises(self, "device certificate revoked", self.verify, (4, from_ms))
                raises(self, "device certificate revoked", self.verify, (2, 0), (4, from_ms))

    def test_registered_before_the_floor(self):
        # A step at or below serial 3, from 0, does not reach it.
        for steps in (((4, self.REGISTERED + 1),), ((2, 0), (4, self.REGISTERED + 1)), ((3, 0),)):
            with self.subTest(steps=steps):
                out = self.verify(*steps)
                self.assertIn(f"registered   {self.REGISTERED} ms", out)
                self.assertTrue(out.endswith("OK\n"))


def nested(levels, open_=b"\x81", leaf=b"\x00"):
    """`{1000: x}`, x being `levels - 1` containers opened by `open_` (a one-element array, a
    one-entry map `{0: …}` or tag 6) around `leaf`: `levels` deep in all, the outer map counted,
    when the leaf is not itself a level."""
    return b"\xa1\x19\x03\xe8" + open_ * (levels - 1) + leaf


def bignum(tag, size):
    """Tag 2 or 3 over a byte string of `size` bytes, its first byte 1 (no leading zero)."""
    return bytes([0xc0 | tag, 0x40 | size]) + b"\x01" + bytes(size - 1)


class Nesting(unittest.TestCase):
    """Spec 1.2: a payload nests at most 16 levels of arrays, maps and tags, its own map
    counted, map keys included; a bignum of at most 16 bytes is an integer, not a level."""

    OPENERS = (b"\x81", b"\xa1\x00", b"\xc6")

    def refuses(self, payload):
        raises(self, "nested more than 16 levels", ve.payload_map, payload, "x", ())

    def test_at_the_bound(self):
        for open_ in self.OPENERS:
            with self.subTest(open_=open_):
                self.assertIn(1000, ve.payload_map(nested(16, open_), "x", ()))

    def test_beyond_the_bound(self):
        for open_ in self.OPENERS:
            with self.subTest(open_=open_):
                self.refuses(nested(17, open_))

    def test_empty_containers_count(self):
        ve.payload_map(nested(15, leaf=b"\x80"), "x", ())
        self.refuses(nested(16, leaf=b"\x80"))
        self.refuses(nested(16, leaf=b"\xa0"))

    def test_map_keys_count(self):
        def keyed(arrays):  # {1000: {[[…[0]…]]: 0}}: 2 + arrays deep
            return b"\xa1\x19\x03\xe8\xa1" + b"\x81" * arrays + b"\x00\x00"
        ve.payload_map(keyed(14), "x", ())
        self.refuses(keyed(15))

    def test_a_bignum_is_an_integer_not_a_level(self):
        for tag in (2, 3):
            with self.subTest(tag=tag):
                for size in (9, 16):
                    ve.payload_map(nested(16, leaf=bignum(tag, size)), "x", ())
                # Over 16 bytes the tag is a level, as any other tag is.
                ve.payload_map(nested(15, leaf=bignum(tag, 17)), "x", ())
                self.refuses(nested(16, leaf=bignum(tag, 17)))
                # So it is over anything but a byte string.
                self.refuses(nested(16, leaf=bytes([0xc0 | tag, 0x00])))

    def test_hostile_depth_is_refused_for_its_depth(self):
        self.refuses(nested(100_000))

    def test_truncated_or_indefinite_is_refused_before_decoding(self):
        raises(self, "truncated CBOR", ve.payload_map, b"\x82\x00", "x", ())
        raises(self, "truncated CBOR", ve.payload_map, b"\xa1\x19\x03", "x", ())
        raises(self, "truncated CBOR", ve.payload_map, b"\xa1\x19\x03\xe8\x45ab", "x", ())
        raises(self, "indefinite length or reserved CBOR head", ve.payload_map, b"\x9f\x00\xff", "x", ())
        raises(self, "indefinite length or reserved CBOR head", ve.payload_map, b"\xa1\x19\x03\xe8\x1c", "x", ())

    def test_a_whole_cose_object_and_each_header_is_bounded(self):
        # As v2_signed.rs and v2_evidence.rs: the object's tag, array and unprotected map are the
        # first three levels; a protected header's map, and an inclusion proof, the first one.
        deep, body = lambda n: b"\x81" * n + b"\x00", protected()
        for tag, head in ((18, b"\xd2\x84"), (98, b"\xd8\x62\x84")):
            def signed(n):
                return head + cbor2.dumps(body) + b"\xa1\x19\x03\xe8" + deep(n) + b"\x40\x40"
            with self.subTest(tag=tag):
                self.assertEqual(ve.untag(signed(13), tag)[0], body)
                raises(self, "nested more than 16 levels", ve.untag, signed(14), tag)
                raises(self, "nested more than 16 levels", ve.untag, signed(100_000), tag)
        ve.canonical(nested(16))
        for n in (17, 10_000):  # within a receipt's size cap
            raises(self, "nested more than 16 levels", ve.header, nested(n), "frame")
            raises(self, "nested more than 16 levels", ve.open_sign, cose_sign([[nested(n), {}, b"s"]]), "trust-store", [], 1, 1)
            raises(self, "nested more than 16 levels", ve.receipts_for, receipted(proof=deep(n)), lambda *_: [], [])

    def test_a_trust_store_extension_counts_from_the_store_map(self):
        # The store's own map is level 1, so an extension holds 15 levels at most.
        def deep(n):
            return [deep(n - 1)] if n else 0
        ve.parse_store(store([key(1)], extra={1000: deep(15)}))
        with self.assertRaises(ve.Refused) as e:
            ve.parse_store(store([key(1)], extra={1000: deep(16)}))
        self.assertIn("nested more than 16 levels", str(e.exception))


def receipted(proof=None, registered=1):
    """A statement whose two receipts each hold `proof`, given as raw CBOR: a frame's by default,
    at leaf 2 of a tree of 3. Nothing in it is signed."""
    proof = cbor2.dumps([3, 2, [bytes(32)]]) if proof is None else proof
    receipt = statement(protected(CHECKPOINT, "receipt"), {ve.VDP: {-1: [proof]}}, None, b"s")
    return statement(protected(), {ve.RECEIPTS: [receipt, receipt], ve.REGISTERED_MS: registered}, b"\xa0", b"s")


class LeafZero(unittest.TestCase):
    """Spec 3.5: leaf 0 is the genesis entry's, so no frame or certificate is evidence there."""

    def test_an_entry_at_leaf_0(self):
        log = {"ed": bytes(32), "slh": bytes(32), "from": 0, "until": None}

        def receipts_at(index):
            h = {**CHECKPOINT, 4: ve.kid(log["ed"], log["slh"]), ve.TREE_SIZE: 2}
            proof = {ve.VDP: {-1: [cbor2.dumps([2, index, [bytes(32)]])]}}
            u = {ve.RECEIPTS: [statement(protected({**h, 1: alg}, "receipt"), proof, None, b"s") for alg in (ve.ED25519, ve.SLH_DSA)],
                 ve.REGISTERED_MS: 7}
            return statement(protected(), u, b"", b"s")
        for entry in ([1, bytes(32), 7, bytes(16), bytes(16), 1, 0, 1], [2, bytes(32), 7, bytes(16), 3]):
            with self.subTest(kind=entry[0]), mock.patch.object(ve, "verify", return_value=True):
                self.assertEqual(ve.receipts_for(receipts_at(1), lambda *_: entry, [log])[3], 1)
                raises(self, "leaf 0 is the genesis entry's", ve.receipts_for, receipts_at(0), lambda *_: entry, [log])


class OnlyRefused(unittest.TestCase):
    """What cbor2 cannot read or write is refused: none of its errors leaves a parsing function."""

    MALFORMED = {
        "text that is not UTF-8": b"\x61\xff", "false in two bytes": b"\xf8\x14", "a reserved simple value": b"\xfc",
        "a bignum over an integer": b"\xc2\x00", "a break": b"\xff", "a truncated head": b"\x19\x03", "nothing": b"",
        "a truncated string": b"\x5b" + b"\xff" * 8, "a truncated array": b"\x9b" + b"\xff" * 8,
    }

    def parsers(self, x):
        yield ve.canonical, x
        yield ve.payload_map, b"\xa1\x19\x03\xe8" + x, "x", ()
        yield ve.header, x, "frame"
        yield ve.untag, x, 18
        yield ve.open_sign1, statement(x, {}, b"", b""), "frame", bytes(32)
        yield ve.open_sign, cose_sign([[x, {}, b"s"]]), "trust-store", [], ve.ROLE_TRUST, 1
        yield ve.parse_store, cbor2.dumps(cbor2.CBORTag(98, [protected(kind="trust-store"), {}, x, []]))
        yield ve.receipts_for, x, None, []
        yield ve.receipts_for, receipted(proof=x), None, []

    def test_malformed_cbor(self):
        for what, x in self.MALFORMED.items():
            for f, *args in self.parsers(x):
                with self.subTest(what=what, f=f.__name__), self.assertRaises(ve.Refused):
                    f(*args)

    def test_any_error_of_cbor2(self):
        parsers = list(self.parsers(protected()))
        for call, error in (("loads", cbor2.CBORDecodeError), ("loads", cbor2.CBORDecodeEOF), ("dumps", cbor2.CBOREncodeError)):
            with mock.patch.object(ve.cbor2, call, side_effect=error("no")):
                for f, *args in parsers:
                    with self.subTest(call=call, f=f.__name__), self.assertRaises(ve.Refused):
                        f(*args)


class Caps(unittest.TestCase):
    """Spec 3.5: a receipt (and a signed checkpoint) is at most 16 KiB, a statement 303,184 bytes
    and an anchor 64 KiB, as v2_evidence.rs checks the Rust side: at the cap each is read."""

    def test_sizes(self):
        self.assertEqual((ve.MAX_RECEIPT, ve.MAX_STATEMENT, ve.MAX_ANCHOR), (16 * 1024, 303_184, 64 * 1024))

    def test_receipt(self):
        def statement_of(size):
            return statement(protected(), {ve.RECEIPTS: [bytes(size)] * 2, ve.REGISTERED_MS: 1}, b"", b"")
        raises(self, "not deterministic", ve.receipts_for, statement_of(ve.MAX_RECEIPT), None, [])
        raises(self, "receipt over 16 KiB", ve.receipts_for, statement_of(ve.MAX_RECEIPT + 1), None, [])

    def test_statement(self):
        raises(self, "not deterministic", ve.receipts_for, bytes(ve.MAX_STATEMENT), None, [])
        raises(self, "statement over 303,184 bytes", ve.receipts_for, bytes(ve.MAX_STATEMENT + 1), None, [])

    def test_anchor(self):
        raises(self, "not deterministic", ve.open_anchor, bytes(ve.MAX_ANCHOR), None, [])
        raises(self, "anchor over 64 KiB", ve.open_anchor, bytes(ve.MAX_ANCHOR + 1), None, [])

        def anchor_of(size):
            return cbor2.dumps({1: [bytes(size)] * 2, 2: [], 3: [b"a", b"b"]})
        raises(self, "not deterministic", ve.open_anchor, anchor_of(ve.MAX_RECEIPT), None, [])
        raises(self, "checkpoint over 16 KiB", ve.open_anchor, anchor_of(ve.MAX_RECEIPT + 1), None, [])


class Bignums(unittest.TestCase):
    """Spec 1.2: a value under an ignored key is any well-formed and valid CBOR. A bignum holds
    a byte string, without leading zeros (spec 1.1), and its size is not limited."""

    def test_a_negative_bignum_of_16_bytes_whatever_its_magnitude(self):
        for content in (b"\x80" + bytes(15), b"\xff" * 16):
            with self.subTest(content=content):
                m = ve.payload_map(b"\xa1\x19\x03\xe8\xc3\x50" + content, "x", ())
                self.assertEqual(m[1000], -1 - int.from_bytes(content, "big"))
        # At the 17th position too: of 16 bytes, it is an integer, not a level.
        ve.payload_map(nested(16, leaf=b"\xc3\x50" + b"\xff" * 16), "x", ())

    def test_a_bignum_tag_over_anything_but_a_byte_string(self):
        for content in (b"\x00", b"\x60", b"\x80", b"\xa0", b"\xc2\x41\x01"):
            for tag in (b"\xc2", b"\xc3"):
                with self.subTest(tag=tag, content=content):
                    raises(self, "malformed CBOR", ve.payload_map, b"\xa1\x19\x03\xe8" + tag + content, "x", ())

    def test_leading_zeros_are_not_deterministic(self):
        for tag in (2, 3):
            for size in (2, 16, 17, 20):
                with self.subTest(tag=tag, size=size):
                    zero = bytes([0xc0 | tag, 0x40 | size]) + bytes(size)
                    raises(self, "not deterministic", ve.payload_map, nested(1, leaf=zero), "x", ())
            ve.payload_map(nested(1, leaf=bignum(tag, 17)), "x", ())



class IgnoredValues(unittest.TestCase):
    """Spec 1.2 (#114): a value under an ignored key is in CBOR's generic data model, in
    deterministic encoding: no `undefined`, no simple value but false, true and null, tags other
    than 2 and 3 opaque, and a NaN only as `f97e00`. Task 2's `v2_cbor.rs` tests the same values."""

    def test_undefined(self):
        for x in ("f7", "81f7", "a1f700", "c6f7", "d9d9f7f7"):
            with self.subTest(x=x):
                raises(self, "undefined", ve.payload_map, nested(1, leaf=bytes.fromhex(x)), "x", ())

    def test_a_simple_value_other_than_false_true_or_null(self):
        for x in ("e0", "f0", "f3", "f820", "f8ff", "81f0"):
            with self.subTest(x=x):
                raises(self, "simple value", ve.payload_map, nested(1, leaf=bytes.fromhex(x)), "x", ())
        for x in (b"\xf4", b"\xf5", b"\xf6"):
            ve.payload_map(nested(1, leaf=x), "x", ())
        # false in two bytes is not well-formed (RFC 8949 3.3).
        raises(self, "malformed CBOR", ve.payload_map, nested(1, leaf=b"\xf8\x14"), "x", ())

    def test_a_tag_other_than_2_or_3_is_opaque(self):
        # Its content is not checked against the tag, and the tag is kept as read: cbor2 would
        # refuse 0(1), make 1(1) a datetime and drop 55799.
        for x in ("c001", "c16161", "c400", "c101", "d9d9f700", "d81800", "d81c01", "d9010280",
                  "c1c101", "a1c08101f6", "d903e8f97e00"):
            with self.subTest(x=x):
                m = ve.payload_map(nested(1, leaf=bytes.fromhex(x)), "x", (), (1000,))
                self.assertIsInstance(m[1000], (cbor2.CBORTag, dict))
                self.assertEqual(ve.deterministic(m[1000]).hex(), x)
        # What the tag holds is still deterministic: 1(1.0 in four bytes), 0({1: 0, 0: 0}).
        for x in ("c1fa3f800000", "c0a201000000"):
            with self.subTest(x=x):
                raises(self, "deterministic", ve.payload_map, nested(1, leaf=bytes.fromhex(x)), "x", ())

    # Maps whose keys are distinct CBOR items but equal in Python, or that no dict can hold:
    # {1: 0, true: 0}, {0: 0, false: 0}, {1: 0, 1.0: 0}, {0.0: 0, -0.0: 0}, {2^64: 0, 2.0^64: 0},
    # {[1]: 0, [true]: 0}, {{1: 0}: 0, {true: 0}: 0}, {6({}): 0}, {1: 0, true: {0: 0, false: 0}}.
    EQUAL_KEYS = ("a20100f500", "a20000f400", "a20100f93c0000", "a2f9000000f9800000", "a2c24901000000000000000000fa5f80000000",
                  "a281010081f500", "a2a1010000a1f50000", "a1c6a000", "a20100f5a20000f400")

    def test_a_map_whose_keys_python_counts_as_equal(self):
        # v2_cbor.rs: a_map_of_keys_equal_as_numbers_is_accepted
        for x in self.EQUAL_KEYS:
            for wrapped in (x, "81" + x, "c6" + x, "a1" + x + "00"):
                with self.subTest(x=wrapped):
                    self.assertEqual(ve.payload_map(nested(1, leaf=bytes.fromhex(wrapped)), "x", ()).keys(), {1000})

    def test_such_a_map_still_has_its_keys_in_order_and_once_each(self):
        for x in ("a2f5000100", "a201000100", "a2f500f500", "a30100f500f500", "a30100f5000100"):
            with self.subTest(x=x):
                raises(self, "map keys not in deterministic order", ve.payload_map, nested(1, leaf=bytes.fromhex(x)), "x", ())

    def test_such_a_map_never_passes_for_a_map_the_format_reads(self):
        # {1: 5, true: 6} must not read as {1: 6}, as a dict of it would.
        two = b"\xa2\x01\x05\xf5\x06"
        raises(self, "map", ve.payload_map, two, "x", (1,))
        raises(self, "map", ve.fields, ve.payload_map(nested(1, leaf=two), "x", (), (1000,))[1000], "x", (1,))
        # The headers: {…, -65538: 2, true: 0} with a 1, and unprotected ones.
        h = protected()
        raises(self, "map", ve.header, b"\xa6" + h[1:] + b"\xf5\x00", "frame")
        head = b"\xd2\x84" + cbor2.dumps(h)
        raises(self, "unprotected header not empty", ve.open_sign1, head + two + b"\x40\x40", "frame", bytes(32))
        raises(self, "map", ve.receipts_for, head + two + b"\x40\x40", None, [])
        # As the payload of a COSE object, where a byte string belongs.
        raises(self, "wrong key", ve.open_sign1, head + b"\xa0" + two + b"\x40", "frame", bytes(32))
        with mock.patch.object(ve, "verify", return_value=False):
            raises(self, "bad frame signature", ve.open_sign1, b"\xd2\x84" + cbor2.dumps(protected({4: ve.kid(bytes(32))})) + b"\xa0" + two + b"\x40", "frame", bytes(32))

    def test_a_nan_only_as_f97e00(self):
        ve.payload_map(nested(1, leaf=b"\xf9\x7e\x00"), "x", ())
        for x in ("f97e01", "f97fff", "f97c01", "f9fe00", "fa7fc00000", "fa7fc00001",
                  "fb7ff8000000000000", "fb7ff8000000000001", "81f97e01"):
            with self.subTest(x=x):
                raises(self, "not deterministic", ve.payload_map, nested(1, leaf=bytes.fromhex(x)), "x", ())


def longest_consistency_proof():
    """RFC 9162 2.1.4.1's SUBPROOF(2^63 + 1, D[2^64 - 1], true), worked out from the tree's
    shape: the leaf at 2^63, its right siblings of 1, 2, ..., 2^61 leaves, the 2^62 - 1 leaves
    after them, then the first 2^63 leaves. Returns the proof and the roots it joins."""
    proof = [bytes([i]) * 32 for i in range(65)]
    quarter = proof[0]
    for sibling in proof[1:63]:
        quarter = ve.node(quarter, sibling)
    old_root = ve.node(proof[64], proof[0])
    new_root = ve.node(proof[64], ve.node(quarter, proof[63]))
    return proof, old_root, new_root


class Unreadable(list):
    """A proof whose length can be read, and nothing else."""

    def __getitem__(self, i):
        raise AssertionError("a hash was read")

    def __iter__(self):
        raise AssertionError("a hash was read")


class Merkle(unittest.TestCase):
    """RFC 9162 2.1.3 and 2.1.4, as the Rust side's merkle module checks them."""

    def test_a_consistency_proof_may_hold_one_hash_more_than_an_inclusion_proof(self):
        proof, old_root, new_root = longest_consistency_proof()
        self.assertEqual(len(proof), ve.MAX_PATH + 1)
        old, new = (1 << 63) + 1, (1 << 64) - 1
        self.assertTrue(ve.consistent(old, old_root, new, new_root, proof))
        self.assertFalse(ve.consistent(old, old_root, new, new_root, proof + [bytes(32)]))
        # No size lets a proof over 65 hashes past step 6's `sn == 0`, so the result cannot tell
        # the cap from the loop: a proof that fails on any read shows the cap refuses it first.
        unread = Unreadable(proof + [bytes(32)] * 935)
        self.assertFalse(ve.consistent(old, old_root, new, new_root, unread))
        self.assertFalse(ve.consistent(old, old_root, new, new_root, proof + [bytes(32)] * 935))

    def test_an_anchors_consistency_path_holds_up_to_65_hashes(self):
        # As v2_evidence.rs, within the anchor's cap with four tokens of 13 KiB.
        proof, old_root, new_root = longest_consistency_proof()
        log = {"ed": bytes(32), "slh": bytes(32), "from": 0, "until": None}
        size = (1 << 64) - 1

        def anchor_of(path, tokens):
            over = {**CHECKPOINT, 4: ve.kid(log["ed"], log["slh"]), ve.TREE_SIZE: size}
            signed = [statement(protected({**over, 1: alg}, "receipt"), {}, new_root, sig)
                      for alg, sig in ((ve.ED25519, bytes(64)), (ve.SLH_DSA, bytes(7856)))]
            return cbor2.dumps({1: signed, 2: path, 3: tokens})

        cp = ((1 << 63) + 1, 7, old_root)
        with mock.patch.object(ve, "verify", return_value=True):
            opened, tokens = ve.open_anchor(anchor_of(proof, [bytes(13 * 1024)] * 4), cp, [log])
            self.assertEqual((opened, len(tokens)), ((size, 7, new_root), 4))
            raises(self, "proof path is not an array of 0 to 65", ve.open_anchor, anchor_of([*proof, bytes(32)], [b"a", b"b"]), cp, [log])
            raises(self, "not consistent", ve.open_anchor, anchor_of(proof[:64], [b"a", b"b"]), cp, [log])

    def test_an_inclusion_proof_holds_at_most_64_hashes(self):
        leaf, size = hashlib.sha256(b"\x00x").digest(), (1 << 64) - 1
        path = [bytes([3]) * 32] * ve.MAX_PATH
        # Leaf 0's siblings are all to its right: 1, 2, ..., 2^62 leaves, then the last 2^63 - 1.
        folded = leaf
        for p in path:
            folded = ve.node(folded, p)
        self.assertEqual(ve.inclusion_root(leaf, 0, size, path), folded)
        raises(self, "proof path", ve.inclusion_root, leaf, 0, size, path + [bytes([3]) * 32])

    def test_the_empty_tree_has_one_root(self):
        empty, root = hashlib.sha256(b"").digest(), bytes([5]) * 32
        self.assertTrue(ve.consistent(0, empty, 5, root, []))
        self.assertFalse(ve.consistent(0, bytes(32), 5, root, []))
        self.assertFalse(ve.consistent(0, root, 5, root, []))
        self.assertFalse(ve.consistent(0, empty, 5, root, [root]))
        self.assertTrue(ve.consistent(0, empty, 0, empty, []))
        self.assertFalse(ve.consistent(0, bytes(32), 0, bytes(32), []))


T0 = 1_796_000_000_000
CERT_MS, FRAME_MS, CHECKPOINT_MS, DAILY_MS = T0 + 500, T0 + 1_000, T0 + 60_000, T0 + 86_400_000
BOTH = (ve.ED25519, ve.SLH_DSA)
VERIFY = ve.verify


def slh_stand_in(public, message):
    """In place of an SLH-DSA signature, which takes seconds to make in Python: it fits one key and
    one message, which is what these tests need of it. The vectors carry real ones."""
    return hashlib.sha256(b"SLH-DSA stand-in" + public + message).digest()


def verify_stand_in(alg, ed, slh, msg, sig):
    return sig == slh_stand_in(slh, msg) if alg == ve.SLH_DSA else VERIFY(alg, ed, slh, msg, sig)


class Pair:
    """A key's two halves from a fixed seed. A server identity or a device has the first only."""

    def __init__(self, n):
        self.private = Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32)
        self.ed, self.slh = self.private.public_key().public_bytes_raw(), bytes([n + 100]) * 32
        self.kid = ve.kid(self.ed, self.slh)

    def sign(self, alg, *parts):
        tbs = ve.deterministic(list(parts))
        return self.private.sign(tbs) if alg == ve.ED25519 else slh_stand_in(self.slh, tbs)

    def listed(self, roles, window=()):
        return {1: self.ed, 2: self.slh, 3: roles, **dict(window)}


RELEASE, RELEASE_2, LOG, LOG_2, IDENTITY, DEVICE = (Pair(n) for n in (1, 2, 9, 8, 11, 5))


def signed_multi(kind, payload, signers):
    body = cbor2.dumps({2: [ve.FORMAT], 3: ve.CONTENT[kind], ve.FORMAT: 2})
    payload, signatures = ve.deterministic(payload), []
    for pair in sorted(signers, key=lambda p: p.kid):
        for alg in BOTH:
            h = cbor2.dumps({1: alg, 4: pair.kid})
            signatures.append([h, {}, pair.sign(alg, "Signature", body, h, b"", payload)])
    return cbor2.dumps(cbor2.CBORTag(98, [body, {}, payload, signatures]))


def signed_one(kind, payload, pair):
    h, payload = protected({4: ve.kid(pair.ed)}, kind), ve.deterministic(payload)
    return statement(h, {}, payload, pair.sign(ve.ED25519, "Signature1", h, b"", payload))


def signed_store(version, listed, signers):
    payload = {1: version, 2: 0, 3: listed, 4: {1: 1, 2: 1, 3: 1, 4: 1, 5: 1}, 5: 1, 6: [], 7: 2, 9: []}
    return signed_multi("trust-store", payload, signers)


def split(n):
    return 1 << (n - 1).bit_length() - 1


def tree_root(leaves):
    """RFC 9162 2.1.1, over leaf hashes."""
    if len(leaves) == 1:
        return leaves[0]
    k = split(len(leaves))
    return ve.node(tree_root(leaves[:k]), tree_root(leaves[k:]))


def tree_path(index, leaves):
    """RFC 9162 2.1.3.1."""
    if len(leaves) == 1:
        return []
    k = split(len(leaves))
    if index < k:
        return [*tree_path(index, leaves[:k]), tree_root(leaves[k:])]
    return [*tree_path(index - k, leaves[k:]), tree_root(leaves[:k])]


def tree_growth(first, leaves, whole=True):
    """RFC 9162 2.1.4.1: the consistency proof from the first `first` leaves."""
    if first == len(leaves):
        return [] if whole else [tree_root(leaves)]
    k = split(len(leaves))
    if first <= k:
        return [*tree_growth(first, leaves[:k], whole), tree_root(leaves[k:])]
    return [*tree_growth(first - k, leaves[k:], False), tree_root(leaves[:k])]


class Bundle:
    """What a verifier is given, made and signed here: one release key, one log key, an identity,
    a device, and a frame at leaf 2 of a log of three. The keywords change it before anything is
    signed, so that all else about it holds; `files` is what the verifier reads."""

    def __init__(self, identity=(), cert=(), frame_fields=(), cert_ms=CERT_MS, frame_ms=FRAME_MS, listed=None, log="gcf"):
        self.cert_ms, self.frame_ms = cert_ms, frame_ms
        cert = {1: DEVICE.ed, 2: bytes([7]) * 16, 3: "signalk-wasm", 4: 3, **dict(cert)}
        f = {1: bytes([7]) * 16, 2: bytes([2]) * 16, 3: 1, **chained((1, ONE), first=100), **dict(frame_fields)}
        self.cert, self.frame = signed_one("device-cert", cert, IDENTITY), signed_one("frame", f, DEVICE)
        entries = {
            "g": [0, bytes(32), T0],
            "c": [2, hashlib.sha256(self.cert).digest(), cert_ms, cert[2], cert[4]],
            "f": [1, hashlib.sha256(self.frame).digest(), frame_ms, *(f[k] for k in range(1, 6))],
        }
        self.leaves = [hashlib.sha256(b"\x00" + ve.deterministic(entries[e])).digest() for e in log]
        self.cert_at, self.frame_at = log.index("c"), log.index("f")
        store = signed_store(1, listed or [RELEASE.listed(31), LOG.listed(32)], [RELEASE])
        self.pin = hashlib.sha256(store).hexdigest()
        self.files = {
            "trust-store.cose": store,
            "identity-cert.cose": signed_multi("identity-cert", {1: IDENTITY.ed, 2: ["gateway.example"], 3: 2, 4: [], **dict(identity)}, [RELEASE]),
        }
        self.receipt_cert(self.both(self.cert_at))
        self.receipt_frame(self.both(self.frame_at))

    def receipt_cert(self, receipts, more=()):
        self.files["device-cert.evidence.cose"] = self.receipted(self.cert, self.cert_ms, receipts, more)

    def receipt_frame(self, receipts, more=()):
        self.files["evidence.cose"] = self.receipted(self.frame, self.frame_ms, receipts, more)

    @staticmethod
    def receipted(signed, ms, receipts, more):
        p, _, payload, sig = statement_parts(signed)
        return statement(p, {ve.RECEIPTS: receipts, **dict(more), ve.REGISTERED_MS: ms}, payload, sig)

    def checkpoint(self, alg, size=None, ms=CHECKPOINT_MS, pair=LOG, over=(), root=None):
        """A checkpoint's protected header, root and signature by one half of `pair`."""
        size = size or len(self.leaves)
        root = root or tree_root(self.leaves[:size])
        h = protected({**CHECKPOINT, ve.TREE_SIZE: size, ve.CHECKPOINT_MS: ms, 1: alg, 4: pair.kid, **dict(over)}, "receipt")
        return h, root, pair.sign(alg, "Signature1", h, b"", root)

    def receipt(self, alg, index, proof=None, proofs=lambda p: {-1: [p]}, attached=False, more=(), **cp):
        h, root, sig = self.checkpoint(alg, **cp)
        size = cp.get("size") or len(self.leaves)
        proof = proof or [size, index, tree_path(index, self.leaves[:size])]
        return statement(h, {ve.VDP: proofs(cbor2.dumps(proof)), **dict(more)}, root if attached else None, sig)

    def both(self, index, **kw):
        return [self.receipt(alg, index, **kw) for alg in BOTH]

    def signed_checkpoint(self, alg, header=(), **cp):
        h, root, sig = self.checkpoint(alg, **cp)
        return statement(h, dict(header), root, sig)

    def anchor(self, checkpoints, path=(), tokens=(b"token a", b"token b")):
        self.files["anchor.cbor"] = cbor2.dumps({1: list(checkpoints), 2: list(path), 3: list(tokens)})


class Evidence(unittest.TestCase):
    """Spec 7's refusals of receipts, anchors and what they join, each through `main` with all else
    in order, as v2_evidence.rs checks the Rust side."""

    def verify(self, b):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(ve, "verify", verify_stand_in), \
             contextlib.redirect_stdout(io.StringIO()) as out:
            for name, data in b.files.items():
                (Path(d) / name).write_bytes(data)
            ve.main(Path(d), b.pin)
        return out.getvalue()

    def opens(self, b):
        self.assertTrue(self.verify(b).endswith("OK\n"))

    def refused(self, why, b):
        raises(self, why, self.verify, b)

    def receipts_refused(self, why, make):
        """`make(bundle, leaf index)` gives receipts refused on the frame and on the certificate."""
        for what in ("frame", "cert"):
            with self.subTest(on=what):
                b = Bundle()
                getattr(b, f"receipt_{what}")(make(b, getattr(b, f"{what}_at")))
                self.refused(why, b)

    def test_evidence_verifies(self):
        out = self.verify(Bundle())
        self.assertIn(f"registered   {ve.utc(FRAME_MS)}, leaf 2 of 3; checkpoint {ve.utc(CHECKPOINT_MS)}; "
                      f"device certificate {ve.utc(CERT_MS)}\n", out)

    def test_exactly_two_receipts(self):
        for algs in ((), BOTH[:1], BOTH[1:], (*BOTH, ve.ED25519)):
            with self.subTest(algs=algs):
                self.receipts_refused("receipts is not an array of 2 to 2", lambda b, i: [b.receipt(a, i) for a in algs])

    def test_receipts_are_ed25519_then_slh_dsa_of_one_log_key(self):
        why = "receipts are not Ed25519 then SLH-DSA of one log key"
        for algs in (BOTH[::-1], (ve.ED25519,) * 2, (ve.SLH_DSA,) * 2):
            with self.subTest(algs=algs):
                self.receipts_refused(why, lambda b, i: [b.receipt(a, i) for a in algs])
        # Two log keys, both listed: either's pair is evidence, a half of each is not.
        listed = [RELEASE.listed(31), LOG.listed(32), LOG_2.listed(32)]
        for first, second, stands in ((LOG_2, LOG_2, True), (LOG, LOG_2, False), (LOG_2, LOG, False)):
            b = Bundle(listed=listed)
            b.receipt_frame([b.receipt(ve.ED25519, 2, pair=first), b.receipt(ve.SLH_DSA, 2, pair=second)])
            with self.subTest(first=first.ed[:2], second=second.ed[:2]):
                self.opens(b) if stands else self.refused(why, b)

    def test_both_receipts_are_of_one_checkpoint_and_one_leaf(self):
        # The second half's checkpoint is a millisecond later, or one leaf smaller.
        self.receipts_refused("receipts disagree", lambda b, i: [b.receipt(ve.ED25519, i), b.receipt(ve.SLH_DSA, i, ms=CHECKPOINT_MS + 1)])
        b = Bundle(log="gcff")
        b.receipt_frame([b.receipt(ve.ED25519, 2), b.receipt(ve.SLH_DSA, 2, size=3)])
        self.refused("receipts disagree", b)
        # One entry logged twice: each half proves it, at another leaf.
        b.receipt_frame([b.receipt(ve.ED25519, 2), b.receipt(ve.SLH_DSA, 3)])
        self.refused("receipts disagree", b)
        b.receipt_frame(b.both(3))
        self.opens(b)

    def test_a_checkpoint_is_signed_by_a_listed_log_key(self):
        # One the store does not list, and a listed key without the log role.
        for pair in (LOG_2, RELEASE):
            with self.subTest(pair=pair.ed[:2]):
                self.receipts_refused("not signed by a listed log key", lambda b, i: b.both(i, pair=pair))
                b = Bundle()
                b.anchor([b.signed_checkpoint(a, pair=pair) for a in BOTH])
                self.refused("not signed by a listed log key", b)

    def test_a_checkpoint_within_its_log_keys_window(self):
        for window, stands in (({4: CHECKPOINT_MS, 5: CHECKPOINT_MS}, True), ({5: CHECKPOINT_MS - 1}, False), ({4: CHECKPOINT_MS + 1}, False)):
            with self.subTest(window=window):
                b = Bundle(listed=[RELEASE.listed(31), LOG.listed(32, window)])
                self.opens(b) if stands else self.refused("log key outside its window", b)

    def test_receipts_of_another_frame_or_another_time(self):
        # The leaf hashed is then not the one the checkpoint's root is over.
        b = Bundle()
        b.frame = signed_one("frame", {1: bytes([7]) * 16, 2: bytes([2]) * 16, 3: 1, **chained((1, ONE), first=101)}, DEVICE)
        b.receipt_frame(b.both(2))
        self.refused("bad checkpoint signature", b)
        for what in ("frame", "cert"):
            with self.subTest(later=what):
                b = Bundle()
                setattr(b, f"{what}_ms", getattr(b, f"{what}_ms") + 1)
                getattr(b, f"receipt_{what}")(b.both(getattr(b, f"{what}_at")))
                self.refused("bad checkpoint signature", b)

    def test_an_inclusion_proof_reaches_the_signed_root(self):
        def changed(change):
            def make(b, i):
                path = tree_path(i, b.leaves)
                return b.both(i, proof=change(3, i, path))
            return make
        for name, change, why in (
            ("another hash", lambda n, i, path: [n, i, [bytes(32), *path[1:]]], "bad checkpoint signature"),
            ("a hash more", lambda n, i, path: [n, i, [*path, bytes(32)]], "inclusion path too long"),
            ("no hash", lambda n, i, path: [n, i, []], "proof path is not an array of 1 to 64"),
            ("the leaf at the size", lambda n, i, path: [n, n, path], "leaf index not below tree size"),
            ("a leaf past the size", lambda n, i, path: [n, n + 1, path], "leaf index not below tree size"),
        ):
            with self.subTest(name):
                self.receipts_refused(why, changed(change))
        b = Bundle()
        b.receipt_cert(b.both(1, proof=[3, 1, tree_path(1, b.leaves)[:1]]))
        self.refused("inclusion path too short", b)

    def test_a_proofs_tree_size_is_its_checkpoints(self):
        # Leaf 4 of 5 takes one hash, on the left, as leaf 2 of 3 does: the root is reached.
        b = Bundle()
        b.receipt_frame(b.both(2, proof=[5, 4, tree_path(2, b.leaves)]))
        self.refused("proof size differs from the checkpoint", b)

    def test_a_receipts_shape(self):
        self.receipts_refused("receipt payload not detached", lambda b, i: b.both(i, attached=True))
        self.receipts_refused("receipt header", lambda b, i: b.both(i, more={1000: 0}))
        # Its proofs are one inclusion proof, and no consistency proof (-2) beside it.
        self.receipts_refused("receipt proofs", lambda b, i: b.both(i, proofs=lambda p: {-1: [p], -2: [p]}))
        for n in (0, 2):
            with self.subTest(proofs=n):
                self.receipts_refused("inclusion proofs is not an array of 1 to 1", lambda b, i: b.both(i, proofs=lambda p: {-1: [p] * n}))
        for what in ("frame", "cert"):
            with self.subTest(on=what):
                b = Bundle()
                getattr(b, f"receipt_{what}")(b.both(getattr(b, f"{what}_at")), more={1000: 0})
                self.refused("statement header incomplete", b)

    def test_a_checkpoints_header(self):
        """Its labels and no other, `crit` naming the format, the size and the time in order."""
        f, size, ms = CHECKPOINT[2]
        for over, why in (
            ({2: [f, f, size, ms]}, "critical labels repeated or not in deterministic order"),
            ({2: [size, f, ms]}, "critical labels repeated or not in deterministic order"),
            ({2: [f, size]}, "unexpected critical labels"),
            ({-65600: None}, "receipt header holds a label its kind does not list"),
            ({ve.VDS: 2}, "not RFC9162_SHA256"),
            ({2: [f, size, ms, -65600], ve.FORMAT: 3}, "unsupported format 3"),
        ):
            with self.subTest(over=over):
                self.receipts_refused(why, lambda b, i: b.both(i, over=over))
                b = Bundle()
                b.anchor([b.signed_checkpoint(a, over=over) for a in BOTH])
                self.refused(why, b)

    def test_a_registration_after_its_checkpoint(self):
        self.opens(Bundle(frame_ms=CHECKPOINT_MS))
        self.refused("registered after its checkpoint", Bundle(frame_ms=CHECKPOINT_MS + 1))
        self.refused("registered after its checkpoint", Bundle(cert_ms=CHECKPOINT_MS + 1, frame_ms=CHECKPOINT_MS))

    def test_the_device_certificate_is_logged_before_the_frame(self):
        why = "device certificate not logged before the frame"
        # Under another checkpoint: a smaller one, and one that differs in its time alone.
        for cp in ({"size": 2}, {"ms": CHECKPOINT_MS + 1}):
            with self.subTest(cp=cp):
                b = Bundle()
                b.receipt_cert(b.both(1, **cp))
                self.refused(why, b)
        # Registered later than the frame, though logged before it.
        self.opens(Bundle(cert_ms=FRAME_MS))
        self.refused(why, Bundle(cert_ms=FRAME_MS + 1))
        # Logged after the frame, though its registration says before.
        self.refused(why, Bundle(log="gfc"))

    def test_the_frame_is_the_certificates_device_and_hardware_in_scope(self):
        self.refused("frame from another device", Bundle(frame_fields={1: bytes([8]) * 16}))
        self.opens(Bundle(identity={4: ["pi-linux-arm64", "signalk-wasm"]}))
        self.refused("device hardware outside the identity's scope", Bundle(identity={4: ["pi-linux-arm64"]}))

    def test_a_device_certificates_fields(self):
        self.opens(Bundle(cert={3: "a" * 64}))
        for field, value, why in (
            *((1, bytes(n), "device key is not a 32 byte string") for n in (31, 33)),
            *((2, bytes(n), "device id is not a 16 byte string") for n in (15, 17)),
            *((3, h, "hardware id is not a text string of 1 to 64 bytes") for h in ("", "a" * 65, "é" * 33)),
        ):
            with self.subTest(field=field, value=value):
                self.refused(why, Bundle(cert={field: value}))

    def test_a_certificates_size(self):
        # At its cap a certificate is refused for what it holds, one byte over for its size.
        spare = ve.MAX_DEVICE_CERT - len(Bundle(cert={3: "a" * 256}).cert) + 256
        for size, why in ((spare, "hardware id is not a text string"), (spare + 1, "device certificate over 1 KiB")):
            with self.subTest(size=size):
                b = Bundle(cert={3: "a" * size})
                self.assertEqual(len(b.cert), ve.MAX_DEVICE_CERT + size - spare)
                self.refused(why, b)
        b = Bundle()
        signed = b.files["identity-cert.cose"]
        for size, why in ((ve.MAX_IDENTITY_CERT, "not deterministic CBOR"), (ve.MAX_IDENTITY_CERT + 1, "identity certificate over 32 KiB")):
            with self.subTest(size=size):
                b.files["identity-cert.cose"] = signed + bytes(size - len(signed))
                self.refused(why, b)

    def grown(self):
        """Evidence at three leaves, and the log a day later, at four."""
        b, later = Bundle(), Bundle()
        later.leaves.append(hashlib.sha256(b"\x00later").digest())
        return b, later

    def test_an_anchor_is_a_later_checkpoint_consistent_with_the_evidence(self):
        why = "anchor not consistent with the evidence"
        b, later = self.grown()
        daily = [later.signed_checkpoint(a, ms=DAILY_MS) for a in BOTH]
        b.anchor(daily, tree_growth(3, later.leaves))
        self.assertIn(f"anchor       checkpoint 4 at {ve.utc(DAILY_MS)}", self.verify(b))
        b.anchor(daily, [bytes(32), *tree_growth(3, later.leaves)[1:]])
        self.refused(why, b)
        # Another history, whose own proof is sound.
        later.leaves[0] = bytes(32)
        b.anchor([later.signed_checkpoint(a, ms=DAILY_MS) for a in BOTH], tree_growth(3, later.leaves))
        self.refused(why, b)
        # Of fewer leaves than the evidence's.
        b.anchor([b.signed_checkpoint(a, size=2, ms=DAILY_MS) for a in BOTH])
        self.refused(why, b)
        # The evidence's own tree: consistent, so only its time can refuse it.
        b.anchor([b.signed_checkpoint(a) for a in BOTH])
        self.opens(b)
        b.anchor([b.signed_checkpoint(a, ms=CHECKPOINT_MS - 1) for a in BOTH])
        self.refused(why, b)

    def test_an_anchor_is_both_halves_of_one_log_key_in_order(self):
        b = Bundle()
        ed, slh = (b.signed_checkpoint(a) for a in BOTH)
        for checkpoints in ([], [ed], [ed, slh, ed]):
            with self.subTest(count=len(checkpoints)):
                b.anchor(checkpoints)
                self.refused("anchor checkpoints is not an array of 2 to 2", b)
        b = Bundle(listed=[RELEASE.listed(31), LOG.listed(32), LOG_2.listed(32)])
        for name, checkpoints in (
            ("the other order", [slh, ed]),
            ("one half twice", [ed, ed]),
            ("two log keys", [ed, b.signed_checkpoint(ve.SLH_DSA, pair=LOG_2)]),
            ("two checkpoints", [ed, b.signed_checkpoint(ve.SLH_DSA, ms=CHECKPOINT_MS + 1)]),
        ):
            with self.subTest(name):
                b.anchor(checkpoints)
                self.refused("anchor halves disagree", b)
        b.anchor([ed, slh])
        self.opens(b)

    def test_an_anchor_checkpoints_shape(self):
        b = Bundle()
        b.anchor([b.signed_checkpoint(a, header={1000: 0}) for a in BOTH])
        self.refused("anchor checkpoint header not empty", b)
        detached = []
        for a in BOTH:
            h, _, sig = b.checkpoint(a)
            detached.append(statement(h, {}, None, sig))
        b.anchor(detached)
        self.refused("checkpoint root is not a 32 byte string", b)
        b.anchor([b.signed_checkpoint(a, root=bytes(31)) for a in BOTH])
        self.refused("checkpoint root is not a 32 byte string", b)

    def test_an_anchor_holds_two_to_four_tokens(self):
        b = Bundle()
        checkpoints = [b.signed_checkpoint(a) for a in BOTH]
        for n in range(6):
            with self.subTest(tokens=n):
                b.anchor(checkpoints, tokens=[b"token"] * n)
                self.opens(b) if 2 <= n <= 4 else self.refused("time-stamp tokens is not an array of 2 to 4", b)
        b.anchor(checkpoints, tokens=[b"token", "token"])
        self.refused("time-stamp token is not a", b)

    def test_a_successor_store_is_signed_to_the_old_threshold_and_its_own(self):
        why = "trust-store: threshold not met"
        listed = [RELEASE_2.listed(31), LOG.listed(32)]
        for name, signers, stands in (
            ("both", [RELEASE, RELEASE_2], True),
            ("its own key alone", [RELEASE_2], False),
            ("the old key alone", [RELEASE], False),
        ):
            with self.subTest(name):
                b = Bundle()
                b.files["trust-store.1.cose"] = signed_store(2, listed, signers)
                b.files["identity-cert.cose"] = signed_multi(
                    "identity-cert", {1: IDENTITY.ed, 2: ["gateway.example"], 3: 2, 4: []}, [RELEASE_2])
                if stands:
                    self.assertIn("trust store  version 2\n", self.verify(b))
                else:
                    self.refused(why, b)


if __name__ == "__main__":
    unittest.main()
