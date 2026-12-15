"""Tests for tools/verify_evidence.py: the committed vectors pass, and changed evidence is refused
with REFUSED, never a traceback.

    uv run -q --with cbor2==6.3.0 --with cryptography==51.0.1 --with slh-dsa==0.2.5 \
        --with zstandard==0.25.0 python -I -m unittest discover -s tools
"""
import importlib.util
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import cbor2
import zstandard

TOOLS = Path(__file__).resolve().parent
VECTORS = TOOLS.parent / "crates" / "sl-proto" / "vectors"
PIN = (VECTORS / "trust-store.pin").read_text().strip()

spec = importlib.util.spec_from_file_location("verify_evidence", TOOLS / "verify_evidence.py")
ve = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ve)


def run(d, pin=PIN):
    out = subprocess.run(
        [sys.executable, "-I", str(TOOLS / "verify_evidence.py"), str(d), pin],
        capture_output=True, text=True, check=False,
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

    def test_changed_byte(self):
        p = self.d / "evidence.cose"
        b = bytearray(p.read_bytes())
        b[-70] ^= 1
        p.write_bytes(b)
        self.refused("bad frame signature")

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
        self.refused("bool not allowed")

    def test_garbage_store_successor(self):
        (self.d / "trust-store.1.cose").write_bytes(b"\xd8\x62\x84\x40\xa0\x40\x80")
        self.refused()

    def test_no_traceback_on_any_one_bit_flip_of_a_receipt(self):
        data = (self.d / "device-cert.evidence.cose").read_bytes()
        for i in range(0, len(data), max(1, len(data) // 40)):
            b = bytearray(data)
            b[i] ^= 0x80
            (self.d / "device-cert.evidence.cose").write_bytes(b)
            with self.subTest(byte=i):
                self.refused()


class Cbor(unittest.TestCase):
    def refuses(self, data):
        with self.assertRaises(ve.Refused):
            ve.canonical(data)

    def test_float_and_bool_refused(self):
        self.refuses(cbor2.dumps({1.5: 1}))
        self.refuses(cbor2.dumps({1: 2.0}))
        self.refuses(cbor2.dumps(True))

    def test_bytewise_key_order_inside_a_tag(self):
        # -1 (0x20) before 394 (0x19 01 8a) is RFC 7049 length-first order, not RFC 8949's.
        data = bytes.fromhex("d2") + bytes.fromhex("a2") + b"\x20\x01" + b"\x19\x01\x8a\x02"
        self.refuses(data)
        self.assertEqual(ve.canonical(bytes.fromhex("d2a219018a022001")).tag, 18)

    def test_bignum_refused(self):
        self.refuses(cbor2.dumps(1 << 70))


def frame(blocks, compression=0, first=0, end=0, chain=bytes(32), after=bytes(32)):
    return {4: first, 5: end, 6: chain, 7: after, 8: compression, 10: blocks}


class Chain(unittest.TestCase):
    def test_no_blocks(self):
        with self.assertRaises(ve.Refused):
            ve.check_chain(frame(b""))

    def test_zstd_trailing_data(self):
        z = zstandard.ZstdCompressor().compress(b"\x01\x01x")
        with self.assertRaises(zstandard.ZstdError):
            ve.check_chain(frame(z + b"\x00", compression=1))

    def test_count_over_u32(self):
        blocks = bytes([0x80, 0x80, 0x80, 0x80, 0x10, 0x01]) + b"x"  # count 2^32
        with self.assertRaises(ve.Refused):
            ve.check_chain(frame(blocks))

    def test_one_block(self):
        block = ve.sha(b"serenlink/v2/block\0", b"x")
        after = ve.sha(b"serenlink/v2/chain\0", bytes(32), (7).to_bytes(8, "little"), (3).to_bytes(4, "little"), block)
        ve.check_chain(frame(b"\x03\x01x", first=7, end=10, after=after))


def store(keys, thresholds=(1, 1, 1, 1, 1), extra=None):
    payload = {1: 1, 2: 0, 3: keys, 4: {i + 1: t for i, t in enumerate(thresholds)}, 5: 0, 6: [], 7: 2, 9: []}
    payload.update(extra or {})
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

    def test_seven_keys(self):
        self.refuses(store([key(n) for n in range(1, 8)]), "release keys")

    def test_over_cap(self):
        self.refuses(store([key(1)], extra={1000: bytes(33 * 1024)}), "32 KiB")

    def test_window_backwards(self):
        k = key(2, 32)
        k[4], k[5] = 10, 5
        self.refuses(store([key(1), k]), "window")


if __name__ == "__main__":
    unittest.main()
