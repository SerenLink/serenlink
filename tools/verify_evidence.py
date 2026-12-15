#!/usr/bin/env python3
"""Verify SerenLink v2 evidence without SerenLink's code (spec 3.5, ADR 0014).

    uv run --with cbor2==6.3.0 --with cryptography==51.0.1 --with slh-dsa==0.2.5 \
        --with zstandard==0.25.0 python -I tools/verify_evidence.py DIR PIN

DIR holds trust-store.cose (the pinned root; later stores as trust-store.1.cose, .2, ...),
identity-cert.cose, device-cert.evidence.cose, evidence.cose and, if anchored, anchor.cbor.
PIN is the SHA-256 (hex) of trust-store.cose, obtained from SerenLink out of band: never
from the evidence itself.

Written from the spec, not the Rust. Known difference: Ed25519 here is `cryptography`'s
verify, which is not the strict verification the Rust side uses, so it can accept a few
signatures Rust refuses, never the reverse. RFC 3161 tokens are listed, not verified.
"""
import hashlib
import sys
from pathlib import Path

import cbor2
import slhdsa
import zstandard
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ED25519, SLH_DSA = -19, -65537
FORMAT, TREE_SIZE, CHECKPOINT_MS, REGISTERED_MS = -65538, -65539, -65540, -65541
RECEIPTS, VDS, VDP = 394, 395, 396
ROLE_TRUST, ROLE_IDENTITY, ROLE_LOG = 1, 16, 32
MAX_PATH = 64
CONTENT = {
    k: f"application/x.serenlink.{k}+cbor"
    for k in ("trust-store", "identity-cert", "device-cert", "frame", "receipt")
}


class Refused(Exception):
    pass


def need(ok, why):
    if not ok:
        raise Refused(why)


def kid(*parts):
    return hashlib.sha256(b"".join(parts)).digest()[:16]


def verify(alg, ed, slh, msg, sig):
    if alg == ED25519:
        try:
            Ed25519PublicKey.from_public_bytes(ed).verify(sig, msg)
            return True
        except InvalidSignature:
            return False
    if alg == SLH_DSA:
        return slhdsa.PublicKey.from_digest(slh, slhdsa.sha2_128s).verify_pure(msg, sig, b"")
    raise Refused(f"unknown algorithm {alg}")


def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")


def deterministic(item):
    """The RFC 8949 §4.2.1 encoding of a decoded item. cbor2's canonical mode sorts map keys
    length-first (RFC 7049), so maps are written in the order read, their keys checked bytewise."""
    if isinstance(item, dict):
        keys = [deterministic(k) for k in item]
        need(all(a < b for a, b in zip(keys, keys[1:])), "map keys not in deterministic order")
        return head(5, len(item)) + b"".join(k + deterministic(v) for k, v in zip(keys, item.values()))
    if isinstance(item, (list, tuple)):
        return head(4, len(item)) + b"".join(deterministic(i) for i in item)
    if isinstance(item, cbor2.CBORTag):
        return head(6, item.tag) + deterministic(item.value)
    return cbor2.dumps(item, canonical=True)


def canonical(data):
    """Decode, refusing anything that is not deterministic CBOR (sorted keys included)."""
    item = cbor2.loads(data)
    need(deterministic(item) == data, "not deterministic CBOR")
    return item


def untag(data, tag):
    item = canonical(data)
    need(isinstance(item, cbor2.CBORTag) and item.tag == tag, f"not COSE tag {tag}")
    return item.value


def header(protected, kind, extra_crit=()):
    h = canonical(protected)
    need(h.get(3) == CONTENT[kind], f"content type is not {kind}")
    need(set(h.get(2, [])) == {FORMAT, *extra_crit}, "unexpected critical labels")
    need(h.get(FORMAT) == 2, "format is not 2")
    return h


def payload_map(raw, known):
    m = canonical(raw)
    need(isinstance(m, dict), "payload is not a map")
    need(all(k in known or k >= 1000 for k in m), "unknown critical payload key")
    return m


def open_sign(data, kind, keys, role, threshold):
    protected, unprotected, payload, signatures = untag(data, 98)
    need(unprotected == {}, "unprotected header not empty")
    header(protected, kind)
    halves = {}
    for sp, su, sig in signatures:
        need(su == {}, "signer's unprotected header not empty")
        h = canonical(sp)
        need(2 not in h, "critical label in a signer's header")
        key = next((k for k in keys if kid(k["ed"], k["slh"]) == h.get(4)), None)
        if key is None:
            continue
        tbs = cbor2.dumps(["Signature", protected, sp, b"", payload])
        need(verify(h[1], key["ed"], key["slh"], tbs, sig), f"bad {kind} signature")
        if key["roles"] & role == role:
            halves.setdefault(h[4], set()).add(h[1])
    met = sum(1 for algs in halves.values() if algs == {ED25519, SLH_DSA})
    need(met >= threshold, f"{kind}: threshold not met")
    return payload


def open_sign1(data, kind, public):
    protected, unprotected, payload, sig = untag(data, 18)
    need(unprotected == {}, "unprotected header not empty")
    h = header(protected, kind)
    need(h.get(1) == ED25519 and h.get(4) == kid(public), f"{kind}: wrong key")
    tbs = cbor2.dumps(["Signature1", protected, b"", payload])
    need(verify(ED25519, public, None, tbs, sig), f"bad {kind} signature")
    return payload


def parse_store(signed):
    s = payload_map(untag(signed, 98)[2], range(1, 10))
    keys = [
        {"ed": k[1], "slh": k[2], "roles": k[3], "from": k.get(4, 0), "until": k.get(5)}
        for k in s[3]
    ]
    return s, keys


def open_store(signed, keys, threshold):
    open_sign(signed, "trust-store", keys, ROLE_TRUST, threshold)
    return parse_store(signed)


def pinned_store(d, pin):
    first = (d / "trust-store.cose").read_bytes()
    need(hashlib.sha256(first).hexdigest() == pin.lower(), "trust store does not match the pin")
    store, keys = parse_store(first)
    open_store(first, keys, store[4][1])
    n = 1
    while (d / f"trust-store.{n}.cose").exists():
        nxt = (d / f"trust-store.{n}.cose").read_bytes()
        new_store, new_keys = parse_store(nxt)
        open_sign(nxt, "trust-store", keys, ROLE_TRUST, store[4][1])  # the old threshold
        open_sign(nxt, "trust-store", new_keys, ROLE_TRUST, new_store[4][1])  # and its own
        need(new_store[1] > store[1], "successor store is not newer")
        store, keys = new_store, new_keys
        n += 1
    return store, keys


def node(a, b):
    return hashlib.sha256(b"\x01" + a + b).digest()


def inclusion_root(leaf, index, size, path):
    """RFC 9162 2.1.3.2, steps 1 to 5."""
    need(index < size, "leaf index not below tree size")
    need(1 <= len(path) <= MAX_PATH, "inclusion path length")
    fn, sn, r = index, size - 1, leaf
    for p in path:
        need(sn != 0, "inclusion path too long")
        if fn & 1 or fn == sn:
            r = node(p, r)
            while not fn & 1 and fn != 0:
                fn, sn = fn >> 1, sn >> 1
        else:
            r = node(r, p)
        fn, sn = fn >> 1, sn >> 1
    need(sn == 0, "inclusion path too short")
    return r


def consistent(first, first_hash, second, second_hash, path):
    """RFC 9162 2.1.4.2."""
    if first == second:
        return not path and first_hash == second_hash
    if first == 0 or first > second or not path or len(path) > MAX_PATH:
        return False
    if first & (first - 1) == 0:
        path = [first_hash] + list(path)
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn, sn = fn >> 1, sn >> 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = node(c, fr), node(c, sr)
            while not fn & 1 and fn != 0:
                fn, sn = fn >> 1, sn >> 1
        else:
            sr = node(sr, c)
        fn, sn = fn >> 1, sn >> 1
    return fr == first_hash and sr == second_hash and sn == 0


def varint(buf, pos):
    value = shift = 0
    start = pos
    while True:
        b = buf[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        if not b & 0x80:
            break
        shift += 7
    need(pos - start == max(1, (value.bit_length() + 6) // 7), "overlong varint")
    return value, pos


def sha(prefix, *parts):
    return hashlib.sha256(prefix + b"".join(parts)).digest()


def check_chain(frame):
    need(frame[8] in (0, 1), "unknown compression")
    blocks = frame[10] if frame[8] == 0 else zstandard.ZstdDecompressor().decompress(frame[10], max_output_size=256 * 1024)
    pos, seq, chain = 0, frame[4], frame[6]
    while pos < len(blocks):
        count, pos = varint(blocks, pos)
        length, pos = varint(blocks, pos)
        need(count > 0 and pos + length <= len(blocks), "bad block framing")
        block = sha(b"serenlink/v2/block\0", blocks[pos:pos + length])
        pos += length
        chain = sha(b"serenlink/v2/chain\0", chain, seq.to_bytes(8, "little"), count.to_bytes(4, "little"), block)
        seq += count
    need(seq == frame[5], "end sequence does not match the blocks")
    need(chain == frame[7], "chain hash does not match the blocks")


def open_checkpoint_sig(protected, sig, root, log_keys):
    h = header(protected, "receipt", (TREE_SIZE, CHECKPOINT_MS))
    need(h.get(VDS) == 1, "not RFC9162_SHA256")
    key = next((k for k in log_keys if kid(k["ed"], k["slh"]) == h[4]), None)
    need(key is not None, "not signed by a listed log key")
    need(verify(h[1], key["ed"], key["slh"], cbor2.dumps(["Signature1", protected, b"", root]), sig), "bad checkpoint signature")
    need(key["from"] <= h[CHECKPOINT_MS] and (key["until"] is None or h[CHECKPOINT_MS] <= key["until"]), "log key outside its window")
    return h[4], h[1], (h[TREE_SIZE], h[CHECKPOINT_MS], root)


def receipts_for(statement, entry, log_keys):
    """Receipts in a transparent statement: exactly both halves of one log key, Ed25519 first, one checkpoint."""
    protected, unprotected, payload, sig = untag(statement, 18)
    need(set(unprotected) == {RECEIPTS, REGISTERED_MS}, "statement header incomplete")
    signed = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, sig]))
    need(len(unprotected[RECEIPTS]) == 2, "evidence needs exactly two receipts")
    halves, seen = [], set()
    for receipt in unprotected[RECEIPTS]:
        rp, ru, rpayload, rsig = untag(receipt, 18)
        need(rpayload is None, "receipt payload not detached")
        need(set(ru) == {VDP} and set(ru[VDP]) == {-1} and len(ru[VDP][-1]) == 1, "receipt proofs")
        proof = ru[VDP][-1][0]
        size, index, path = canonical(proof)
        leaf = hashlib.sha256(b"\x00" + cbor2.dumps(entry(signed, unprotected[REGISTERED_MS]))).digest()
        root = inclusion_root(leaf, index, size, path)
        k, alg, cp = open_checkpoint_sig(rp, rsig, root, log_keys)
        need(cp[0] == size, "proof size differs from the checkpoint")
        halves.append((k, alg))
        seen.add((cp, index))
    need(len(seen) == 1, "receipts disagree")
    need(halves[0][0] == halves[1][0] and [a for _, a in halves] == [ED25519, SLH_DSA], "receipts are not Ed25519 then SLH-DSA of one log key")
    (cp, index), registered = seen.pop(), unprotected[REGISTERED_MS]
    need(registered <= cp[1], "registered after its checkpoint")
    return signed, registered, cp, index


def main(d, pin):
    read = lambda n: (d / n).read_bytes()  # noqa: E731
    store, keys = pinned_store(d, pin)
    log_keys = [k for k in keys if k["roles"] == ROLE_LOG]

    identity = payload_map(open_sign(read("identity-cert.cose"), "identity-cert", keys, ROLE_IDENTITY, store[4][5]), range(1, 5))
    need(identity[3] >= store[5] and identity[3] not in store[6], "identity certificate revoked")

    def cert_entry(signed, ms):
        c = payload_map(open_sign1(signed, "device-cert", identity[1]), range(1, 5))
        return [2, hashlib.sha256(signed).digest(), ms, c[2], c[4]]

    signed_cert, cert_ms, cert_cp, cert_index = receipts_for(read("device-cert.evidence.cose"), cert_entry, log_keys)
    device = payload_map(untag(signed_cert, 18)[2], range(1, 5))
    need(not identity[4] or device[3] in identity[4], "device hardware outside the identity's scope")

    def frame_entry(signed, ms):
        f = payload_map(open_sign1(signed, "frame", device[1]), range(1, 11))
        return [1, hashlib.sha256(signed).digest(), ms, f[1], f[2], f[3], f[4], f[5]]

    signed_frame, registered, cp, index = receipts_for(read("evidence.cose"), frame_entry, log_keys)
    frame = payload_map(untag(signed_frame, 18)[2], range(1, 11))
    need(frame[1] == device[2], "frame from another device")
    check_chain(frame)
    need(cert_cp == cp and cert_ms <= registered and cert_index < index, "device certificate not logged before the frame")
    for serial, from_ms in store[9]:
        need(serial != device[4] or registered < from_ms, "device certificate revoked")

    anchored = "none: times are SerenLink's claim"
    if (d / "anchor.cbor").exists():
        a = payload_map(read("anchor.cbor"), range(1, 4))
        need(len(a[1]) == 2, "anchor needs both halves")
        sigs = []
        for signed in a[1]:
            p, u, root, sig = untag(signed, 18)
            need(u == {}, "anchor checkpoint header not empty")
            sigs.append(open_checkpoint_sig(p, sig, root, log_keys))
        need(sigs[0][0] == sigs[1][0] and sigs[0][2] == sigs[1][2] and [sigs[0][1], sigs[1][1]] == [ED25519, SLH_DSA], "anchor halves disagree")
        need(2 <= len(a[3]) <= 4 and all(isinstance(t, bytes) for t in a[3]), "anchor needs two to four time-stamp tokens")
        size, ms, root = sigs[0][2]
        need(ms >= cp[1] and consistent(cp[0], cp[2], size, root, a[2]), "anchor not consistent with the evidence")
        anchored = f"checkpoint {size} at {ms} ms; {len(a[3])} RFC 3161 token(s), not verified here"

    print(f"device       {device[2].hex()}  hardware {device[3]}  serial {device[4]}  key: software-held (no attestation)")
    print(f"frame        class {frame[3]}  sequence {frame[4]}..{frame[5]}")
    print(f"registered   {registered} ms  (leaf {index} of {cp[0]}, checkpoint {cp[1]} ms); certificate {cert_ms} ms")
    print(f"anchor       {anchored}")
    print("OK")


if __name__ == "__main__":
    try:
        main(Path(sys.argv[1]), sys.argv[2])
    except (Refused, cbor2.CBORError, KeyError, IndexError, TypeError, ValueError) as e:
        print(f"REFUSED: {type(e).__name__}: {e}")
        sys.exit(1)
