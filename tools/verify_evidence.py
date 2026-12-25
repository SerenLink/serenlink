#!/usr/bin/env python3
"""Verify SerenLink v2 evidence without SerenLink's code (spec 3.5, ADR 0014).

    uv run --with cbor2==6.3.0 --with cryptography==51.0.1 --with slh-dsa==0.2.5 \
        --with zstandard==0.25.0 python -I tools/verify_evidence.py DIR PIN

DIR holds trust-store.cose (the pinned root; later stores as trust-store.1.cose, .2, ...),
identity-cert.cose, device-cert.evidence.cose, evidence.cose and, if anchored, anchor.cbor.
PIN is the SHA-256 (hex) of trust-store.cose, obtained from SerenLink out of band: never
from the evidence itself.

Once every check has passed, it prints what spec 3.5 has a verifier report, one fact a line, and
`OK` last. Text the device chose is quoted, on one line, with whatever is not printable escaped. If
a check fails it prints one line, `REFUSED: ` and the reason, and exits 1.

Written from the spec, not the Rust. Known differences:
- Ed25519 here is `cryptography`'s verify, which is not the strict verification the Rust side
  uses, so it can accept a few signatures Rust refuses.
- RFC 3161 tokens are listed, not verified.
- The trust store chain is the one DIR holds: a successor left out is not noticed, so the
  version used is printed, to be checked against SerenLink's published stores.
"""
import hashlib
import math
import struct
import sys
from bisect import bisect_right
from datetime import datetime, timedelta, timezone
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
MAX_PATH, MAX_KEYS = 64, 6
MAX_CONSISTENCY_PATH = MAX_PATH + 1  # RFC 9162 2.1.4.2: sizes 2^63 + 1 to 2^64 - 1 need it
MAX_FLOOR_STEPS = 32  # steps of the device floor (spec 1.5)
MAX_IDENTITY_FLOOR_STEPS = 32  # timed steps of the identity floor (spec 1.5)
MAX_TRUST_STORE, MAX_IDENTITY_CERT, MAX_DEVICE_CERT = 34 * 1024, 32 * 1024, 1024
MAX_BLOCKS = 256 * 1024
MAX_ZSTD_WINDOW = 8 * 1024 * 1024  # spec 3.3
MAX_FRAME = MAX_BLOCKS + 8 * 1024  # a whole signed frame, as the Rust side caps it (MAX_FRAME_BYTES)
MAX_RECEIPT, MAX_ANCHOR = 16 * 1024, 64 * 1024  # spec 3.5; a signed checkpoint is held to a receipt's cap
MAX_STATEMENT = MAX_FRAME + 2 * (MAX_RECEIPT + 8) + 64  # a frame or device certificate with its receipts
MAX_DEPTH = 16  # levels of nesting in a payload (spec 1.2), and in any other CBOR read here
U32, U64 = 1 << 32, 1 << 64
CONTENT = {
    k: f"application/x.serenlink.{k}+cbor"
    for k in ("trust-store", "identity-cert", "device-cert", "frame", "receipt")
}


class Refused(Exception):
    pass


def need(ok, why):
    if not ok:
        raise Refused(why)


def one_encoding(ok, why):
    """Refuse what could be read but is a second encoding of it: spec 7's "not in deterministic
    encoding", said so that it differs from the malformed."""
    need(ok, f"not in deterministic encoding: {why}")


def uint(x, what, below=U64):
    need(type(x) is int and 0 <= x < below, f"{what} is not an unsigned integer in range")
    return x


def bstr(x, what, size=None):
    need(type(x) is bytes and (size is None or len(x) == size), f"{what} is not a {size or ''} byte string")
    return x


def tstr(x, what, most):
    need(type(x) is str and 1 <= len(x.encode()) <= most, f"{what} is not a text string of 1 to {most} bytes")
    return x


def array(x, what, least, most):
    need(type(x) in (list, tuple) and least <= len(x) <= most, f"{what} is not an array of {least} to {most}")
    return x


def same(x, value):
    """Equal and of the same type, so that neither `true` nor `1.0` passes for 1."""
    return type(x) is type(value) and x == value


def labels(m, what):
    need(isinstance(m, dict) and all(type(k) in (int, str) for k in m), f"{what} is not a map of labels")
    return m


def fields(m, what, required, optional=()):
    """A payload map: unsigned keys, the required ones present, others below 1000 refused."""
    need(isinstance(m, dict), f"{what} is not a map")
    for k in m:
        uint(k, f"{what} key")
        need(k in required or k in optional or k >= 1000, f"{what}: unknown critical key {k}")
    need(all(k in m for k in required), f"{what}: a required key is missing")
    return m


def kid(*parts):
    return hashlib.sha256(b"".join(parts)).digest()[:16]


def verify(alg, ed, slh, msg, sig):
    bstr(sig, "signature")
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


class Pairs:
    """A map no dict can hold as read: Python counts some of its keys as equal though they are
    distinct CBOR items (1, true and 1.0; 0 and false), or cannot hash one (a map, or a tag over
    one). Only a value the format ignores may be one (spec 1.2): it is not a dict, so nothing
    reads fields of it."""

    def __init__(self, entries):
        self.entries = entries

    def items(self):
        return self.entries


def deterministic(item):
    """The RFC 8949 §4.2.1 encoding of a decoded item. cbor2's canonical mode sorts map keys
    length-first (RFC 7049), so maps are written in the order read, their keys checked bytewise,
    and arrays and tags are written here too. An ignored extension may hold any value of CBOR's generic data model (spec 1.2): not
    `undefined` nor a simple value but false, true and null, and a NaN only as `f97e00`, which
    is how cbor2's canonical mode writes every NaN. The fields read are type-checked where they
    are used."""
    need(item is not cbor2.undefined, "undefined is not allowed")
    need(not isinstance(item, cbor2.CBORSimpleValue), "a simple value other than false, true and null")
    if isinstance(item, (dict, Pairs)):
        entries = [(deterministic(k), deterministic(v)) for k, v in item.items()]
        need(all(a < b for (a, _), (b, _) in zip(entries, entries[1:])), "map keys not in deterministic order")
        return head(5, len(entries)) + b"".join(k + v for k, v in entries)
    if isinstance(item, (list, tuple)):
        return head(4, len(item)) + b"".join(deterministic(i) for i in item)
    if isinstance(item, cbor2.CBORTag):
        return head(6, item.tag) + deterministic(item.value)
    try:
        return cbor2.dumps(item, canonical=True)
    except cbor2.CBORError as e:
        raise Refused(f"not an item CBOR can write: {e}") from None


def argument(data, pos):
    """A CBOR head at `pos`: (major type, argument, position after it). Lengths are definite,
    as deterministic CBOR requires; anything else is refused."""
    need(pos < len(data), "truncated CBOR")
    major, ai = data[pos] >> 5, data[pos] & 31
    need(ai < 28, "indefinite length or reserved CBOR head")
    size = 1 << (ai - 24) if ai >= 24 else 0
    need(pos + 1 + size <= len(data), "truncated CBOR")
    n = int.from_bytes(data[pos + 1:pos + 1 + size], "big") if size else ai
    return major, n, pos + 1 + size


def nesting(data):
    """Spec 1.2: a payload nests at most MAX_DEPTH levels, a level being each array, map and tag
    held one inside another, map keys included; a bignum (tag 2 or 3 over a byte string of at
    most 16 bytes) is an integer, not a level. It reads the bytes, so what is decoded after it is
    whole, of definite lengths and shallow enough to recurse over."""
    todo, pos = [1], 0  # items left to read at each open level, the item itself at the bottom
    while todo:
        if not todo[-1]:
            todo.pop()
            continue
        todo[-1] -= 1
        major, n, pos = argument(data, pos)
        if major in (2, 3):
            need(pos + n <= len(data), "truncated CBOR")
            pos += n
        elif major == 6 and n in (2, 3) and pos < len(data) and data[pos] >> 5 == 2 and argument(data, pos)[1] <= 16:
            todo[-1] += 1  # a bignum: the tag and its byte string are one integer
        elif major in (4, 5, 6):
            todo.append({4: n, 5: 2 * n, 6: 1}[major])
            need(len(todo) - 1 <= MAX_DEPTH, f"nested more than {MAX_DEPTH} levels deep")


def read(data, pos):
    """The item at `pos`, and the position after it, in data `nesting` has passed. cbor2 decodes
    integers, strings, bignums, floats and simple values. Arrays, maps and tags are read here:
    cbor2 would put a map in a dict, which keeps one of two keys Python counts as equal, and
    would refuse some tags over content they do not admit (`0(1)`) or decode them into what it
    cannot write back as read (`1(1)` a datetime, `55799(0)` its content). A tag other than a
    bignum's (2 and 3) is opaque (spec 1.2): kept as read, over its content read as any other."""
    major, n, end = argument(data, pos)
    if major == 4:
        items = []
        for _ in range(n):
            value, end = read(data, end)
            items.append(value)
        return tuple(items), end
    if major == 5:
        entries = []
        for _ in range(n):
            key, end = read(data, end)
            value, end = read(data, end)
            entries.append((key, value))
        try:
            held = dict(entries)
        except (TypeError, RuntimeError):  # a key that cannot be hashed (cbor2's tag over one: RuntimeError)
            return Pairs(entries), end
        return held if len(held) == n else Pairs(entries), end
    if major == 6 and n not in (2, 3):
        value, end = read(data, end)
        return cbor2.CBORTag(n, value), end
    if major == 6:
        content, n, end = argument(data, end)
        need(content == 2, "malformed CBOR: a bignum over something other than a byte string")
    if major in (2, 3, 6):
        end += n
    try:
        return cbor2.loads(data[pos:end]), end
    except cbor2.CBORError as e:
        raise Refused(f"malformed CBOR: {e}") from None


def canonical(data):
    """Decode, refusing anything that is not deterministic CBOR (sorted keys included) or nests
    too deep. Everything received is read here, so all of it is held to the bound, as the Rust
    side holds it: a whole COSE object, each protected header, a payload, an inclusion proof."""
    nesting(bstr(data, "encoded item"))
    item, _ = read(data, 0)
    need(deterministic(item) == data, "not deterministic CBOR")
    return item


def body_header(protected):
    """A body's protected header, its `format` checked before its other labels (spec 1.2):
    another format is refused for that, whatever else it puts in the header."""
    h = labels(canonical(protected), "protected header")
    version = h.get(FORMAT)
    need(type(version) is int and -U64 <= version < U64, "format is not an integer")
    need(version == 2, f"unsupported format {version}")
    return h


def untag(data, tag):
    item = canonical(data)
    need(isinstance(item, cbor2.CBORTag) and item.tag == tag, f"not COSE tag {tag}")
    parts = array(item.value, f"COSE tag {tag}", 4, 4)
    body_header(parts[0])
    return parts


SIGN1 = ("device-cert", "frame", "receipt")  # a COSE_Sign1 body carries its signer's alg and kid


def header(protected, kind, extra_crit=(), extra=()):
    """Spec 1.2: a body header holds the content type, `crit`, `format`, `extra_crit` (the
    kind's further critical labels), `extra` (its further other labels) and, on a COSE_Sign1,
    alg and kid: nothing else. `crit` lists each label once, in deterministic order."""
    h = body_header(protected)
    need(same(h.get(3), CONTENT[kind]), f"content type is not {kind}")
    crit = array(h.get(2), "crit", 1, U32)
    need(all(type(c) is int for c in crit), "critical labels are not integers")
    encoded = [deterministic(c) for c in crit]
    need(all(a < b for a, b in zip(encoded, encoded[1:])), "critical labels repeated or not in deterministic order")
    need(set(crit) == {FORMAT, *extra_crit}, "unexpected critical labels")
    listed = {2, 3, FORMAT, *extra_crit, *extra, *((1, 4) if kind in SIGN1 else ())}
    need(all(type(k) is int and k in listed for k in h), f"{kind} header holds a label its kind does not list")
    return h


def payload_map(raw, what, required, optional=()):
    return fields(canonical(bstr(raw, what)), what, required, optional)


ALG_ORDER = {ED25519: 0, SLH_DSA: 1}  # bytewise order of the labels' encodings


def open_sign(data, kind, keys, role, threshold):
    """Spec 1.2: a signer's header is exactly a known alg and a 16-byte kid, whether or not
    the key is known; signers in strictly ascending (kid, alg) order, so none repeats. Before
    that, and once the body's format is known, each is a COSE_Signature (RFC 9052 4.1): an array
    of three, the last a byte string, of any length if the key is not known."""
    protected, unprotected, payload, signatures = untag(data, 98)
    for signer in array(signatures, "signatures", 0, U32):
        bstr(array(signer, "signer", 3, 3)[2], "signature")
    need(unprotected == {}, "unprotected header not empty")
    header(protected, kind)
    halves, prev = {}, None
    for signer in array(signatures, "signatures", 1, U32):
        sp, su, sig = signer
        need(su == {}, "signer's unprotected header not empty")
        h = labels(canonical(sp), "signer's header")
        need(set(h) == {1, 4} and all(type(k) is int for k in h), "a signer's header holds other than alg and kid")
        need(type(h[1]) is int and h[1] in ALG_ORDER, f"unknown algorithm {h[1]}")
        bstr(h[4], "kid", 16)
        need(prev is None or prev < (h[4], ALG_ORDER[h[1]]), "signers not in ascending kid, alg order")
        prev = (h[4], ALG_ORDER[h[1]])
        key = next((k for k in keys if kid(k["ed"], k["slh"]) == h[4]), None)
        if key is None:
            continue
        tbs = deterministic(["Signature", protected, sp, b"", payload])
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
    need(same(h.get(1), ED25519) and h.get(4) == kid(public), f"{kind}: wrong key")
    tbs = deterministic(["Signature1", protected, b"", payload])
    need(verify(ED25519, public, None, tbs, sig), f"bad {kind} signature")
    return payload


def ascending(items):
    return all(a < b for a, b in zip(items, items[1:]))


def ordered_set(items, what):
    """Spec 1.5: a list that acts as a set is strictly ascending, numbers by value and text
    bytewise over its UTF-8, so it has one encoding."""
    one_encoding(ascending([x.encode() if type(x) is str else x for x in items]), f"{what} not strictly ascending")
    return items


def parse_store(signed):
    """Spec 1.5: up to six keys, a log key holds no other role and only a log key carries a
    window, no two keys share a half, each threshold between 1 and the number of keys holding
    its role. One encoding: no explicit valid_from of 0, no empty floor, no device floor step at
    serial 0, no identity floor whose first step is not above min_identity_serial or is from 0,
    floor steps strictly ascending in serial and in from_ms, revocation lists strictly
    ascending, and none listing what the identity floor or the device floor revokes."""
    need(len(signed) <= MAX_TRUST_STORE, "trust store over 34 KiB")
    s = payload_map(untag(signed, 98)[2], "trust store", (1, 2, 3, 4, 5, 6, 7, 9), (8, 10, 11))
    uint(s[1], "version")
    uint(s[2], "fresh_until")
    keys = []
    for k in array(s[3], "release keys", 1, MAX_KEYS):
        fields(k, "release key", (1, 2, 3), (4, 5))
        roles = uint(k[3], "roles")
        need(1 <= roles <= 31 or roles == ROLE_LOG, "roles: a log key holds no other role")
        need(roles == ROLE_LOG or (4 not in k and 5 not in k), "only a log key carries a validity window")
        key = {
            "ed": bstr(k[1], "Ed25519 key", 32),
            "slh": bstr(k[2], "SLH-DSA key", 32),
            "roles": roles,
            "from": uint(k.get(4, 0), "valid from"),
            "until": None if 5 not in k else uint(k[5], "valid until"),
        }
        need(4 not in k or key["from"] != 0, "an explicit valid_from of 0 is not the store's one encoding")
        need(key["until"] is None or key["until"] >= key["from"], "key window ends before it starts")
        need(all(o["ed"] != key["ed"] and o["slh"] != key["slh"] for o in keys), "two keys share a half")
        keys.append(key)
    fields(s[4], "thresholds", (1, 2, 3, 4, 5))
    for i in range(1, 6):
        holders = sum(1 for k in keys if k["roles"] & (1 << (i - 1)))
        need(1 <= uint(s[4][i], "threshold") <= holders, "threshold not between 1 and its role's keys")
    uint(s[5], "min_identity_serial")
    for revoked in array(s[6], "revoked identities", 0, 64):
        serial, from_ms = array(revoked, "identity revocation", 2, 2)
        uint(serial, "revoked identity serial")
        uint(from_ms, "identity revoked from")
    need(ascending([serial for serial, _ in s[6]]), "revoked identities not strictly ascending by serial")
    uint(s[7], "min_full_version", U32)
    if 8 in s:
        need(1 <= len(bstr(s[8], "appliance TLS root")) <= 2048, "appliance TLS root size")
    for revoked in array(s[9], "revoked devices", 0, 256):
        serial, from_ms = array(revoked, "device revocation", 2, 2)
        uint(serial, "revoked device serial")
        uint(from_ms, "revoked from")
    need(ascending([serial for serial, _ in s[9]]), "revoked devices not strictly ascending by serial")
    if 10 in s:
        floor = parse_floor(s[10], "device floor", MAX_FLOOR_STEPS)
        need(floor[0][0] != 0, "a device floor step at serial 0 is a second encoding")
        need(not any(covers(floor, *revoked) for revoked in s[9]), "a revoked device covered by the device floor is a second encoding")
    if 11 in s:
        # The identity floor follows its step at time 0, the minimum (ADR 0018).
        floor = parse_floor(s[11], "identity floor", MAX_IDENTITY_FLOOR_STEPS)
        need(floor[0][0] > s[5], "an identity floor step not above min_identity_serial is a second encoding")
        need(floor[0][1] != 0, "an identity floor step from 0 is min_identity_serial written another way")
    need(not any(covers(identity_steps(s), *revoked) for revoked in s[6]),
         "a revoked identity covered by the identity floor is a second encoding")
    return s, keys


def parse_floor(value, what, cap):
    """Spec 1.5: a floor is 1 to `cap` steps [serial, from_ms], strictly ascending in both."""
    floor = array(value, what, 0, cap)
    need(floor, f"an empty {what} is a second encoding of none")
    for step in floor:
        serial, from_ms = array(step, f"{what} step", 2, 2)
        uint(serial, f"{what} serial")
        uint(from_ms, f"{what} from")
    need(all(a[0] < b[0] and a[1] < b[1] for a, b in zip(floor, floor[1:])),
         f"{what} steps not strictly ascending in serial and from_ms")
    return floor


def floor_from(floor, serial):
    """Spec 1.5: the time `floor` revokes `serial` from, the from_ms of the first
    step whose serial is above it; None above the last step, or with no floor."""
    return next((from_ms for step, from_ms in floor or () if serial < step), None)


def identity_steps(store):
    """Spec 1.5: the identity floor, [[min_identity_serial, 0]] ++ identity_floor; the
    minimum's step is left out at 0, where it revokes nothing."""
    return ([[store[5], 0]] if store[5] else []) + list(store.get(11, ()))


def covers(floor, serial, from_ms):
    """Whether `floor` already revokes `serial` from `from_ms` or earlier."""
    t = floor_from(floor, serial)
    return t is not None and t <= from_ms


def check_successor(store, new):
    """Spec 1.5: a successor is newer, and revocation only grows: min_identity_serial never
    falls; every serial the identity floor or the device floor revokes, the new floor revokes
    from the same time or earlier; and a listed revocation, of an identity or a device, is never
    moved later nor dropped unless the new floor of its kind covers it. Both stores have been
    through parse_store."""
    need(new[1] > store[1], "successor store is not newer")
    need(new[5] >= store[5], "successor store: min_identity_serial falls")
    # Each old step of the identity floor, the minimum's at time 0 included, as for devices.
    new_steps = identity_steps(new)
    need(all((t := floor_from(new_steps, serial - 1)) is not None and t <= from_ms
             for serial, from_ms in identity_steps(store)),
         "successor store: the identity floor falls or moves later")
    identities = {serial: from_ms for serial, from_ms in new[6]}
    need(all(covers(new_steps, serial, from_ms) or (serial in identities and identities[serial] <= from_ms)
             for serial, from_ms in store[6]),
         "successor store drops or delays an identity revocation")
    floor, new_floor = store.get(10, ()), new.get(10)
    # floor_from never falls as the serial rises: over each old step's range the new floor is
    # latest at the range's top serial.
    need(all((t := floor_from(new_floor, serial - 1)) is not None and t <= from_ms for serial, from_ms in floor),
         "successor store: the device floor falls or moves later")
    devices = {serial: from_ms for serial, from_ms in new[9]}
    need(all(covers(new_floor, serial, from_ms) or (serial in devices and devices[serial] <= from_ms)
             for serial, from_ms in store[9]),
         "successor store drops or delays a device revocation")


def identity_ok(store, serial, registered):
    """Spec 1.5: an identity the identity floor reaches, or listed, stands only for device
    certificates registered before the step's or the revocation's from_ms (never below
    min_identity_serial)."""
    t = floor_from(identity_steps(store), serial)
    return (t is None or registered < t) and \
        all(registered < from_ms for s, from_ms in store[6] if s == serial)


def device_ok(store, serial, registered):
    """Spec 1.5: a device certificate the floor reaches, or revoked, stands only for frames
    registered before the floor's or the revocation's from_ms."""
    t = floor_from(store.get(10), serial)
    return (t is None or registered < t) and \
        all(registered < from_ms for s, from_ms in store[9] if s == serial)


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
        check_successor(store, new_store)
        store, keys = new_store, new_keys
        n += 1
    return store, keys


def node(a, b):
    return hashlib.sha256(b"\x01" + a + b).digest()


def proof_path(path, least, most=MAX_PATH):
    for p in array(path, "proof path", least, most):
        bstr(p, "proof hash", 32)
    return path


def inclusion_root(leaf, index, size, path):
    """RFC 9162 2.1.3.2, steps 1 to 5."""
    uint(size, "tree size")
    uint(index, "leaf index")
    need(index < size, "leaf index not below tree size")
    proof_path(path, 1)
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
    """RFC 9162 2.1.4.2. Equal sizes need equal roots and an empty proof; the
    empty tree is consistent with every tree, given SHA-256 of nothing as its root and an empty
    proof."""
    if first > second or len(path) > MAX_CONSISTENCY_PATH:
        return False
    if first == 0 and first_hash != hashlib.sha256(b"").digest():
        return False
    if first == second:
        return not path and first_hash == second_hash
    if first == 0:
        return not path
    if not path:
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
        need(pos < len(buf), "truncated varint")
        need(shift < 64, "varint over 64 bits")
        b = buf[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        if not b & 0x80:
            break
        shift += 7
    need(value < U64, "varint over 64 bits")
    one_encoding(pos - start == max(1, (value.bit_length() + 6) // 7), "overlong varint")
    return value, pos


def sha(prefix, *parts):
    return hashlib.sha256(prefix + b"".join(parts)).digest()


# Block codec v2 (spec 3.1: the encodings, the layout and what a block may not say).
BLOCK_VERSION, MAX_FRAME_RECORDS = 2, 65_536
MAX_BLOB, MAX_ENTRY_TEXT, MAX_ATTACHMENTS, MAX_SCALE, MAX_SCALED = 16 * 1024, 1024, 8, 18, 9.0e15
F32, F64, I64, BOOL, ENUM, POSITION, BLOB = range(1, 8)
VALUE_TYPES, SIGNAL_KINDS, ANCHOR_SOURCES = range(1, 8), range(6), range(1, 7)
GAP_REASONS = {1: "power off", 2: "buffer evicted", 3: "source silent", 4: "over-quota drop", 5: "update reboot",
               6: "corrupt", 7: "quarantined", 8: "hardware swap"}
ENTRY_KINDS = {1: "note", 2: "service", 3: "crew", 4: "laid-up start", 5: "laid-up end", 6: "incident"}
CLASSES = range(3)
NO_SCALE = 0x80
I32 = 1 << 31


def unzigzag(u):
    return (u >> 1) ^ -(u & 1)


def wrap64(x):
    """`x` as an i64, wrapped as the codec's wrapping arithmetic does."""
    x &= U64 - 1
    return x - U64 if x >> 63 else x


def pow10(e):
    p = 1.0
    for _ in range(e):  # by repeated products, as the codec does, so the results agree to the bit
        p *= 10.0
    return p


def to_units(x, scale):
    """`x` in units of 10^scale, rounded half away from zero; None beyond MAX_SCALED, where an f64
    no longer holds every integer (and so the truncation and the fraction below are exact)."""
    p = pow10(abs(scale))
    q = x * p if scale <= 0 else x / p
    if not math.isfinite(q) or not -MAX_SCALED <= q <= MAX_SCALED:
        return None
    t = int(q)
    f = q - t
    return t + 1 if f >= 0.5 else t - 1 if f <= -0.5 else t


def from_units(q, scale, value_type):
    """The value `q` units stand for. Units that do not encode back to `q` (an f32 above 2^24
    units, units beyond MAX_SCALED) would give the column a second encoding, so are refused."""
    p = pow10(abs(scale))
    x = float(q) / p if scale <= 0 else float(q) * p
    if value_type == F32:
        try:
            x = struct.unpack("<f", struct.pack("<f", x))[0]
        except OverflowError:
            x = math.inf
    one_encoding(to_units(x, scale) == q, "scaled units with a second encoding")
    return x


class BlockReader:
    """A block's bytes, and the records it may still hold: the count the frame gives it."""

    def __init__(self, buf, records):
        self.buf, self.pos, self.left = buf, 0, records

    def bytes(self, n):
        need(n <= len(self.buf) - self.pos, "block truncated")
        self.pos += n
        return self.buf[self.pos - n:self.pos]

    def u8(self):
        return self.bytes(1)[0]

    def u64(self):
        value, self.pos = varint(self.buf, self.pos)
        return value

    def u32(self):
        value = self.u64()
        need(value < U32, "block field over 32 bits")
        return value

    def count(self):
        """A count or length: never more than the bytes left."""
        n = self.u64()
        need(n <= len(self.buf) - self.pos, "block count past its end")
        return n

    def records(self):
        """A count of records, taken from what the block may still hold, so the frame's counts
        bound what is decoded: a packed run of zeros takes a byte for any number of samples."""
        n = self.u64()
        need(n <= self.left, "block holds more records than the frame gives it")
        self.left -= n
        return n

    def one_of(self, allowed, what):
        b = self.u8()
        need(b in allowed, f"unknown {what} {b}")
        return b

    def string(self):
        try:
            return self.bytes(self.count()).decode()
        except UnicodeDecodeError:
            raise Refused("block text not UTF-8") from None

    def scale(self, value_type, none=None):
        """A scale byte, as an i8: only a float carries one, within MAX_SCALE. The byte `none`
        stands for no scale."""
        b = self.u8()
        if b == none:
            return None
        s = b - 256 if b & 0x80 else b
        need(-MAX_SCALE <= s <= MAX_SCALE and value_type in (F32, F64), f"bad scale {s} for value type {value_type}")
        return s

    def unpack(self, n):
        """Spec 3.1: a bit-packed run, at the smallest width that holds its largest value."""
        width = self.u8()
        need(width <= 64, f"bad bit-packed width {width}")
        one_encoding(n or not width, f"an empty bit-packed run at width {width}")
        if not width:
            return [0] * n
        total = n * width
        raw = self.bytes((total + 7) // 8)
        mask = (1 << width) - 1
        values = [int.from_bytes(raw[i * width >> 3:((i + 1) * width + 7) >> 3], "little") >> (i * width & 7) & mask
                  for i in range(n)]
        one_encoding(not total & 7 or not raw[-1] >> (total & 7), "bit-packed run padded with ones")
        one_encoding(max(values).bit_length() == width, "bit-packed run wider than its values need")
        return values

    def series(self, n):
        """Spec 3.1: the first value as a zigzag varint, then the deltas, zigzagged and packed."""
        if not n:
            return []
        out = [unzigzag(self.u64())]
        for d in self.unpack(n - 1):
            out.append(wrap64(out[-1] + unzigzag(d)))
        return out

    def raw(self, value_type, n):
        if value_type in (F32, F64):
            size, fmt = (4, "<f") if value_type == F32 else (8, "<d")
            values, prev = [], 0
            for _ in range(n):
                prev ^= int.from_bytes(self.bytes(size), "little")
                values.append(struct.unpack(fmt, prev.to_bytes(size, "little"))[0])
            return values
        if value_type == I64:
            return self.series(n)
        if value_type == BOOL:
            values = self.unpack(n)
            need(all(v < 2 for v in values), "a bool that is neither 0 nor 1")
            return [v == 1 for v in values]
        if value_type == ENUM:
            values = self.unpack(n)
            need(all(v < U32 for v in values), "enum value over 32 bits")
            return values
        if value_type == POSITION:
            values = list(zip(self.series(n), self.series(n)))
            need(all(-I32 <= c < I32 for pair in values for c in pair), "position over 32 bits")
            return values
        values = []
        for _ in range(n):
            length = self.count()
            need(length <= MAX_BLOB, "blob over 16 KiB")
            values.append(self.bytes(length))
        return values


def decode_block(buf, records):
    """Spec 3.1: a block holding at most `records` records, in its one encoding. Returns it as a
    dict; "records" is how many it holds (defines, anchors, gaps, entries and samples). Each rule
    is checked as soon as what it is about has been read, so the first one broken is the refusal."""
    r = BlockReader(buf, records)
    version = r.u8()
    need(version == BLOCK_VERSION, f"unsupported block version {version}")
    b = {"boot": r.u32(), "table": r.u32(), "base": r.u64(), "defines": [], "anchors": [], "gaps": [], "entries": [], "columns": []}
    defined = {}  # the value type of each define's signal, by local id
    for _ in range(r.records()):
        local_id = r.u32()
        need(local_id not in defined, f"two defines of local id {local_id}")
        stable_key, path, source = r.u64(), r.string(), r.u64()
        defined[local_id] = value_type = r.one_of(VALUE_TYPES, "value type")
        unit, kind = r.string(), r.one_of(SIGNAL_KINDS, "signal kind")
        scale = r.scale(value_type, none=NO_SCALE)
        b["defines"].append((local_id, stable_key, path, source, value_type, unit, kind, scale, r.u32()))
    for _ in range(r.records()):
        mono, utc, source, quality = r.u64(), r.u64(), r.one_of(ANCHOR_SOURCES, "anchor source"), r.u8()
        flags = r.u8()
        need(flags < 8 and flags >> 1 != 3, f"bad anchor flags {flags}")
        b["anchors"].append((mono, utc, source, quality, bool(flags & 1), flags >> 1))
    for _ in range(r.records()):
        reason, lost_class = r.one_of(GAP_REASONS, "gap reason"), r.one_of(CLASSES, "lost class")
        from_boot, start, end = r.u32(), r.u64(), r.u64()
        # The start is on from_boot's clock and the end on the block's: only within one boot do they compare.
        need(from_boot != b["boot"] or start <= end, "a gap that ends before it starts")
        b["gaps"].append((reason, lost_class, from_boot, start, end, r.u64(), r.u64()))
    for _ in range(r.records()):
        mono, utc, kind, text = r.u64(), r.u64(), r.one_of(ENTRY_KINDS, "entry kind"), r.string()
        need(len(text.encode()) <= MAX_ENTRY_TEXT, "entry text over 1 KiB")
        n = r.u64()
        need(n <= MAX_ATTACHMENTS, "more than 8 attachments")
        b["entries"].append((mono, utc, kind, text, [r.bytes(32) for _ in range(n)]))
    previous = None  # the previous column, as written: its local id, value type and scale
    for _ in range(r.count()):
        local_id = r.u32()
        one_encoding(previous is None or local_id >= previous[0], "a column with a lower local id than the previous column's")
        value_type = r.one_of(VALUE_TYPES, "value type")
        need(defined.get(local_id, value_type) == value_type, "a column whose value type is not its define's")
        n = r.records()
        flag = r.one_of((0, 1), "column scale flag")
        scale = r.scale(value_type) if flag else None
        one_encoding(previous != (local_id, value_type, scale), "a column written like its signal's previous column")
        previous = (local_id, value_type, scale)
        times = [(b["base"] + t) % U64 for t in r.series(n)]
        one_encoding(all(t <= u for t, u in zip(times, times[1:])), "a column's samples out of time order")
        values = [from_units(q, scale, value_type) for q in r.series(n)] if flag else r.raw(value_type, n)
        b["columns"].append((local_id, value_type, scale, list(zip(times, values))))
    need(r.pos == len(buf), "data after the block")
    b["records"] = records - r.left
    return b


def zstd_frame_end(data, pos, checksum, block_max):
    """Where the zstd frame whose first block is at pos ends (RFC 8878, 3.1.1 and 3.1.1.2): blocks
    up to the one marked last, then 4 bytes of checksum if the header says so. Only the blocks'
    headers are read: a raw or RLE block over block_max (3.1.1.2.4) and a compressed one under 2
    bytes (3.1.1.3) are refused here, since libzstd 1.5.7 takes them in some frames; what is in a
    block is for libzstd to judge. Past the data if the frame is cut."""
    last = False
    while not last and pos < len(data):
        block = int.from_bytes(data[pos:pos + 3], "little")
        last, kind, size = block & 1, block >> 1 & 3, block >> 3
        need(kind != 3, "bad zstd payload: a block of the reserved type")
        need(size >= 2 if kind == 2 else size <= block_max, "bad zstd payload: a block of a size not allowed")
        pos += 3 + (1 if kind == 1 else size)  # an RLE block is one byte, repeated size times
    return pos + 4 * checksum if last else len(data) + 1


def unzstd(data):
    """Spec 3.3: exactly one zstd frame, of at most MAX_BLOCKS bytes decompressed and a window of
    at most MAX_ZSTD_WINDOW, with nothing before or after it. The magic number is checked first,
    since libzstd skips a skippable frame. The window and the content size are read from the header
    here (RFC 8878, 3.1.1.1): python-zstandard has a window limit of its own and cannot read every
    window a header can state, trusts a stated content size over a limit it is given, and takes the
    sizes 2^64 - 1 and 2^64 - 2 for "not stated" and "error". A single-segment frame has no window
    byte: its window is its content size. The frame's end is found here too: python-zstandard says
    nothing of data after a frame that states no content size, nor of a cut frame read as a stream.
    It is read as a stream so that an output over the cap can be told from a malformed frame."""
    need(data[:4] == zstandard.FRAME_HEADER, "bad zstd payload: not a zstd frame")
    descriptor = data[4] if len(data) > 4 else 0
    single_segment = bool(descriptor & 0x20)
    window = MAX_BLOCKS  # of a single-segment frame its content size, which its blocks add up to
    if len(data) > 5 and not single_segment:
        base = 1 << (10 + (data[5] >> 3))
        window = base + base // 8 * (data[5] & 7)
        need(window <= MAX_ZSTD_WINDOW, "zstd window over 8 MiB")
    at = 5 + (not single_segment) + (0, 1, 2, 4)[descriptor & 3]  # after the window and dictionary id
    length = (int(single_segment), 2, 4, 8)[descriptor >> 6]
    size = None
    if length and len(data) >= at + length:  # a cut header is refused below
        size = int.from_bytes(data[at:at + length], "little") + (256 if length == 2 else 0)
        need(size <= MAX_BLOCKS, "zstd frame over 256 KiB")
    end = zstd_frame_end(data, at + length, bool(descriptor & 4), min(window, 128 * 1024))
    need(end <= len(data), "bad zstd payload: a cut zstd frame")
    need(end == len(data), "bad zstd payload: data after the zstd frame")
    try:
        # One byte first: given room for all of a stated content size, libzstd decodes in one pass,
        # and 1.5.7 then lets a block decompress to more than the maximum block size. Read in parts,
        # it does not compare the stated size if the last block is empty: that is done below.
        reader = zstandard.ZstdDecompressor().stream_reader(data)
        out = reader.read(1)
        out += reader.read(MAX_BLOCKS)
    except zstandard.ZstdError as e:
        raise Refused(f"bad zstd payload: {e}") from None
    need(len(out) <= MAX_BLOCKS, "zstd frame over 256 KiB")
    need(size in (None, len(out)), "bad zstd payload: not the content size its header states")
    return out


def frame_blocks(frame):
    """Spec 3.3: the frame's blocks as (count, encoded). Their counts sum to at most 65,536,
    checked before any block is decoded: bytes alone cannot bound a frame."""
    body = frame[10] if frame[8] == 0 else unzstd(frame[10])
    need(0 < len(body) <= MAX_BLOCKS, "frame blocks empty or over 256 KiB")
    pos, blocks = 0, []
    while pos < len(body):
        count, pos = varint(body, pos)
        length, pos = varint(body, pos)
        need(0 < count < U32 and pos + length <= len(body), "bad block framing")
        blocks.append((count, body[pos:pos + length]))
        pos += length
    need(sum(count for count, _ in blocks) <= MAX_FRAME_RECORDS, "frame over 65,536 records")
    return blocks


def check_blocks(frame):
    """Spec 3.3: every block decodes to the record count the frame gives it and a boot the header
    lists, every boot it lists is some block's, and the blocks give the header's end sequence and
    chain hash. Returns them decoded."""
    seq, chain, decoded = frame[4], frame[6], []
    for count, encoded in frame_blocks(frame):
        block = decode_block(encoded, count)
        need(block["records"] == count, "a block holds fewer records than the frame gives it")
        need(block["boot"] in frame[9], f"block of boot {block['boot']}, which the header does not list")
        decoded.append(block)
        need(seq < U64, "sequence number over 64 bits")
        chain = sha(b"serenlink/v2/chain\0", chain, seq.to_bytes(8, "little"), count.to_bytes(4, "little"), sha(b"serenlink/v2/block\0", encoded))
        seq += count
    unused = set(frame[9]) - {block["boot"] for block in decoded}
    need(not unused, f"boot ids no block uses: {sorted(unused)}")
    need(seq == frame[5], "end sequence does not match the blocks")
    need(chain == frame[7], "chain hash does not match the blocks")
    return decoded


def summarise(blocks):
    """Spec 3.5, "The data's UTC range and the lag": what the frame's decoded blocks say. Returns
    the number of samples, how many have no UTC time ("unanchored"), the lowest and highest UTC
    time of the others ("utc", or None), and the gaps and logbook entries, each with its block's
    boot."""
    anchors = {}  # by boot: (monotonic ms, UTC ms) of its valid anchors in all the frame's blocks
    for b in blocks:
        anchors.setdefault(b["boot"], []).extend((mono, utc) for mono, utc, _, _, valid, _ in b["anchors"] if valid)
    for known in anchors.values():
        known.sort(key=lambda a: a[0])  # stable: anchors tied on the monotonic time stay in the frame's order

    def to_utc(boot, mono):
        known = anchors[boot]
        if not known:
            return None
        # The last at or before the sample, else the first of all, which is then after it.
        at, utc = known[max(bisect_right(known, mono, key=lambda a: a[0]) - 1, 0)]
        t = utc + mono - at
        return t if 0 <= t < U64 else None

    times = [to_utc(b["boot"], mono) for b in blocks for *_, samples in b["columns"] for mono, _ in samples]
    dated = [t for t in times if t is not None]
    return {
        "samples": len(times),
        "unanchored": len(times) - len(dated),
        "utc": (min(dated), max(dated)) if dated else None,
        "gaps": [(b["boot"], gap) for b in blocks for gap in b["gaps"]],
        "entries": [(b["boot"], entry) for b in blocks for entry in b["entries"]],
    }


def lag_ms(registered, summary):
    """Spec 3.5: the registration time less the last sample's, negative if that is the later. None
    without a UTC range, or if it does not fit a signed 64-bit integer."""
    if summary["utc"] is None:
        return None
    lag = registered - summary["utc"][1]
    return lag if -(1 << 63) <= lag < 1 << 63 else None


# Characters that show as nothing though Python counts them as printable: the rest of Unicode's
# Default_Ignorable_Code_Point.
INVISIBLE = {0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x3164, 0xFFA0, *range(0x180B, 0x1810), *range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0)}


def printable(text):
    """`text` with an escape (`\\n`, `\\x1b`, `\\u202e`) for each character that is not printable:
    line ends, controls and so ANSI escapes, bidirectional and other format characters."""
    return "".join(c if c.isprintable() and ord(c) not in INVISIBLE else c.encode("unicode_escape").decode() for c in text)


def quoted(text):
    """Text the device chose, as the report shows it: it cannot end its line or its quotes, nor be
    taken for an escape."""
    return '"' + printable(text.replace("\\", "\\\\").replace('"', '\\"')) + '"'


def utc(ms):
    """A UTC time in ms and, up to the year 9999, where Python's datetime ends, readably."""
    try:
        t = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=ms)
    except OverflowError:
        return f"{ms} ms (after the year 9999)"
    return f"{ms} ms ({t.strftime('%Y-%m-%dT%H:%M:%S')}.{ms % 1000:03}Z)"


def data_lines(blocks, registered):
    """The report's lines on the data: its UTC range, the lag, the gaps and the logbook entries."""
    s = summarise(blocks)
    lag = lag_ms(registered, s)
    if s["utc"]:
        first, last = s["utc"]
        data = f"{utc(first)} to {utc(last)}, by the device's time anchors"
    elif s["samples"]:
        data = "no UTC range: no sample has a UTC time from a valid time anchor"
    else:
        data = "no UTC range: the frame holds no samples"
    if s["utc"] is None:
        delay = "none: no sample has a UTC time"
    elif lag is None:
        delay = "none: the difference does not fit a signed 64-bit integer"
    elif lag < 0:
        delay = f"{lag} ms: the last sample is dated after the registration, so a clock or an anchor is wrong"
    else:
        delay = f"{lag} ms from the last sample to the registration"
    lines = [
        f"data         {data}",
        f"unanchored   {s['unanchored']} of {s['samples']} samples have no UTC time",
        f"lag          {delay}",
        f"gaps         {len(s['gaps'])}",
    ]
    for boot, (reason, lost_class, from_boot, start, end, first_lost, lost) in s["gaps"]:
        lines.append(f"gap          {GAP_REASONS[reason]}: from boot {from_boot} at {start} ms to boot {boot} at {end} ms; "
                     f"lost {lost} record(s) of class {lost_class} from sequence {first_lost}")
    lines.append(f"entries      {len(s['entries'])}")
    for boot, (mono, given, kind, text, attachments) in s["entries"]:
        lines.append(f"entry        {ENTRY_KINDS[kind]}: boot {boot} at {mono} ms; time given {utc(given)}; "
                     f"{len(attachments)} attachment(s); text {quoted(text)}")
        lines += [f"attachment   SHA-256 {a.hex()}" for a in attachments]
    return lines


def open_checkpoint_sig(protected, sig, root, log_keys):
    bstr(root, "checkpoint root", 32)
    h = header(protected, "receipt", (TREE_SIZE, CHECKPOINT_MS), (VDS,))
    need(same(h.get(VDS), 1), "not RFC9162_SHA256")
    need(type(h.get(1)) is int, "checkpoint algorithm")
    uint(h.get(TREE_SIZE), "checkpoint tree size")
    uint(h.get(CHECKPOINT_MS), "checkpoint time")
    key = next((k for k in log_keys if kid(k["ed"], k["slh"]) == h.get(4)), None)
    need(key is not None, "not signed by a listed log key")
    need(verify(h.get(1), key["ed"], key["slh"], deterministic(["Signature1", protected, b"", root]), sig), "bad checkpoint signature")
    need(key["from"] <= h[CHECKPOINT_MS] and (key["until"] is None or h[CHECKPOINT_MS] <= key["until"]), "log key outside its window")
    return h[4], h[1], (h[TREE_SIZE], h[CHECKPOINT_MS], root)


def receipts_for(statement, entry, log_keys):
    """Receipts in a transparent statement: exactly both halves of one log key, Ed25519 first, one checkpoint."""
    need(len(statement) <= MAX_STATEMENT, f"statement over {MAX_STATEMENT:,} bytes")
    protected, unprotected, payload, sig = untag(statement, 18)
    need(set(labels(unprotected, "statement header")) == {RECEIPTS, REGISTERED_MS}, "statement header incomplete")
    registered = uint(unprotected[REGISTERED_MS], "registration time")
    signed = deterministic(cbor2.CBORTag(18, [protected, {}, payload, sig]))
    halves, seen = [], set()
    for receipt in array(unprotected[RECEIPTS], "receipts", 2, 2):
        need(len(bstr(receipt, "receipt")) <= MAX_RECEIPT, "receipt over 16 KiB")
        rp, ru, rpayload, rsig = untag(receipt, 18)
        need(rpayload is None, "receipt payload not detached")
        need(set(labels(ru, "receipt header")) == {VDP}, "receipt header")
        need(set(labels(ru[VDP], "receipt proofs")) == {-1}, "receipt proofs")
        size, index, path = array(canonical(array(ru[VDP][-1], "inclusion proofs", 1, 1)[0]), "inclusion proof", 3, 3)
        need(uint(index, "leaf index") != 0, "leaf 0 is the genesis entry's")
        leaf = hashlib.sha256(b"\x00" + deterministic(entry(signed, registered))).digest()
        root = inclusion_root(leaf, index, size, path)
        k, alg, cp = open_checkpoint_sig(rp, rsig, root, log_keys)
        need(cp[0] == size, "proof size differs from the checkpoint")
        halves.append((k, alg))
        seen.add((cp, index))
    need(len(seen) == 1, "receipts disagree")
    need(halves[0][0] == halves[1][0] and [a for _, a in halves] == [ED25519, SLH_DSA], "receipts are not Ed25519 then SLH-DSA of one log key")
    cp, index = seen.pop()
    need(registered <= cp[1], "registered after its checkpoint")
    return signed, registered, cp, index


def open_anchor(data, cp, log_keys):
    """Spec 3.5: the daily checkpoint signed by both halves of one log key, consistent with the
    evidence's checkpoint `cp` and no earlier, and two to four time-stamp tokens over it, which
    are not verified here. Returns the checkpoint and the tokens."""
    need(len(data) <= MAX_ANCHOR, "anchor over 64 KiB")
    a = payload_map(data, "anchor", (1, 2, 3))
    sigs = []
    for signed in array(a[1], "anchor checkpoints", 2, 2):
        need(len(bstr(signed, "anchor checkpoint")) <= MAX_RECEIPT, "anchor checkpoint over 16 KiB")
        p, u, root, sig = untag(signed, 18)
        need(u == {}, "anchor checkpoint header not empty")
        sigs.append(open_checkpoint_sig(p, sig, root, log_keys))
    need(sigs[0][0] == sigs[1][0] and sigs[0][2] == sigs[1][2] and [sigs[0][1], sigs[1][1]] == [ED25519, SLH_DSA], "anchor halves disagree")
    tokens = array(a[3], "time-stamp tokens", 2, 4)
    for t in tokens:
        bstr(t, "time-stamp token")
    size, ms, root = sigs[0][2]
    need(ms >= cp[1] and consistent(cp[0], cp[2], size, root, proof_path(a[2], 0, MAX_CONSISTENCY_PATH)), "anchor not consistent with the evidence")
    return sigs[0][2], tokens


def parse_identity(payload):
    """Spec 1.5: an identity certificate's fields, its hostnames and scope each one ordered set."""
    c = payload_map(payload, "identity certificate", (1, 2, 3, 4))
    bstr(c[1], "identity key", 32)
    for host in array(c[2], "hostnames", 1, 8):
        tstr(host, "hostname", 253)
    ordered_set(c[2], "hostnames")
    uint(c[3], "identity serial")
    for hw in array(c[4], "identity scope", 0, 16):
        tstr(hw, "hardware id", 64)
    ordered_set(c[4], "identity scope")
    return c


def parse_frame(payload):
    """Spec 3.3: a frame's header fields, before its blocks are read (`check_blocks`)."""
    f = payload_map(payload, "frame", range(1, 11))
    bstr(f[1], "frame device id", 16)
    bstr(f[2], "epoch", 16)
    uint(f[3], "class", 3)
    uint(f[4], "first sequence")
    uint(f[5], "end sequence")
    bstr(f[6], "chain hash before", 32)
    bstr(f[7], "chain hash after", 32)
    need(uint(f[8], "compression id") < 2, f"unsupported compression id {f[8]}")
    for boot in array(f[9], "boot ids", 1, 16):
        uint(boot, "boot id", U32)
    ordered_set(f[9], "boot ids")
    need(len(bstr(f[10], "blocks")) > 0, "frame has no blocks")
    return f


def main(d, pin):
    read = lambda n: (d / n).read_bytes()  # noqa: E731
    store, keys = pinned_store(d, pin)
    log_keys = [k for k in keys if k["roles"] == ROLE_LOG]

    signed_identity = read("identity-cert.cose")
    need(len(signed_identity) <= MAX_IDENTITY_CERT, "identity certificate over 32 KiB")
    identity = parse_identity(open_sign(signed_identity, "identity-cert", keys, ROLE_IDENTITY, store[4][5]))

    def device_cert(signed):
        need(len(signed) <= MAX_DEVICE_CERT, "device certificate over 1 KiB")
        c = payload_map(open_sign1(signed, "device-cert", identity[1]), "device certificate", (1, 2, 3, 4))
        bstr(c[1], "device key", 32)
        bstr(c[2], "device id", 16)
        tstr(c[3], "hardware id", 64)
        uint(c[4], "device serial")
        return c

    def cert_entry(signed, ms):
        c = device_cert(signed)
        return [2, hashlib.sha256(signed).digest(), ms, c[2], c[4]]

    signed_cert, cert_ms, cert_cp, cert_index = receipts_for(read("device-cert.evidence.cose"), cert_entry, log_keys)
    device = device_cert(signed_cert)
    # The identity floor and a listed identity revocation count from the device certificate's
    # registration (ADR 0018, ADR 0023).
    need(identity_ok(store, identity[3], cert_ms), "identity certificate revoked")
    need(not identity[4] or device[3] in identity[4], "device hardware outside the identity's scope")

    def frame_payload(signed):
        need(len(signed) <= MAX_FRAME, "frame over 264 KiB")
        return parse_frame(open_sign1(signed, "frame", device[1]))

    def frame_entry(signed, ms):
        f = frame_payload(signed)
        return [1, hashlib.sha256(signed).digest(), ms, f[1], f[2], f[3], f[4], f[5]]

    signed_frame, registered, cp, index = receipts_for(read("evidence.cose"), frame_entry, log_keys)
    frame = frame_payload(signed_frame)
    need(frame[1] == device[2], "frame from another device")
    blocks = check_blocks(frame)
    need(cert_cp == cp and cert_ms <= registered and cert_index < index, "device certificate not logged before the frame")
    need(device_ok(store, device[4], registered), "device certificate revoked")

    anchored = ["anchor       none: the times are SerenLink's claim"]
    if (d / "anchor.cbor").exists():
        (size, ms, root), tokens = open_anchor(read("anchor.cbor"), cp, log_keys)
        anchored = [f"anchor       checkpoint {size} at {utc(ms)}, root {root.hex()}; {len(tokens)} RFC 3161 token(s), "
                    "not verified here: the times are still SerenLink's claim"]
        anchored += [f"token        {len(t)} bytes, SHA-256 {hashlib.sha256(t).hexdigest()}" for t in tokens]

    print("\n".join([
        f"trust store  version {store[1]}",
        f"device       {device[2].hex()}  serial {device[4]}",
        f"hardware     claimed by the device, not proven: {quoted(device[3])}",
        "key          software-held (no attestation)",
        f"frame        class {frame[3]}  sequence {frame[4]}..{frame[5]}",
        f"registered   {utc(registered)}, leaf {index} of {cp[0]}; checkpoint {utc(cp[1])}; device certificate {utc(cert_ms)}",
        *anchored,
        *data_lines(blocks, registered),
        "limits       receipts prevent fabrication after the fact; nothing prevents a live false feed into a software-key device",
        "OK",
    ]))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.stdout.reconfigure(errors="backslashreplace")  # a terminal that lacks a character shows its escape
    try:
        main(Path(sys.argv[1]), sys.argv[2])
    except Exception as e:  # anything the evidence makes us trip on is a refusal, never a traceback
        print(f"REFUSED: {type(e).__name__}: {printable(str(e))}")  # a reason may quote the evidence
        sys.exit(1)
