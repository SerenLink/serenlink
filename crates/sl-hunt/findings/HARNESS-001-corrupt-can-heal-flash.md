# HARNESS-001: A second `Corrupt` on the same byte undoes the first, so rotted flash heals

- **Class:** harness
- **Severity:** none in the code under test; it produces false findings (`OutOfOrder:Pump` here)
- **Signature:** `OutOfOrder:Pump` (seed 378); any signature a frame that reads again can cause
- **Found with:** `sl-hunt run --profile storage --seeds 0..2000`: seed 378, the README's "Lead
  (seed 378)"
- **Test:** `tests/findings_storage.rs::harness_001_corrupt_heals` (asserts that rot stays rotted)
- **Fixed:** `HuntDevice::corrupt` remembers the bytes it has hit and moves a repeat to one it has not

## Reproduction

`sl-hunt shrink --profile storage --seed 378` gives 60 ops (one device in use, 64 KiB, zstd).
Printing where each `Corrupt` lands and which frames stop or start reading after each op:

```
op 20 Corrupt c0 abs offset 4807 (class 0..5528)     P0 frame 103..105 stops reading
op 21 Pump                                           uploaded without 103..105; server commits 121
op 42 Corrupt c2 abs offset 645 (class 0..3001)      P2 frame 9..11, the one at the server's P2 mark (11)
op 57 Corrupt c0 abs offset 4807 (class 0..21579)    same byte: P0 frame 103..105 reads again
op 59 Pump                                           Welcome, Resync, new epoch, 103..105 uploaded
```
```
OutOfOrder after op 59 (Pump): class 0: block b2f0a455 stored before 9752d27f
```

`9752d27f` is P0 103..105, `b2f0a455` is 119..121.

## What happens

1. Op 20 flips bit 6 of P0 byte 4807, in frame 103..105. The upload skips it, the server commits
   past it, and the device declares it lost.
2. Op 57 picks `at` = 738493, which is again byte 4807 modulo what P0 now holds. `MemStorage::corrupt`
   XORs `0x40` (`crates/sl-core/src/mem_storage.rs:47-51`), so the bit flips back and the frame
   reads intact again.
3. In the next session the device answers the Welcome with a `Resync` (STOR-006: the frame at the
   server's P2 mark rotted in op 42). The new epoch re-uploads everything held, and 103..105, healed,
   is stored after 119..121, which the old epoch stored. The oracle reports `OutOfOrder`.

Each of the two needed: replacing op 57 with a no-op, the run passes (the Resync still happens, but
103..105 stays unreadable); replacing op 42 with a no-op, it passes (no Resync, so nothing goes back
below the mark).

## Suspected cause (hypothesis)

`crates/sl-hunt/src/device.rs:228-234` (`HuntDevice::corrupt`) passes `start + at % len` straight
to `MemStorage::corrupt`, which toggles. Two `Corrupt` ops that land on the same byte cancel, which
flash never does: a bit that rots stays rotted until the block is rewritten.

Fix in the harness: remember the bytes already corrupted per device and class, and move a repeat to
the next byte that is not (or flip a different bit). `MemStorage` is code under test and a toggle
is reasonable for it; the hunt should not rely on it to model rot.

## Spec reference

Not a spec issue. The hunt's `Corrupt` op is "flash rot": a bit of stored data flips.

## Variants

None other found. With 6% `Corrupt` ops in `storage` and offsets taken modulo a class of a few KiB,
a repeat needs two ops on one class with the same `at % len`; one seed in 2000.
