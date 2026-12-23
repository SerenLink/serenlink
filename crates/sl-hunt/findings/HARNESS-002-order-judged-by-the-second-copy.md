# HARNESS-002: A block damaged on its way is judged by when its second copy was stored

- **Class:** harness
- **Severity:** none (a false alarm of the oracle)
- **Signature:** `OutOfOrder:Heal`, `OutOfOrder:Pump`
- **Found with:** `sl-hunt run --profile byzantine --seeds 0..2000 --server gateway`: 5 seeds, first
  289; `--profile everything --seeds 0..2000` on each server: 1 seed, 945; `--profile storage
  --seeds 0..3000`: 54 seeds, first 97
- **Test:** `tests/protocol2.rs::a_damaged_block_is_uploaded_again_after_a_later_one`, which passes

## What happens

1. `DamageFrame` damages the frame of block A. The server quarantines it and moves its mark on.
2. The next block has rotted on the device, and block C, sealed later, is stored.
3. C's record rots too, the device resyncs, and the server retires the epoch.
4. The device uploads again what it still holds. That is A, now intact, and not C.

The server holds C, then A. Each step is what sections 4 and 5.3 of the device engine design ask
for, and A did arrive before C.

## Fix

`OutOfOrder` leaves out a block whose frame the driver damaged, by the driver's own record, and
which the server set aside in an epoch that is no longer the current one. Every other block is
judged as before, and so is that one while its epoch lasts.
