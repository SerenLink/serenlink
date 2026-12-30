//! Gaps keep the boot they end in, and merging them never says less.
use proptest::prelude::*;
use sl_core::gaps::{Dated, MAX_LOSS_GAPS, MAX_OUTAGES, by_block, merge};
use sl_proto::record::{Gap, GapReason};

fn loss(class: u8, first: u64, n: u64) -> Dated {
    let gap = Gap {
        reason: GapReason::Corrupt,
        lost_class: class,
        from_boot: 3,
        from_mono_ms: 10,
        to_mono_ms: 10,
        lost_first_seq: first,
        lost_records: n,
    };
    Dated { end_boot: 3, gap }
}

fn outage(from: (u32, u64), to: (u32, u64)) -> Dated {
    let gap = Gap {
        reason: GapReason::PowerOff,
        lost_class: 0,
        from_boot: from.0,
        from_mono_ms: from.1,
        to_mono_ms: to.1,
        lost_first_seq: 0,
        lost_records: 0,
    };
    Dated {
        end_boot: to.0,
        gap,
    }
}

#[test]
fn an_outage_survives_a_merge_and_keeps_the_boot_it_ends_in() {
    let off = outage((1, 900), (2, 40));
    let merged = merge([loss(0, 5, 5), off, loss(0, 10, 2), off]);
    assert_eq!(merged, [loss(0, 5, 7), off]);

    let blocks = by_block(&merged, 6, 77);
    assert_eq!(blocks[&2], [off.gap], "its end stays on boot 2's clock");
    assert_eq!(
        (blocks[&6][0].lost_records, blocks[&6][0].to_mono_ms),
        (7, 77)
    );
}

#[test]
fn a_loss_ends_no_earlier_than_it_starts_on_its_own_boots_clock() {
    // `loss` is noted by boot 3, at 10.
    let ends = |this_boot, now_ms| {
        let blocks = by_block(&[loss(0, 5, 5)], this_boot, now_ms);
        blocks[&this_boot][0].to_mono_ms
    };
    assert_eq!((ends(3, 4), ends(3, 77)), (10, 77));
    assert_eq!((ends(6, 4), ends(6, 77)), (4, 77), "clocks do not compare");

    // Blocks of boot 3 that were dropped one after the other, up to 50, and what boot 1 lost.
    let mut over_time = loss(0, 5, 5);
    over_time.gap.to_mono_ms = 50;
    let mut ends = |from_boot, now_ms| {
        over_time.gap.from_boot = from_boot;
        by_block(&[over_time], 3, now_ms)[&3][0].to_mono_ms
    };
    assert_eq!(
        [(3, 4), (3, 77), (1, 4), (1, 77)].map(|(b, ms)| ends(b, ms)),
        [50, 77, 50, 77]
    );
}

#[test]
fn losses_collapse_to_one_a_class_only_past_the_bound() {
    let apart = |n: usize| -> Vec<Dated> { (0..n as u64).map(|k| loss(0, 10 * k, 5)).collect() };
    assert_eq!(merge(apart(MAX_LOSS_GAPS)), apart(MAX_LOSS_GAPS));
    let merged = merge(apart(MAX_LOSS_GAPS + 1));
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].gap.lost_records, 10 * MAX_LOSS_GAPS as u64 + 5);
}

#[test]
fn an_outage_covers_only_what_lies_between_both_its_ends() {
    let off = outage((2, 100), (3, 50));
    assert!(off.covers(&off) && off.covers(&outage((2, 101), (3, 49))));
    assert!(!off.covers(&outage((2, 99), (3, 50))), "it began earlier");
    assert!(!off.covers(&outage((2, 100), (3, 51))), "it ended later");
}

#[test]
fn past_the_bound_only_the_oldest_outages_lose_precision() {
    let offs: Vec<Dated> = (1..=6).map(|b| outage((b, 100), (b + 1, 5))).collect();
    let merged = merge(offs.clone());
    assert_eq!(merged.len(), MAX_OUTAGES);
    assert_eq!(merged[0], outage((1, 100), (4, 5)));
    assert_eq!(merged[1..], offs[3..]);
}

fn any_gap() -> impl Strategy<Value = Dated> {
    prop_oneof![
        (0u8..3, 0u64..200, 1u64..20).prop_map(|(c, f, n)| loss(c, f, n)),
        (0u32..9, 0u64..50, 1u32..3, 0u64..50).prop_map(|(b, t, d, e)| outage((b, t), (b + d, e))),
    ]
}

proptest! {
    #[test]
    fn a_merge_is_bounded_and_never_says_less(gaps in proptest::collection::vec(any_gap(), 0..40)) {
        let merged = merge(gaps.clone());
        let (outages, losses): (Vec<Dated>, Vec<Dated>) = merged.iter().partition(|d| d.is_outage());
        prop_assert!(losses.len() <= MAX_LOSS_GAPS && outages.len() <= MAX_OUTAGES);
        for g in &gaps {
            let covered = if g.is_outage() {
                outages.iter().any(|m| {
                    (m.gap.from_boot, m.gap.from_mono_ms) <= (g.gap.from_boot, g.gap.from_mono_ms)
                        && (m.end_boot, m.gap.to_mono_ms) >= (g.end_boot, g.gap.to_mono_ms)
                })
            } else {
                losses.iter().any(|m| {
                    m.gap.lost_class == g.gap.lost_class
                        && m.gap.lost_first_seq <= g.gap.lost_first_seq
                        && m.gap.lost_first_seq + m.gap.lost_records
                            >= g.gap.lost_first_seq + g.gap.lost_records
                })
            };
            prop_assert!(covered, "{g:?} is not covered by {merged:?}");
        }
    }
}
