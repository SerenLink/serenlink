//! Delta debugging over a failing scenario's ops.
use crate::driver::{Target, run_on};
use crate::op::Scenario;
use crate::oracle::Failure;

/// The smallest scenario found for which `fails` still holds. Removes chunks of halving
/// size, then makes numeric fields smaller, then drops devices. `fails(s)` must hold.
pub fn minimize(s: &Scenario, mut fails: impl FnMut(&Scenario) -> bool) -> Scenario {
    let mut best = s.clone();
    let mut chunk = best.ops.len().div_ceil(2).max(1);
    loop {
        let mut i = 0;
        let mut removed_any = false;
        while i < best.ops.len() {
            let mut candidate = best.clone();
            let end = (i + chunk).min(candidate.ops.len());
            candidate.ops.drain(i..end);
            if fails(&candidate) {
                best = candidate;
                removed_any = true;
            } else {
                i += chunk;
            }
        }
        if chunk == 1 && !removed_any {
            break;
        }
        if !removed_any {
            chunk = (chunk / 2).max(1);
        }
    }
    let mut improved = true;
    while improved {
        improved = false;
        for i in 0..best.ops.len() {
            for smaller in best.ops[i].smaller() {
                let mut candidate = best.clone();
                candidate.ops[i] = smaller;
                if fails(&candidate) {
                    best = candidate;
                    improved = true;
                    break;
                }
            }
        }
    }
    while best.devices > 1 {
        let mut candidate = best.clone();
        candidate.devices -= 1;
        if !fails(&candidate) {
            break;
        }
        best = candidate;
    }
    best
}

/// The smallest scenario found that still fails on the reference server with `failure`'s
/// signature, and its failure.
pub fn shrink(s: &Scenario, failure: &Failure) -> (Scenario, Failure) {
    shrink_on(s, failure, Target::Ref)
}

/// The smallest scenario found that still fails on `target` with `failure`'s signature
/// (invariant and op kind), and its failure. Keeping the op kind stops shrinking from
/// drifting to a different bug.
pub fn shrink_on(s: &Scenario, failure: &Failure, target: Target) -> (Scenario, Failure) {
    let target_sig = failure.signature();
    let fails = |c: &Scenario| {
        run_on(c, target)
            .err()
            .is_some_and(|f| f.signature() == target_sig)
    };
    let mut start = s.clone();
    // Ops after the one that failed cannot matter, except to a failure found in the heal.
    if failure.op_kind != "Heal" && failure.op_index + 1 < start.ops.len() {
        let mut cut = start.clone();
        cut.ops.truncate(failure.op_index + 1);
        if fails(&cut) {
            start = cut;
        }
    }
    let best = minimize(&start, fails);
    let best_failure = run_on(&best, target).expect_err("a minimized scenario still fails");
    (best, best_failure)
}
