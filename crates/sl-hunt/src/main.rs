//! `hunt`: run, replay and shrink seeded scenarios, on the reference server or the gateway,
//! or compare the two.
//!
//! ```text
//! hunt run    --profile <p> --seeds <a>..<b> [--server ref|gateway] [--differential]
//!             [--steps N] [--devices N] [--capacity B]
//!             [--stop-after K] [--skip <Invariant>:<OpKind>,…] [--without <Family>,…]
//! hunt replay --profile <p> --seed <s> [--server ref|gateway] [--differential] [--trace]
//!             [generation flags as for run]
//! hunt shrink --profile <p> --seed <s> [--server ref|gateway] [--differential] [--id <ID>]
//!             [generation flags as for run]
//! ```
//!
//! `--differential` runs both servers, so it takes neither `--server` nor `--trace`; replay
//! each server on its own with `--server ref|gateway --trace` to see where they part.
use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;

use sl_hunt::differential::{Comparison, differential};
use sl_hunt::driver::{Target, run_on, run_traced_on};
use sl_hunt::op::{GenOptions, Profile, generate};
use sl_hunt::shrink::{minimize, shrink_on};

struct Args {
    command: String,
    flags: BTreeMap<String, String>,
}

/// Flags that take no value.
const SWITCHES: [&str; 2] = ["trace", "differential"];

fn parse() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let command = it.next().ok_or("missing command: run, replay or shrink")?;
    let mut flags = BTreeMap::new();
    while let Some(flag) = it.next() {
        let name = flag
            .strip_prefix("--")
            .ok_or_else(|| format!("unexpected argument {flag}"))?
            .to_string();
        let value = if SWITCHES.contains(&name.as_str()) {
            "true".to_string()
        } else {
            it.next().ok_or_else(|| format!("--{name} needs a value"))?
        };
        flags.insert(name, value);
    }
    Ok(Args { command, flags })
}

impl Args {
    fn get<T: std::str::FromStr>(&self, name: &str) -> Result<Option<T>, String> {
        match self.flags.get(name) {
            None => Ok(None),
            Some(v) => v
                .parse()
                .map(Some)
                .map_err(|_| format!("bad value for --{name}: {v}")),
        }
    }

    fn profile(&self) -> Result<Profile, String> {
        let p = self.flags.get("profile").ok_or("--profile is required")?;
        Profile::parse(p).ok_or_else(|| format!("unknown profile {p}"))
    }

    fn options(&self) -> Result<GenOptions, String> {
        Ok(GenOptions {
            steps: self.get("steps")?,
            devices: self.get("devices")?,
            capacity: self.get("capacity")?,
            without: self
                .flags
                .get("without")
                .map(|s| s.split(',').map(str::to_string).collect())
                .unwrap_or_default(),
        })
    }

    fn seed(&self) -> Result<u64, String> {
        self.get("seed")?
            .ok_or_else(|| "--seed is required".to_string())
    }

    fn target(&self) -> Result<Target, String> {
        match self.flags.get("server") {
            None => Ok(Target::Ref),
            Some(s) => {
                Target::parse(s).ok_or_else(|| format!("unknown server {s}: ref or gateway"))
            }
        }
    }

    /// Whether to compare the two servers. Refuses the flags that name one server's run.
    fn differential(&self) -> Result<bool, String> {
        if !self.flags.contains_key("differential") {
            return Ok(false);
        }
        for flag in ["server", "trace"] {
            if self.flags.contains_key(flag) {
                return Err(format!(
                    "--{flag} cannot go with --differential, which runs both servers; \
                     replay each with --server ref|gateway --trace instead"
                ));
            }
        }
        Ok(true)
    }
}

/// What a finding's test calls to fail while the finding stands.
fn check_call(target: Target) -> &'static str {
    match target {
        Target::Ref => "sl_hunt::check(&s)",
        Target::Gateway => "sl_hunt::driver::check_on(&s, sl_hunt::driver::Target::Gateway)",
    }
}

// The hunt reports a panic as the seed's failure and goes on. Built to abort, it would stop at the
// first one and, with the hook in `main`, not say which seed or why.
#[cfg(panic = "abort")]
compile_error!("sl-hunt needs panic = \"unwind\": build it in a profile that does not abort");

fn main() -> ExitCode {
    // Panics are caught and reported as failures; the default hook would print each one.
    std::panic::set_hook(Box::new(|_| {}));
    match parse().and_then(|args| match args.command.as_str() {
        "run" => cmd_run(&args),
        "replay" => cmd_replay(&args),
        "shrink" => cmd_shrink(&args),
        other => Err(format!("unknown command {other}")),
    }) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("hunt: {e}");
            ExitCode::from(2)
        }
    }
}

fn cmd_run(args: &Args) -> Result<bool, String> {
    let profile = args.profile()?;
    let opts = args.options()?;
    let target = args.target()?;
    let compare = args.differential()?;
    let seeds = args.flags.get("seeds").ok_or("--seeds is required")?;
    let (a, b) = seeds.split_once("..").ok_or("--seeds takes <a>..<b>")?;
    let (a, b): (u64, u64) = (
        a.parse().map_err(|_| "bad --seeds")?,
        b.parse().map_err(|_| "bad --seeds")?,
    );
    let stop_after: usize = args.get("stop-after")?.unwrap_or(3);
    let skip: BTreeSet<String> = args
        .flags
        .get("skip")
        .map(|s| s.split(',').map(str::to_string).collect())
        .unwrap_or_default();

    let mut by_signature: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut skipped = 0u64;
    let mut not_compared = 0u64;
    let mut ran = 0u64;
    for seed in a..b {
        ran += 1;
        let s = generate(profile, seed, &opts);
        let (sig, line) = if compare {
            match differential(&s) {
                Comparison::Agree => continue,
                Comparison::Skipped => {
                    not_compared += 1;
                    continue;
                }
                Comparison::Diverged(d) => (d.signature(), d.to_string()),
            }
        } else {
            let Err(f) = run_on(&s, target) else { continue };
            (f.signature(), f.to_string())
        };
        if skip.contains(&sig) {
            skipped += 1;
            continue;
        }
        println!("seed {seed}: {sig}: {line}");
        by_signature.entry(sig).or_default().push(seed);
        // Every divergence is `Diverged:<OpKind>`, so the differential counts whole signatures.
        let distinct: BTreeSet<&str> = if compare {
            by_signature.keys().map(String::as_str).collect()
        } else {
            by_signature
                .keys()
                .map(|k| k.split(':').next().unwrap_or(""))
                .collect()
        };
        if distinct.len() >= stop_after {
            let what = if compare { "signatures" } else { "invariants" };
            println!("stopping: {stop_after} distinct {what}");
            break;
        }
    }
    println!("{ran} seeds run, {skipped} skipped as known");
    if not_compared > 0 {
        println!("{not_compared} seeds not compared: they hold ops only the gateway has");
    }
    for (sig, seeds) in &by_signature {
        let pct = 100.0 * seeds.len() as f64 / ran as f64;
        println!(
            "  {sig}: {} seeds ({pct:.1}%), first {}",
            seeds.len(),
            seeds[0]
        );
    }
    Ok(by_signature.is_empty())
}

fn cmd_replay(args: &Args) -> Result<bool, String> {
    let profile = args.profile()?;
    let target = args.target()?;
    let s = generate(profile, args.seed()?, &args.options()?);
    if args.differential()? {
        return Ok(match differential(&s) {
            Comparison::Agree => {
                println!("agree: {} ops", s.ops.len());
                true
            }
            Comparison::Skipped => {
                println!("not compared: the scenario holds ops only the gateway has");
                true
            }
            Comparison::Diverged(d) => {
                println!("{}: {d}", d.signature());
                false
            }
        });
    }
    let result = if args.flags.contains_key("trace") {
        run_traced_on(&s, target)
    } else {
        run_on(&s, target)
    };
    match result {
        Ok(r) => {
            println!("pass: {} ops, digest {:02x?}", r.ops, &r.digest[..8]);
            Ok(true)
        }
        Err(f) => {
            println!("{}: {f}", f.signature());
            Ok(false)
        }
    }
}

fn cmd_shrink(args: &Args) -> Result<bool, String> {
    let profile = args.profile()?;
    let target = args.target()?;
    let s = generate(profile, args.seed()?, &args.options()?);
    let id = args
        .flags
        .get("id")
        .map(String::as_str)
        .unwrap_or("NEW-000");
    if args.differential()? {
        let Comparison::Diverged(d) = differential(&s) else {
            println!("seed agrees or is not compared; nothing to shrink");
            return Ok(true);
        };
        let kind = d.op_kind;
        let small = minimize(
            &s,
            |c| matches!(differential(c), Comparison::Diverged(e) if e.op_kind == kind),
        );
        let Comparison::Diverged(d2) = differential(&small) else {
            return Err("a minimized scenario stopped diverging".to_string());
        };
        println!("{} ops -> {} ops", s.ops.len(), small.ops.len());
        println!("{}: {d2}", d2.signature());
        let check = "assert_eq!(sl_hunt::differential::differential(&s), sl_hunt::differential::Comparison::Agree)";
        println!("{}", small.to_test_for(id, "diverged", check));
        return Ok(false);
    }
    let Err(f) = run_on(&s, target) else {
        println!("seed passes; nothing to shrink");
        return Ok(true);
    };
    let (small, f2) = shrink_on(&s, &f, target);
    println!("{} ops -> {} ops", s.ops.len(), small.ops.len());
    println!("{}: {f2}", f2.signature());
    println!(
        "{}",
        small.to_test_for(id, &f2.invariant.to_string(), check_call(target))
    );
    Ok(false)
}
