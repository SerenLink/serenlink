//! What is recorded of what SignalK says: the rules (spec 5.2), the values (5.4), the sources
//! (5.5) and the anchors (6).
use proptest::prelude::*;
use serde_json::{Value as Json, json};
use sl_plugin::intake::{Counts, Intake, Out};
use sl_plugin::policy::{ALARM, Limiter, POSITION, Rule, SENSOR, STATE, UNNAMED, rule};
use sl_plugin::{
    delta,
    settings::{SCHEMA, Settings},
};
use sl_proto::block::{Define, TimeAnchor};
use sl_proto::ids::Class;
use sl_proto::record::Kind;
use sl_proto::value::Value;

const OWN: &str = "vessels.urn:mrn:signalk:uuid:own";
const UTC: u64 = 1_800_000_000_000;

#[derive(Default)]
struct Seen {
    samples: Vec<(Class, String, u64, bool, u64, Value)>,
    anchors: Vec<(u64, u64, bool)>,
    /// The unit that each sample's definition gives.
    units: Vec<String>,
    /// The path and the kind that it gives.
    kinds: Vec<(String, Kind)>,
}

impl Out for Seen {
    fn sample(&mut self, class: Class, d: &Define, force: bool, now_ms: u64, value: Value) {
        self.samples
            .push((class, d.path.clone(), d.source, force, now_ms, value));
        self.units.push(d.unit.clone());
        self.kinds.push((d.path.clone(), d.kind));
    }
    fn anchor(&mut self, a: TimeAnchor) {
        self.anchors.push((a.mono_ms, a.utc_ms, a.valid));
    }
}

struct Boat {
    intake: Intake,
    seen: Seen,
}

impl Boat {
    fn new() -> Self {
        Self {
            intake: Intake::new(OWN.into(), 0),
            seen: Seen::default(),
        }
    }
    fn say(&mut self, now: u64, source: &str, path: &str, value: Json) {
        let text = json!({"context": OWN, "updates": [
            {"$source": source, "values": [{"path": path, "value": value}]}
        ]});
        self.text(now, &text.to_string());
    }
    fn text(&mut self, now: u64, text: &str) {
        self.intake.delta(text, now, UTC + now, &mut self.seen);
    }
    fn tick(&mut self, now: u64) {
        self.intake.tick(now, &mut self.seen);
    }
    /// Time and value of every sample of a path.
    fn of(&self, path: &str) -> Vec<(u64, Value)> {
        let of = self.seen.samples.iter().filter(|s| s.1 == path);
        of.map(|s| (s.4, s.5.clone())).collect()
    }
}

fn blob(text: &str) -> Value {
    Value::Blob(text.as_bytes().to_vec())
}

#[test]
fn each_path_has_its_rule() {
    let cases: &[(Rule, &[&str])] = &[
        (
            ALARM,
            &["notifications.mob", "notifications.navigation.position"],
        ),
        (POSITION, &["navigation.position"]),
        (Rule::Time, &["navigation.datetime"]),
        (
            Rule::Drop,
            &[
                "navigation.gnss.satellitesInView",
                "electrical.batteries.1.capacity.consumedCharge",
                "electrical.solar.1.totalPanelPower",
                "electrical.solar.1.totalPanelCurrent",
                "electrical.chargers.1.modeNumber",
                "electrical.chargers.1.chargingModeNumber",
                "propulsion.port.engineStatus1",
                "propulsion.port.rawTemperature",
                "propulsion.port.diagnosticCodes",
                "propulsion.port.lastError",
                "propulsion.port.faultCode",
            ],
        ),
        (
            STATE,
            &[
                // The names of equipment, and of the point the boat is going to.
                "electrical.batteries.1.name",
                "propulsion.port.name",
                "sails.inventory.genoa.name",
                "sensors.gps.name",
                "tanks.fuel.0.name",
                "steering.autopilot.name",
                "navigation.courseRhumbline.nextPoint.name",
                "electrical.batteries.1.capacity.stateOfCharge",
                "electrical.batteries.1.capacity.dischargedEnergy",
                "electrical.batteries.1.lifetimeDischarge",
                "electrical.chargers.1.chargingMode",
                "electrical.inverters.1.mode",
                "electrical.inverters.1.operatingState",
                "electrical.solar.1.systemYield",
                "electrical.solar.1.yieldToday",
                "electrical.solar.1.yieldYesterday",
                "electrical.switches.1.state",
                "propulsion.port.state",
                "propulsion.port.transmission.gear",
                "steering.rudderAngle",
                "steering.autopilot.target.headingTrue",
                "navigation.state",
                "navigation.courseRhumbline.nextPoint.position",
                "navigation.course.nextPoint",
                "navigation.course.previousPoint",
                "navigation.course.activeRoute",
                "navigation.courseRhumbline.activeRoute.startTime",
            ],
        ),
        (
            SENSOR,
            &[
                "navigation.speedOverGround",
                "navigation.courseOverGroundTrue",
                "navigation.courseRhumbline.nextPoint.distance",
                "navigation.courseRhumbline.nextPoint.bearingTrue",
                "navigation.courseRhumbline.nextPoint.velocityMadeGood",
                "navigation.courseRhumbline.nextPoint.timeToGo",
                "navigation.courseRhumbline.activeRoute.estimatedTimeOfArrival",
                "navigation.course.calcValues.bearingTrue",
                "electrical.batteries.1.voltage",
                "electrical.batteries.1.current",
                "electrical.batteries.1.temperature",
                "electrical.solar.1.panelPower",
                "electrical.alternators.1.fieldCurrent",
                "environment.wind.speedApparent",
                "propulsion.port.revolutions",
                // The rest of their groups: neither a mode nor a state.
                "propulsion.port.runTime",
                "navigation.gnss.satellites",
                "navigation.magneticVariation",
                "navigation.trip.log",
                // Words that only hold "raw" and "fault".
                "propulsion.port.currentDraw",
                "propulsion.port.defaultSpeed",
                "tanks.fuel.0.currentLevel",
                // Not equipment, but the rest of their groups.
                "environment.inside.saloon.name",
                "navigation.destination.name",
            ],
        ),
        (
            UNNAMED,
            &[
                "communication.crewNames",
                "communication.skipperName",
                // A name that can be a person's.
                "name",
                "communication.crew.0.name",
                "design.aisShipType.name",
                "myplugin.guest.name",
                "electrical.batteries.1.ownerName",
                "design.draft",
                "electrical.batteries.1.recharge",
                "sails.area",
                // Not the paths they look like.
                "electrical.batteries.1.commode",
                "myplugin.navigation.position",
            ],
        ),
    ];
    for (want, paths) in cases {
        for path in *paths {
            assert_eq!(rule(path), *want, "{path}");
        }
    }
}

#[test]
fn each_kind_of_value_is_recorded_as_the_spec_says() {
    let mut b = Boat::new();
    let long = "x".repeat(4_100);
    let cases = [
        ("environment.a", json!(1.5), Some(Value::F64(1.5))),
        ("environment.b", json!(true), Some(Value::Bool(true))),
        ("environment.c", json!("on"), Some(blob("\"on\""))),
        ("environment.d", json!([1, 2]), Some(blob("[1,2]"))),
        ("environment.e", Json::Null, Some(blob("null"))),
        ("environment.f", json!(long), None),
        ("other.number", json!(3), Some(Value::F64(3.0))),
        ("other.text", json!("private"), None),
        ("other.object", json!({"a": 1}), None),
        ("other.null", Json::Null, None),
    ];
    for (path, value, want) in cases {
        b.say(0, "s", path, value);
        assert_eq!(b.of(path), Vec::from_iter(want.map(|v| (0, v))), "{path}");
    }
    let want = Counts {
        paths_dropped: 2,
        values_refused: 1,
        over_limit: 0,
        contested: 0,
    };
    assert_eq!(b.intake.counts(), want);
    let dropped = b.intake.take_newly_dropped();
    assert_eq!(dropped, ["other.text", "other.object"]);
    b.say(0, "s", "other.text", json!("again"));
    assert!(b.intake.take_newly_dropped().is_empty());
}

#[test]
fn a_name_is_recorded_of_equipment_only() {
    let mut b = Boat::new();
    b.say(0, "s", "tanks.fuel.0.name", json!("Main"));
    b.say(0, "s", "communication.crew.0.name", json!("private"));
    assert_eq!(b.of("tanks.fuel.0.name"), [(0, blob("\"Main\""))]);
    assert_eq!(b.of("communication.crew.0.name"), []);
    assert_eq!(b.intake.counts().paths_dropped, 1);
}

#[test]
fn each_number_has_the_kind_of_its_path() {
    let cases: &[(Kind, &[&str])] = &[
        (
            Kind::WrappingAngle,
            &[
                "navigation.headingTrue",
                "navigation.headingMagnetic",
                "navigation.headingCompass",
                "steering.autopilot.target.headingTrue",
                "navigation.courseOverGroundTrue",
                "navigation.courseOverGroundMagnetic",
                "navigation.courseRhumbline.bearingTrackTrue",
                "navigation.courseGreatCircle.bearingTrackMagnetic",
                "navigation.courseRhumbline.nextPoint.bearingTrue",
                "navigation.courseGreatCircle.nextPoint.bearingMagnetic",
                "environment.wind.directionTrue",
                "environment.wind.directionMagnetic",
                "environment.current.setTrue",
                "environment.current.setMagnetic",
                "performance.tackTrue",
                "performance.tackMagnetic",
            ],
        ),
        (
            Kind::SignedAngle,
            &[
                "environment.wind.angleApparent",
                "environment.wind.angleTrueGround",
                "environment.wind.angleTrueWater",
                "steering.autopilot.target.windAngleApparent",
                "steering.autopilot.target.windAngleTrue",
                "steering.rudderAngle",
                "steering.rudderAngleTarget",
                "navigation.leewayAngle",
                "performance.leeway",
                "propulsion.port.drive.thrustAngle",
                "navigation.magneticVariation",
                "navigation.magneticDeviation",
                "performance.targetAngle",
                "performance.beatAngle",
                "performance.gybeAngle",
                "navigation.attitude.roll",
                "navigation.attitude.pitch",
            ],
        ),
        (
            Kind::Linear,
            &[
                "navigation.speedOverGround",
                // Widths and rates, though in radians.
                "environment.wind.directionChangeAlarm",
                "steering.autopilot.deadZone",
                "steering.autopilot.backlash",
                "navigation.rateOfTurn",
                // Not the names they look like.
                "navigation.magneticVariationAgeOfService",
                "performance.beatAngleVelocityMadeGood",
                "performance.gybeAngleTargetSpeed",
                "navigation.headingTrue.max",
                // The propeller's pitch is a length.
                "propulsion.port.drive.propeller.pitch",
            ],
        ),
    ];
    let mut b = Boat::new();
    for (want, paths) in cases {
        for path in *paths {
            b.say(0, "s", path, json!(1));
            let given = b.seen.kinds.last().unwrap();
            assert_eq!(given, &((*path).to_string(), *want));
        }
    }
}

#[test]
fn only_a_number_is_an_angle() {
    let mut b = Boat::new();
    let path = "navigation.headingTrue";
    let at = json!({"latitude": 50.0, "longitude": -4.0});
    b.say(0, "s", "navigation.position", at);
    for (now, value) in [(0, json!(1)), (3_000, json!(true)), (6_000, json!("north"))] {
        b.say(now, "s", path, value);
    }
    b.say(9_000, "s", path, Json::Null);
    b.say(12_000, "s", path, json!(2));
    let kinds: Vec<Kind> = b.seen.kinds.iter().map(|(_, kind)| *kind).collect();
    let (line, angle) = (Kind::Linear, Kind::WrappingAngle);
    assert_eq!(kinds, [line, angle, line, line, line, angle]);
}

#[test]
fn a_position_is_in_range_and_not_zero() {
    let mut b = Boat::new();
    let at = |lat: f64, lon: f64| json!({"latitude": lat, "longitude": lon});
    let path = "navigation.position";
    b.say(0, "gps", path, at(0.0, 0.0));
    b.say(1_000, "gps", path, at(50.0, 0.0));
    b.say(2_000, "gps", path, at(91.0, 1.0));
    b.say(3_000, "gps", path, json!({"latitude": 1.0}));
    assert_eq!(b.of(path), []);
    assert_eq!(b.intake.counts().values_refused, 2);
    b.say(4_000, "gps", path, at(50.123_456_78, -4.2));
    let want = Value::Position {
        lat_e7: 501_234_568,
        lon_e7: -42_000_000,
    };
    assert_eq!(b.of(path), [(4_000, want)]);
}

#[test]
fn only_the_own_vessel_is_recorded() {
    let mut b = Boat::new();
    for (context, n) in [
        ("vessels.urn:mrn:imo:mmsi:244000000", 0),
        ("atons.urn:mrn:imo:mmsi:992000000", 0),
        ("vessels.self", 1),
        (OWN, 2),
    ] {
        let text = json!({"context": context, "updates": [
            {"$source": "s", "values": [{"path": "environment.a", "value": n}]}
        ]});
        b.text(n * 10_000, &text.to_string());
        assert_eq!(b.of("environment.a").len() as u64, n, "{context}");
    }
    for broken in [
        "",
        "{",
        "[]",
        "{\"updates\":7}",
        "{\"updates\":[{\"values\":[{}]}]}",
    ] {
        b.text(50_000, broken);
    }
    assert_eq!(b.seen.samples.len(), 2);
}

#[test]
fn the_last_value_is_kept_until_its_time_comes() {
    let mut b = Boat::new();
    let path = "environment.a";
    for (now, v) in [(0, 1), (500, 2), (900, 3)] {
        b.say(now, "s", path, json!(v));
    }
    b.tick(1_999);
    assert_eq!(b.of(path), [(0, Value::F64(1.0))]);
    b.tick(2_100);
    b.tick(9_000);
    assert_eq!(b.of(path), [(0, Value::F64(1.0)), (2_100, Value::F64(3.0))]);
}

#[test]
fn a_null_is_recorded_at_once_and_once_and_ends_what_waited() {
    let mut b = Boat::new();
    let path = "environment.a";
    b.say(0, "s", path, json!(1));
    b.say(500, "s", path, json!(2));
    b.say(600, "s", path, Json::Null);
    b.say(700, "s", path, Json::Null);
    b.tick(5_000);
    assert_eq!(b.of(path), [(0, Value::F64(1.0)), (600, blob("null"))]);
    // The same number as before the null is news: the engine is told to take it.
    b.say(6_000, "s", path, json!(1));
    let last = b.seen.samples.last().unwrap();
    assert_eq!((last.3, last.4, &last.5), (true, 6_000, &Value::F64(1.0)));
}

/// A null does not wait, but it says nothing new when what came since the last one was held back.
#[test]
fn nulls_are_no_way_around_the_limit() {
    for path in ["environment.a", "navigation.position"] {
        let mut b = Boat::new();
        let value = match path {
            "environment.a" => json!(1),
            _ => json!({"latitude": 50.0, "longitude": -4.0}),
        };
        for i in 0..100 {
            b.say(i * 20, "s", path, value.clone());
            b.say(i * 20 + 10, "s", path, Json::Null);
        }
        b.tick(20_000);
        let of = b.of(path);
        assert!((2..=4).contains(&of.len()), "{path}: {}", of.len());
        assert_eq!(of.last().unwrap().1, blob("null"));
    }
}

#[test]
fn an_alarm_that_comes_and_goes_is_a_burst_too() {
    let mut b = Boat::new();
    let path = "notifications.a";
    for i in 0..100 {
        b.say(i * 100, "s", path, json!({"state": "alarm"}));
        b.say(i * 100 + 50, "s", path, Json::Null);
    }
    b.tick(20_000);
    // 20 changes in the first second, then the alarm once a second, and its end.
    let of = b.of(path);
    assert!((30..=40).contains(&of.len()), "{}", of.len());
    assert_eq!(of.last().unwrap().1, blob("null"));
}

#[test]
fn one_of_two_sources_without_a_name_is_followed_until_it_is_silent() {
    let mut b = Boat::new();
    let path = "environment.a";
    b.say(0, "one", path, json!(1));
    b.say(10_000, "two", path, json!(2));
    b.say(20_000, "one", path, json!(3));
    b.say(79_000, "two", path, json!(4));
    b.say(80_000, "two", path, json!(5));
    b.say(90_000, "one", path, json!(6));
    let values: Vec<u64> = b.of(path).iter().map(|(at, _)| *at).collect();
    assert_eq!(values, [0, 20_000, 80_000]);
    assert_eq!(b.intake.counts().contested, 1);
}

#[test]
fn sources_with_a_name_are_signals_of_their_own() {
    let mut b = Boat::new();
    for (now, name, v) in [(0, "c0a1", 1), (100, "c0a2", 2)] {
        let text = json!({"context": OWN, "updates": [{
            "source": {"label": "can0", "canName": name},
            "values": [{"path": "environment.a", "value": v}],
        }]});
        b.text(now, &text.to_string());
    }
    let sources: Vec<u64> = b.seen.samples.iter().map(|s| s.2).collect();
    assert_eq!(sources, [0xc0a1, 0xc0a2]);
    assert_eq!(b.intake.counts().contested, 0);
}

#[test]
fn what_signalk_repeats_at_a_start_is_dropped() {
    let mut b = Boat::new();
    let say = |b: &mut Boat, now: u64, stamp: &str, v: u64| {
        let text = json!({"context": OWN, "updates": [{
            "$source": "s", "timestamp": stamp,
            "values": [{"path": "environment.a", "value": v}],
        }]});
        b.text(now, &text.to_string());
    };
    // 1_800_000_000 s is 2027-01-15T08:00:00Z.
    say(&mut b, 1_000, "2027-01-15T07:58:00.000Z", 1);
    assert_eq!(b.of("environment.a"), []);
    say(&mut b, 2_000, "2027-01-15T07:59:30.000Z", 2);
    say(&mut b, 12_000, "2027-01-15T07:58:00.000Z", 3);
    assert_eq!(b.of("environment.a").len(), 2);
}

#[test]
fn an_anchor_needs_a_source_with_a_position() {
    let mut b = Boat::new();
    let time = "navigation.datetime";
    let clock = json!("2027-01-15T08:00:00Z");
    let at = json!({"latitude": 50.0, "longitude": -4.0});
    b.say(0, "clock", time, clock.clone());
    b.say(1_000, "gps", "navigation.position", at.clone());
    b.say(1_500, "clock", time, clock.clone());
    assert_eq!(b.seen.anchors, []);
    // Its fix is too old: given, as not valid, once in ten minutes.
    b.say(20_000, "gps", time, clock.clone());
    b.say(20_500, "gps", time, clock.clone());
    // That does not hold back the first valid one, which holds back both.
    b.say(21_000, "gps", "navigation.position", at.clone());
    b.say(22_000, "gps", time, clock.clone());
    b.say(23_000, "gps", time, clock.clone());
    b.say(621_999, "gps", time, clock.clone());
    b.say(621_999, "gps", "navigation.position", at);
    b.say(621_999, "gps", time, clock.clone());
    b.say(622_000, "gps", time, clock);
    b.say(1_300_000, "gps", time, json!("yesterday"));
    let want = [
        (20_000, UTC, false),
        (22_000, UTC, true),
        (622_000, UTC, true),
    ];
    assert_eq!(b.seen.anchors, want);
}

/// A receiver whose fix comes and goes: no ten minutes hold more than one anchor of each sort.
#[test]
fn an_anchor_of_each_sort_comes_once_in_ten_minutes() {
    let mut b = Boat::new();
    let clock = json!("2027-01-15T08:00:00Z");
    let at = json!({"latitude": 50.0, "longitude": -4.0});
    for i in 0..3_600 {
        let now = i * 1_000;
        // A fix for 20 s in each 50, but none from 1,200 s to 2,100 s.
        if i % 50 < 20 && !(1_200..2_100).contains(&i) {
            b.say(now, "gps", "navigation.position", at.clone());
        }
        b.say(now, "gps", "navigation.datetime", clock.clone());
    }
    let of = |valid: bool| {
        let of = b.seen.anchors.iter().filter(move |a| a.2 == valid);
        Vec::from_iter(of.map(|a| a.0 / 1_000))
    };
    // A valid one each ten minutes while there is a fix, and at once when it is back.
    assert_eq!(of(true), [0, 600, 2_100, 2_700, 3_300]);
    // One that is not valid only when none was given for ten minutes, of either sort.
    assert_eq!(of(false), [1_200, 1_800]);
}

#[test]
fn a_unit_comes_from_the_metadata() {
    let text = json!({"context": OWN, "updates": [{"meta": [
        {"path": "environment.a", "value": {"units": "K", "description": "x"}},
        {"path": "environment.b", "value": {}},
    ]}]});
    let parsed = delta::parse(&text.to_string(), OWN);
    assert_eq!(parsed.units, [("environment.a".into(), "K".into())]);
    // Without metadata there is none. What comes later counts from then on.
    let mut b = Boat::new();
    let at = json!({"latitude": 50.0, "longitude": -4.0});
    b.say(0, "s", "navigation.position", at);
    b.say(0, "s", "environment.a", json!(1));
    b.text(2_000, &text.to_string());
    b.say(2_000, "s", "environment.a", json!(2));
    assert_eq!(b.seen.units, ["", "", "K"]);
}

#[test]
fn signals_beyond_the_limit_are_counted() {
    let mut b = Boat::new();
    for i in 0..2_005 {
        b.say(0, "s", &format!("environment.n{i}"), json!(1));
    }
    assert_eq!(b.seen.samples.len(), 2_000);
    assert_eq!(b.intake.counts().over_limit, 5);
    b.say(5_000, "s", "environment.n1", json!(2));
    assert_eq!(b.seen.samples.len(), 2_001);
}

#[test]
fn a_burst_of_alarms_falls_to_one_a_second_and_keeps_the_last() {
    let mut b = Boat::new();
    let path = "notifications.a";
    for i in 0..100u64 {
        b.say(i * 50, "s", path, json!({"n": i}));
    }
    b.tick(6_000);
    let of = b.of(path);
    let at: Vec<u64> = of.iter().map(|(at, _)| *at).collect();
    let free = (0..20).map(|i| i * 50);
    let slowed = [1_950, 2_950, 3_950, 4_950];
    assert_eq!(at, Vec::from_iter(free.chain(slowed)));
    assert_eq!(of.last().unwrap().1, blob("{\"n\":99}"));
}

#[test]
fn settings_are_read_and_refused() {
    let ok = |t: &str| Settings::parse(t).unwrap();
    let default = ok("{}");
    assert_eq!((default.server, default.device_id), (None, None));
    assert_eq!(default.log_bytes, 1 << 30);
    let set = ok(
        r#"{"server":" Ingest.Example.com:8446 ","deviceId":"d1d1d1d1-d1d1-d1d1-d1d1-d1d1d1d1d1d1","logLimitMiB":16}"#,
    );
    assert_eq!(set.server, Some(("ingest.example.com".into(), 8446)));
    assert_eq!((set.device_id, set.log_bytes), (Some([0xd1; 16]), 16 << 20));
    let plain = ok(r#"{"server":"ingest.example.com"}"#);
    assert_eq!(plain.server, Some(("ingest.example.com".into(), 443)));
    for bad in [
        "",
        r#"{"server":"https://a.example.com"}"#,
        r#"{"server":"a.example.com:0"}"#,
        r#"{"server":"a.example.com:x"}"#,
        r#"{"deviceId":"d1"}"#,
        r#"{"logLimitMiB":1}"#,
        r#"{"logLimitMiB":"a lot"}"#,
    ] {
        assert!(Settings::parse(bad).is_err(), "{bad}");
    }
    let url = Settings::parse(r#"{"server":"https://a.example.com"}"#);
    assert!(url.unwrap_err().contains("without https://"));
    // The form that SignalK shows offers these fields and no other.
    let form: Json = serde_json::from_str(SCHEMA).unwrap();
    let fields: Vec<&String> = form["properties"].as_object().unwrap().keys().collect();
    assert_eq!(fields, ["deviceId", "logLimitMiB", "server"]);
}

proptest! {
    /// Whatever comes, and however often it is asked: never faster than the limit, in the order
    /// it came, and in the end the last value is out.
    #[test]
    fn a_limiter_keeps_its_rate_and_the_last_value(
        every in prop_oneof![Just(0u64), 500u64..5_000],
        steps in prop::collection::vec((0u64..1_500, prop::option::of(0u8..6)), 1..200),
    ) {
        let mut limit = Limiter::new(every);
        let (mut now, mut last, mut out) = (0, None, Vec::new());
        for (wait, value) in steps {
            now += wait;
            let given = match value {
                Some(v) => {
                    last = Some(Value::F64(f64::from(v)));
                    limit.take(Value::F64(f64::from(v)), now)
                }
                None => limit.due(now),
            };
            out.extend(given.map(|v| (now, v)));
        }
        out.extend(limit.due(now + 10_000).map(|v| (now + 10_000, v)));
        prop_assert!(!limit.is_pending());
        prop_assert_eq!(out.last().map(|(_, v)| v.clone()), last);
        for w in out.windows(2) {
            prop_assert!(w[1].0 - w[0].0 >= every);
        }
        // Without a limit of its own: 20 changes, then one a second.
        for w in out.windows(31) {
            let changes = w.windows(2).all(|p| p[0].1 != p[1].1);
            prop_assert!(!changes || w[30].0 - w[0].0 >= 9_000);
        }
    }

    #[test]
    fn a_time_is_read_as_it_is_written(s in 0u64..4_102_444_800, ms in 0u64..1_000) {
        // Days to a date, by the calendar and not by the same arithmetic.
        let (mut days, mut y) = (s / 86_400, 1970);
        let leap = |y: u64| y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400));
        while days >= 365 + u64::from(leap(y)) {
            days -= 365 + u64::from(leap(y));
            y += 1;
        }
        let mut m = 0;
        let lengths = [31, 28 + u64::from(leap(y)), 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        while days >= lengths[m] {
            days -= lengths[m];
            m += 1;
        }
        let (h, min, sec) = (s / 3_600 % 24, s / 60 % 60, s % 60);
        let text = format!("{y:04}-{:02}-{:02}T{h:02}:{min:02}:{sec:02}.{ms:03}Z", m + 1, days + 1);
        prop_assert_eq!(delta::utc_ms(&text), Some(s * 1_000 + ms));
        prop_assert_eq!(delta::utc_ms(&text[..text.len() - 1]), None);
    }

    /// Nothing SignalK can say stops the plugin.
    #[test]
    fn no_text_panics(text in ".{0,200}", path in "[a-zA-Z.]{0,30}", n in any::<f64>()) {
        let mut b = Boat::new();
        b.text(0, &text);
        b.say(1, &text, &path, json!(n));
        b.say(2, &text, &path, json!(text));
    }
}
