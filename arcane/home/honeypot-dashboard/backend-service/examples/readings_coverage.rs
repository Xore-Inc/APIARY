//! How many stored events get a reading, per sensor (#5133).
//!
//! Reads event documents (`_source`, one JSON object per line) from standard
//! input and runs them through the same code the event list uses. Prints
//! counts only: no recorded text, no address.
//!
//! ```text
//! cargo run --example readings_coverage < sample.ndjson
//! ```
use std::collections::BTreeMap;
use std::io::BufRead;

fn main() {
    // sensor -> (events, with a reading); and per event name the same.
    let mut sensors: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut names: BTreeMap<(String, String), (u64, u64)> = BTreeMap::new();
    let (mut all, mut read) = (0u64, 0u64);
    let mut spent = std::time::Duration::ZERO;
    for line in std::io::stdin().lock().lines() {
        let Ok(src) = serde_json::from_str::<serde_json::Value>(&line.unwrap_or_default()) else {
            continue;
        };
        let row = apiary_backend::events::row_from_source(&src);
        let hp = &src["honeypot"];
        // The cost of the rules alone, on top of a row that exists anyway.
        let started = std::time::Instant::now();
        std::hint::black_box(apiary_backend::readings::for_event(
            &row.sensor,
            hp,
            &row.detail,
        ));
        spent += started.elapsed();
        let name = ["eventid", "event", "origin"]
            .iter()
            .find_map(|key| hp[*key].as_str())
            .unwrap_or("(no event name)")
            .to_string();
        let hit = u64::from(row.reading.is_some());
        all += 1;
        read += hit;
        let sensor = sensors.entry(row.sensor.clone()).or_default();
        sensor.0 += 1;
        sensor.1 += hit;
        let entry = names.entry((row.sensor, name)).or_default();
        entry.0 += 1;
        entry.1 += hit;
    }
    let percent = |part: u64, whole: u64| {
        if whole == 0 {
            0.0
        } else {
            100.0 * part as f64 / whole as f64
        }
    };
    println!(
        "{:<28} {:>9} {:>9} {:>7}",
        "sensor", "events", "read", "share"
    );
    for (sensor, (events, with)) in &sensors {
        println!(
            "{sensor:<28} {events:>9} {with:>9} {:>6.1}%",
            percent(*with, *events)
        );
    }
    println!(
        "{:<28} {all:>9} {read:>9} {:>6.1}%",
        "all",
        percent(read, all)
    );
    println!(
        "\nrules: {:.2} microseconds per event on average",
        spent.as_secs_f64() * 1e6 / all.max(1) as f64
    );
    println!("\nmost frequent event names without a reading:");
    let mut open: Vec<_> = names
        .iter()
        .filter(|(_, (events, with))| events > with)
        .collect();
    open.sort_by_key(|(_, (events, with))| std::cmp::Reverse(events - with));
    for ((sensor, name), (events, with)) in open.into_iter().take(25) {
        println!("{:>9}  {sensor} {name}", events - with);
    }
}
