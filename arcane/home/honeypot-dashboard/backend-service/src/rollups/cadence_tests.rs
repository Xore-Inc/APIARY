use super::*;

#[test]
fn deadlines_rebase_after_overload_without_a_burst() {
    let seconds = Span::from_secs;
    let interval = seconds(300);
    assert_eq!(cycle_pause(interval, seconds(100)), seconds(200));
    assert_eq!(cycle_pause(interval, seconds(650)), seconds(30));
    assert_eq!(cycle_pause(Span::ZERO, seconds(1)), seconds(1));
    assert_eq!(history_budget(seconds(40), seconds(1)), seconds(10));
    assert_eq!(history_budget(interval, seconds(740)), seconds(10));
    assert_eq!(history_budget(interval, seconds(750)), Span::ZERO);
    assert_eq!(history_budget(interval, seconds(1000)), Span::ZERO);
}

#[derive(Debug)]
struct Trial {
    p95_age: u64,
    expired: usize,
    backfilled: usize,
}

// One read per page every 10s after the first old cycle. All history
// initially missing. Four serial 10s pages, 50s recent, 320s geo and
// 10s per historical hour. Page 1 fails on its third refresh.
fn simulate(legacy: bool) -> Trial {
    let interval = Span::from_secs(300);
    let mut publications = [const { Vec::new() }; 4];
    let mut backfilled = 0;
    let mut start = 0;
    let mut cycle = 0;
    while start < 5700 {
        let mandatory = 410;
        let budget = if legacy {
            u64::MAX
        } else {
            history_budget(interval, Span::from_secs(mandatory)).as_secs()
        };
        let mut history = 0;
        for _ in 0..BACKFILL_PER_CYCLE {
            if history >= budget || start + mandatory + history + 10 > 5700 {
                break;
            }
            history += 10;
            backfilled += 1;
        }
        let first = start + if legacy { 370 + history } else { 0 };
        for (page, writes) in publications.iter_mut().enumerate() {
            if page != 1 || cycle != 2 {
                writes.push(first + page as u64 * 10);
            }
        }
        let work = Span::from_secs(mandatory + history);
        let pause = if legacy {
            interval
        } else {
            cycle_pause(interval, work)
        };
        start += (work + pause).as_secs();
        cycle += 1;
    }

    let mut ages = Vec::new();
    for writes in publications {
        for read in (950..5700).step_by(10) {
            // The previous document remains visible until publication.
            let generated = writes.iter().rev().find(|&&t| t + 10 <= read).unwrap();
            ages.push(read - generated);
        }
    }
    ages.sort_unstable();
    Trial {
        p95_age: ages[(ages.len() * 95).div_ceil(100) - 1],
        expired: ages
            .iter()
            .filter(|&&age| age > crate::page_rollup::MAX_AGE_SECS)
            .count(),
        backfilled,
    }
}

#[test]
fn slow_geo_and_one_failed_refresh_with_missing_history() {
    let before = simulate(true);
    let after = simulate(false);
    println!("old {before:?}, new {after:?}");
    assert!(before.p95_age > crate::page_rollup::MAX_AGE_SECS);
    assert!(after.p95_age < crate::page_rollup::MAX_AGE_SECS);
    assert!(after.expired > 0 && after.expired < before.expired);
    assert!(after.backfilled > 0);
}
