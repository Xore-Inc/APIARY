//! Ported from ip-enrichment-worker/tail.go: offset-persisted incremental
//! file reads so a worker restart resumes where it left off (no re-shipped
//! duplicates, no silently-skipped lines while it was down), and a
//! rename-based log rotation (the file now shorter than the last offset)
//! resumes from byte 0 of the fresh file instead of erroring or blocking.

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// The most one `read_new_lines` call takes from a file.
const MAX_READ_BYTES: u64 = 8 * 1024 * 1024;

pub fn load_offset(state_path: &Path) -> Option<i64> {
    let raw = fs::read_to_string(state_path).ok()?;
    raw.trim().parse::<i64>().ok()
}

pub fn save_offset(state_path: &Path, offset: i64) -> std::io::Result<()> {
    fs::write(state_path, offset.to_string())
}

/// Reads every complete (newline-terminated) line from `path` starting at
/// `offset`. A trailing partial line is left unconsumed so the next call
/// re-reads it whole once it's complete. Returns `(lines, new_offset)`.
pub fn read_new_lines(path: &Path, offset: i64) -> std::io::Result<(Vec<Vec<u8>>, i64)> {
    let meta = fs::metadata(path)?;
    let mut offset = offset;
    if (meta.len() as i64) < offset {
        offset = 0;
    }

    let mut f = fs::File::open(path)?;
    if offset > 0 {
        f.seek(SeekFrom::Start(offset as u64))?;
    }
    // #4410: read a bounded chunk per call instead of everything after the
    // offset. A backlog (the worker restarted, or a sensor wrote a burst) used
    // to be read whole, copied line by line and enriched in one tick: several
    // times the backlog's size resident at once, in a container limited to
    // 256 MiB. The rest is picked up on the next ticks. A line longer than the
    // chunk is still read whole (the chunk grows until it holds a newline).
    let mut data = Vec::new();
    (&mut f).take(MAX_READ_BYTES).read_to_end(&mut data)?;
    while !data.contains(&b'\n') && (data.len() as u64) >= MAX_READ_BYTES {
        let before = data.len();
        (&mut f).take(MAX_READ_BYTES).read_to_end(&mut data)?;
        if data.len() == before {
            break;
        }
    }

    let last = match data.iter().rposition(|&b| b == b'\n') {
        Some(idx) => idx,
        None => return Ok((Vec::new(), offset)),
    };
    let complete = &data[..=last];
    let new_offset = offset + complete.len() as i64;
    let lines = complete
        .split(|&b| b == b'\n')
        .map(|l| {
            let start = l.iter().position(|&b| !b.is_ascii_whitespace()).unwrap_or(l.len());
            let end = l.iter().rposition(|&b| !b.is_ascii_whitespace()).map(|i| i + 1).unwrap_or(0);
            if start < end { l[start..end].to_vec() } else { Vec::new() }
        })
        .filter(|l| !l.is_empty())
        .collect();
    Ok((lines, new_offset))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn reads_only_complete_lines_and_leaves_partial_unconsumed() {
        let dir = std::env::temp_dir().join(format!("ip-enrich-tail-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("f.json");
        fs::write(&path, b"{\"a\":1}\n{\"a\":2}\nparti").unwrap();
        let (lines, offset) = read_new_lines(&path, 0).unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], b"{\"a\":1}");
        // offset stops before the trailing partial line
        let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(f, "al").unwrap();
        let (lines2, _offset2) = read_new_lines(&path, offset).unwrap();
        assert_eq!(lines2.len(), 1);
        assert_eq!(lines2[0], b"partial");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_backlog_is_read_in_bounded_chunks_and_nothing_is_lost() {
        let dir = std::env::temp_dir().join(format!("ip-enrich-tail-test3-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("f.json");
        // ~20 MiB of 1 KiB lines: more than two chunks.
        let line = format!("{{\"k\":\"{}\"}}\n", "x".repeat(1000));
        let total = 20_000;
        let mut body = String::new();
        for _ in 0..total {
            body.push_str(&line);
        }
        fs::write(&path, body).unwrap();
        let mut offset = 0;
        let mut seen = 0;
        let mut calls = 0;
        loop {
            let (lines, next) = read_new_lines(&path, offset).unwrap();
            if lines.is_empty() {
                break;
            }
            assert!(lines.iter().map(|l| l.len() as u64 + 1).sum::<u64>() <= MAX_READ_BYTES);
            seen += lines.len();
            offset = next;
            calls += 1;
        }
        assert_eq!(seen, total);
        assert!(calls >= 3, "a 20 MiB backlog takes several bounded reads, got {calls}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_line_longer_than_one_chunk_is_still_read_whole() {
        let dir = std::env::temp_dir().join(format!("ip-enrich-tail-test4-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("f.json");
        let long = "y".repeat(MAX_READ_BYTES as usize + 1000);
        fs::write(&path, format!("{long}\nnext\n")).unwrap();
        let (lines, _) = read_new_lines(&path, 0).unwrap();
        assert_eq!(lines.len(), 1 + 1);
        assert_eq!(lines[0].len(), long.len());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn resumes_from_zero_when_file_shrank_below_offset() {
        let dir = std::env::temp_dir().join(format!("ip-enrich-tail-test2-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("f.json");
        fs::write(&path, b"short\n").unwrap();
        let (lines, _offset) = read_new_lines(&path, 1000).unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0], b"short");
        fs::remove_dir_all(&dir).ok();
    }
}
