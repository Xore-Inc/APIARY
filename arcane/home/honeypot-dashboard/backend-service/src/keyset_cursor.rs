//! Keyset cursors for the dashboard's paged lists (apiary-dashboard#579).
//!
//! A list page answers `next` and `prev`: opaque cursors that name the row a
//! page continues from (its sort key) and the row's position. The next page
//! starts after that row, wherever it has moved since; the position is only
//! used when the row has left the list, and for the "51–100 of N" text.
//!
//! These cursors carry sort values and a count, nothing that opens data: the
//! handler that reads one applies the caller's own scope as it would without
//! it. They do not expire (unlike the point-in-time cursors of
//! `store_window`), so a cursor in a page's URL keeps working.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The most characters a cursor may have: a few sort values and a count.
const MAX_LEN: usize = 2048;

/// What a malformed cursor is answered with (400).
pub const CURSOR_REFUSED: &str = "cursor is not a cursor from this list";

/// Which side of the named row the page lies on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Dir {
    /// The rows after the named row (the next page).
    #[serde(rename = "a")]
    After,
    /// The rows before the named row (the previous page).
    #[serde(rename = "b")]
    Before,
}

/// A decoded cursor: the direction, the named row's sort key and its position
/// in the list (0-based) when the cursor was made.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyCursor {
    #[serde(rename = "d")]
    pub dir: Dir,
    #[serde(rename = "k")]
    pub key: Vec<Value>,
    #[serde(rename = "o")]
    pub at: usize,
}

/// The cursor text for a page that continues from the row `key` at `at`.
pub fn encode(dir: Dir, key: Vec<Value>, at: usize) -> String {
    let bytes = serde_json::to_vec(&KeyCursor { dir, key, at }).unwrap_or_default();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The cursor a caller sent; an empty one is none.
pub fn decode(text: Option<&str>) -> Result<Option<KeyCursor>, String> {
    let Some(text) = text.map(str::trim).filter(|t| !t.is_empty()) else {
        return Ok(None);
    };
    if text.len() > MAX_LEN {
        return Err(CURSOR_REFUSED.into());
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text.as_bytes())
        .map_err(|_| CURSOR_REFUSED.to_string())?;
    let cursor: KeyCursor =
        serde_json::from_slice(&bytes).map_err(|_| CURSOR_REFUSED.to_string())?;
    if cursor.key.is_empty() || cursor.key.len() > 4 {
        return Err(CURSOR_REFUSED.into());
    }
    Ok(Some(cursor))
}

/// One page of a list held in memory: rows `start..end`, and the cursors of
/// the pages beside it.
#[derive(Debug, Clone, PartialEq)]
pub struct Window {
    pub start: usize,
    pub end: usize,
    pub next: Option<String>,
    pub prev: Option<String>,
}

impl Window {
    /// The 1-based page number the window starts on, for a pager that counts.
    pub fn page(&self, size: usize) -> usize {
        self.start.div_ceil(size.max(1)) + 1
    }
}

/// The page of `len` rows that `cursor` (or else the 1-based `page`) selects,
/// `size` rows at most. `key_of(i)` is row i's sort key: the cursor's row is
/// found by its key, so a page continues from the same row after rows were
/// added above it; a row that has left the list falls back to its position.
pub fn window(
    len: usize,
    size: usize,
    cursor: Option<&KeyCursor>,
    page: Option<usize>,
    key_of: impl Fn(usize) -> Vec<Value>,
) -> Window {
    let size = size.max(1);
    let found = |c: &KeyCursor| (0..len).find(|&i| key_of(i) == c.key);
    let (start, end) = match cursor {
        Some(c) if c.dir == Dir::After => {
            let start = found(c).map(|i| i + 1).unwrap_or(c.at + 1).min(len);
            (start, (start + size).min(len))
        }
        Some(c) => {
            let end = found(c).unwrap_or(c.at).min(len);
            let start = end.saturating_sub(size);
            // The first page stays a full page.
            (start, if start == 0 { size.min(len) } else { end })
        }
        None => {
            let pages = len.div_ceil(size).max(1);
            let start = (page.unwrap_or(1).clamp(1, pages) - 1) * size;
            (start, (start + size).min(len))
        }
    };
    let next = (end < len && end > 0).then(|| encode(Dir::After, key_of(end - 1), end - 1));
    let prev = (start > 0).then(|| encode(Dir::Before, key_of(start), start));
    Window {
        start,
        end,
        next,
        prev,
    }
}

/// What a pager needs, the same on every list that uses it: the page, the
/// pages, the rows the pages reach (`total`), the cursors and the text.
pub fn paging(page: usize, size: usize, start: usize, shown: usize, total: usize, cursors: (Option<String>, Option<String>)) -> Value {
    serde_json::json!({
        "page": page,
        "pages": total.div_ceil(size.max(1)).max(1),
        "size": size,
        "total": total,
        "next": cursors.0,
        "prev": cursors.1,
        "range_text": range_text(start, shown, total),
    })
}

/// The "51–100 of 1,234" text of a window, or nothing for an empty list.
pub fn range_text(start: usize, shown: usize, total: usize) -> String {
    if total == 0 || shown == 0 {
        return String::new();
    }
    format!(
        "{}–{} of {}",
        crate::display::count((start + 1) as u64),
        crate::display::count((start + shown) as u64),
        crate::display::count(total as u64)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn keys(n: usize) -> impl Fn(usize) -> Vec<Value> {
        move |i| vec![json!(n - i), json!(format!("id{i}"))]
    }

    #[test]
    fn a_cursor_round_trips_and_junk_is_refused() {
        let text = encode(Dir::After, vec![json!(5), json!("x")], 4);
        let cursor = decode(Some(&text)).unwrap().unwrap();
        assert_eq!(
            cursor,
            KeyCursor {
                dir: Dir::After,
                key: vec![json!(5), json!("x")],
                at: 4
            }
        );
        assert_eq!(decode(Some("")).unwrap(), None);
        assert_eq!(decode(None).unwrap(), None);
        assert_eq!(decode(Some("!!")).unwrap_err(), CURSOR_REFUSED);
        let empty =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"d":"a","k":[],"o":0}"#);
        assert!(decode(Some(&empty)).is_err());
        assert!(decode(Some(&"a".repeat(MAX_LEN + 1))).is_err());
    }

    #[test]
    fn next_and_prev_walk_the_list_both_ways() {
        let key = keys(120);
        let first = window(120, 50, None, None, &key);
        assert_eq!(
            (first.start, first.end, first.prev.is_none()),
            (0, 50, true)
        );
        let second = window(
            120,
            50,
            decode(first.next.as_deref()).unwrap().as_ref(),
            None,
            &key,
        );
        assert_eq!((second.start, second.end), (50, 100));
        assert_eq!(second.page(50), 2);
        let third = window(
            120,
            50,
            decode(second.next.as_deref()).unwrap().as_ref(),
            None,
            &key,
        );
        assert_eq!(
            (third.start, third.end, third.next.is_none()),
            (100, 120, true)
        );
        let back = window(
            120,
            50,
            decode(third.prev.as_deref()).unwrap().as_ref(),
            None,
            &key,
        );
        assert_eq!((back.start, back.end), (50, 100));
        let home = window(
            120,
            50,
            decode(back.prev.as_deref()).unwrap().as_ref(),
            None,
            &key,
        );
        assert_eq!((home.start, home.end, home.prev.is_none()), (0, 50, true));
    }

    #[test]
    fn a_page_continues_from_its_row_after_rows_are_added_above() {
        let before = window(100, 10, None, None, keys(100));
        // Five newer rows arrive: every old row moves down five places.
        let moved = |i: usize| {
            if i < 5 {
                vec![json!(200 + i), json!(format!("new{i}"))]
            } else {
                keys(100)(i - 5)
            }
        };
        let next = window(
            105,
            10,
            decode(before.next.as_deref()).unwrap().as_ref(),
            None,
            moved,
        );
        assert_eq!((next.start, next.end), (15, 25));
    }

    #[test]
    fn a_vanished_row_falls_back_to_its_position_and_a_page_number_still_works() {
        let gone = encode(Dir::After, vec![json!("nope")], 19);
        let w = window(
            100,
            10,
            decode(Some(&gone)).unwrap().as_ref(),
            None,
            keys(100),
        );
        assert_eq!((w.start, w.end), (20, 30));
        let paged = window(100, 10, None, Some(3), keys(100));
        assert_eq!((paged.start, paged.end), (20, 30));
        let past = window(100, 10, None, Some(99), keys(100));
        assert_eq!((past.start, past.end), (90, 100));
        assert_eq!(range_text(20, 10, 100), "21–30 of 100");
        assert_eq!(range_text(0, 0, 0), "");
    }
}
