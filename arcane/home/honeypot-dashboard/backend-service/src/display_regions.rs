//! Display regions (apiary-dashboard#596): a record page's sections written
//! out for the dashboard, which renders them as they come and computes
//! nothing. A region is a titled panel holding facts (label and value),
//! paragraphs, tables (columns and rows of strings) and lists; a region with
//! no record carries the sentence that says so instead. The payload static
//! analysis and the payload run view answer in this shape.

use serde::Serialize;

#[derive(Serialize, Debug, Clone, PartialEq, Default)]
pub struct Fact {
    pub label: String,
    pub value: String,
    /// Shown in a monospace face (hashes, addresses, names from the sample).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub code: bool,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Column {
    pub key: &'static str,
    pub label: &'static str,
    /// `end` for numbers, `start` otherwise.
    pub align: &'static str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub code: bool,
    /// `fill` takes the remaining width; `narrow` is sized to short values.
    pub width: &'static str,
}

impl Column {
    pub fn text(key: &'static str, label: &'static str) -> Self {
        Column { key, label, align: "start", code: false, width: "fill" }
    }
    pub fn code(key: &'static str, label: &'static str) -> Self {
        Column { key, label, align: "start", code: true, width: "fill" }
    }
    pub fn narrow(key: &'static str, label: &'static str) -> Self {
        Column { key, label, align: "start", code: false, width: "narrow" }
    }
    pub fn number(key: &'static str, label: &'static str) -> Self {
        Column { key, label, align: "end", code: false, width: "narrow" }
    }
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Row {
    pub id: String,
    pub cells: serde_json::Map<String, serde_json::Value>,
}

impl Row {
    /// A row from `(column key, text)` pairs; `id` is unique within its table.
    pub fn new(id: impl Into<String>, cells: Vec<(&'static str, String)>) -> Self {
        Row {
            id: id.into(),
            cells: cells.into_iter().map(|(key, text)| (key.to_string(), serde_json::Value::String(text))).collect(),
        }
    }
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Table {
    pub id: String,
    pub caption: String,
    pub columns: Vec<Column>,
    pub rows: Vec<Row>,
    /// What the table leaves out, e.g. "200 of 13,837 kept by the analyzer".
    #[serde(skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// Shown instead of the rows when there are none.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub empty: String,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct List {
    pub id: String,
    pub caption: String,
    pub items: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub code: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub empty: String,
}

/// A page of a long table, turned by a query parameter of the same request.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Pager {
    /// The query parameter that selects the page.
    pub param: &'static str,
    pub page: usize,
    pub pages: usize,
    pub size: usize,
    pub total: usize,
    /// "101–200 of 1,234 strings".
    pub range_text: String,
}

#[derive(Serialize, Debug, Clone, PartialEq, Default)]
pub struct Region {
    pub id: &'static str,
    pub title: String,
    /// What the region shows and where it comes from.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Set when there is no record for the region: the sentence that says so.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub empty: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub facts: Vec<Fact>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub text: Vec<String>,
    /// A preformatted block (a hex dump), shown as it is.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub code_block: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tables: Vec<Table>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<List>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pager: Option<Pager>,
}

impl Region {
    pub fn new(id: &'static str, title: impl Into<String>) -> Self {
        Region { id, title: title.into(), ..Default::default() }
    }

    /// A region with no record: its title and the sentence that says why.
    pub fn absent(id: &'static str, title: impl Into<String>, empty: impl Into<String>) -> Self {
        Region { id, title: title.into(), empty: empty.into(), ..Default::default() }
    }

    pub fn description(mut self, text: impl Into<String>) -> Self {
        self.description = text.into();
        self
    }

    /// A region that holds only empty tables and lists says so in `empty`, one
    /// sentence with what was looked for, so it reads as one line (#450).
    pub fn empty_in_a_line(mut self) -> Self {
        let holds = !self.facts.is_empty()
            || !self.text.is_empty()
            || !self.code_block.is_empty()
            || self.tables.iter().any(|table| !table.rows.is_empty())
            || self.lists.iter().any(|list| !list.items.is_empty());
        if holds || !self.empty.is_empty() || (self.tables.is_empty() && self.lists.is_empty()) {
            return self;
        }
        let tables = self.tables.drain(..).map(|t| (t.caption, t.empty, t.note));
        let lists = self.lists.drain(..).map(|l| (l.caption, l.empty, l.note));
        self.empty = tables
            .chain(lists)
            .flat_map(|(caption, empty, note)| {
                let caption = if caption.is_empty() { caption } else { format!("{caption}:") };
                [caption, if empty.is_empty() { "None.".into() } else { empty }, note]
            })
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        self.pager = None;
        self
    }

    pub fn fact(&mut self, label: &str, value: impl Into<String>) {
        self.facts.push(Fact { label: label.into(), value: value.into(), code: false });
    }

    pub fn code_fact(&mut self, label: &str, value: impl Into<String>) {
        self.facts.push(Fact { label: label.into(), value: value.into(), code: true });
    }
}

impl Table {
    pub fn new(id: impl Into<String>, caption: impl Into<String>, columns: Vec<Column>, rows: Vec<Row>) -> Self {
        Table { id: id.into(), caption: caption.into(), columns, rows, note: String::new(), empty: String::new() }
    }

    pub fn note(mut self, note: impl Into<String>) -> Self {
        self.note = note.into();
        self
    }

    pub fn empty(mut self, empty: impl Into<String>) -> Self {
        self.empty = empty.into();
        self
    }
}

impl List {
    pub fn new(id: impl Into<String>, caption: impl Into<String>, items: Vec<String>, code: bool) -> Self {
        List { id: id.into(), caption: caption.into(), items, code, note: String::new(), empty: String::new() }
    }

    pub fn note(mut self, note: impl Into<String>) -> Self {
        self.note = note.into();
        self
    }

    pub fn empty(mut self, empty: impl Into<String>) -> Self {
        self.empty = empty.into();
        self
    }
}

/// "200 of 13,837 kept by the analyzer" when a list was cut short, else "".
pub fn kept_note(shown: usize, total: u64, by: &str) -> String {
    if total as usize > shown {
        format!("{} of {} kept by {by}", crate::display::count(shown as u64), crate::display::count(total))
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_region_of_empty_parts_says_so_in_one_line() {
        let mut region = Region::new("floss", "FLOSS");
        region.lists.push(List::new("stack", "Stack strings", vec![], true).empty("None."));
        region.lists.push(List::new("decoded", "Decoded strings", vec![], true));
        let told = region.clone().empty_in_a_line();
        assert_eq!(told.empty, "Stack strings: None. Decoded strings: None.");
        assert!(told.lists.is_empty());
        // One filled part, a fact or a sentence of its own: left as it is.
        region.lists[1].items.push("http://x".into());
        assert_eq!(region.clone().empty_in_a_line(), region);
        let absent = Region::absent("capa", "Capabilities", "No record.");
        assert_eq!(absent.clone().empty_in_a_line(), absent);
        assert_eq!(Region::new("a", "A").empty_in_a_line().empty, "");
    }

    #[test]
    fn a_region_serializes_only_what_it_holds() {
        let mut region = Region::new("file", "File");
        region.code_fact("SHA-256", "ab");
        let value = serde_json::to_value(&region).unwrap();
        assert_eq!(value, json!({"id": "file", "title": "File", "facts": [{"label": "SHA-256", "value": "ab", "code": true}]}));
        let absent = serde_json::to_value(Region::absent("capa", "Capabilities", "No capa run.")).unwrap();
        assert_eq!(absent, json!({"id": "capa", "title": "Capabilities", "empty": "No capa run."}));
    }

    #[test]
    fn rows_carry_their_cells_by_column_key() {
        let row = Row::new("r1", vec![("name", "UPX".into()), ("size", "1,024".into())]);
        assert_eq!(serde_json::to_value(row).unwrap(), json!({"id": "r1", "cells": {"name": "UPX", "size": "1,024"}}));
    }

    #[test]
    fn kept_note_names_a_cut_list_only() {
        assert_eq!(kept_note(200, 13_837, "FLOSS"), "200 of 13,837 kept by FLOSS");
        assert_eq!(kept_note(3, 3, "FLOSS"), "");
    }
}
