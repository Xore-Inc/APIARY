//! Run options for dynamic-analysis runs (APIARY #4102, phase 1).
//!
//! The per-route capability list in this module is the one source of truth:
//! the analyzer registry serves it to the dashboard (an option the route cannot
//! honour is shown disabled, with its reason), and `normalize` refuses any
//! option the chosen route does not support. Each supported option names the
//! runner that honours it; the runners read the normalized options from the
//! request marker, see `marker_body`.
//!
//! Privacy and retention are run-level (`RunPrivacy`), not per analyzer.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const LINUX_ROUTE: &str = "linux-sandbox";
pub const CAPE_ROUTE: &str = "cape";
pub const WINDOWS_ROUTE: &str = "windows-sandbox";
pub const GHOSTS_ROUTE: &str = "windows-ghosts";

pub const MAX_COMMAND_LINE: usize = 512;
pub const MAX_AUTO_DELETE_DAYS: u32 = 365;
/// The host deadline for one Linux guest (run-linux-sample.sh) is 240 s, and
/// the window has to end before it with room for capture and export.
const LINUX_HARD_MAX_SECONDS: u32 = 200;
/// CAPE's own worker budget (cape-worker.py ANALYSIS_TIMEOUT) is 1200 s.
const CAPE_HARD_MAX_SECONDS: u32 = 600;
const MIN_SECONDS: u32 = 30;

/// Per-analyzer options. Blank strings and zero mean "the route default"; the
/// normalized value written to the run never keeps a blank.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct RunOptions {
    pub duration_seconds: u32,
    pub start_location: String,
    pub change_extension: bool,
    pub hide_source: bool,
    pub command_line: String,
    pub browser: String,
    pub auto_confirm_uac: bool,
    pub elevate: bool,
    pub software_set: String,
    pub locale: String,
    pub interactivity: String,
}

/// Run-level privacy and retention, from the dialog's privacy section.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct RunPrivacy {
    pub visibility: String,
    pub auto_delete_days: u32,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Capability {
    pub option: &'static str,
    pub supported: bool,
    pub reason: String,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    pub id: &'static str,
    pub label: &'static str,
    pub supported: bool,
    pub reason: String,
}

/// One route's full option surface, served to the dashboard as JSON.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct RouteSpec {
    pub route: &'static str,
    pub duration_default_seconds: u32,
    pub duration_max_seconds: u32,
    pub duration_min_seconds: u32,
    pub capabilities: Vec<Capability>,
    pub start_locations: Vec<Choice>,
    pub interactivity: Vec<Choice>,
    pub locales: Vec<Choice>,
    pub command_line_pe_only: bool,
}

/// Duration bounds from server config. Unset or unparsable env falls back to
/// the built-in defaults; the hard maxima above always win.
pub fn duration_bounds(route: &str) -> (u32, u32) {
    let (default_key, max_key, default_value, max_value, hard) = match route {
        LINUX_ROUTE => ("RUN_DURATION_LINUX_DEFAULT_SECONDS", "RUN_DURATION_LINUX_MAX_SECONDS", 120, 200, LINUX_HARD_MAX_SECONDS),
        _ => ("RUN_DURATION_CAPE_DEFAULT_SECONDS", "RUN_DURATION_CAPE_MAX_SECONDS", 120, 300, CAPE_HARD_MAX_SECONDS),
    };
    let read = |key: &str, fallback: u32| {
        std::env::var(key).ok().and_then(|v| v.trim().parse::<u32>().ok()).unwrap_or(fallback)
    };
    let max = read(max_key, max_value).clamp(MIN_SECONDS, hard);
    let default = read(default_key, default_value).clamp(MIN_SECONDS, max);
    (default, max)
}

fn cap(option: &'static str, supported: bool, reason: &str) -> Capability {
    Capability { option, supported, reason: reason.to_string() }
}

fn choice(id: &'static str, label: &'static str, supported: bool, reason: &str) -> Choice {
    Choice { id, label, supported, reason: reason.to_string() }
}

/// The spec for a route, or `None` when the route takes no run options (the
/// deterministic, Ghidra and Rev·Deck analyzers never detonate).
pub fn route_spec(route: &str) -> Option<RouteSpec> {
    let (default, max) = duration_bounds(route);
    match route {
        LINUX_ROUTE => Some(RouteSpec {
            route: LINUX_ROUTE,
            duration_default_seconds: default,
            duration_max_seconds: max,
            duration_min_seconds: MIN_SECONDS,
            capabilities: vec![
                cap("duration", true, ""),
                cap("start_location", true, ""),
                cap("change_extension", true, ""),
                cap("hide_source", true, ""),
                cap("command_line", true, ""),
                cap("browser", false, "Browser runs for URLs arrive with URL mode (phase 6)."),
                cap("auto_confirm_uac", false, "Linux guests have no UAC prompt."),
                cap("elevate", true, ""),
                cap("software_set", false, "The Linux base image has one software set; more sets come with the image phase."),
                cap("locale", false, "Only the base image locale is installed; other locales need a base image change first."),
                cap("interactivity", false, "The Linux sandbox has no automated interaction module yet."),
            ],
            start_locations: vec![
                choice("home", "User home", true, ""),
                choice("desktop", "Desktop", true, ""),
                choice("downloads", "Downloads", true, ""),
                choice("appdata", "AppData (~/.config)", true, ""),
                choice("temp", "Temp (/tmp)", true, ""),
                choice("system", "Windows dir equivalent (/usr/local/bin, needs elevate)", true, ""),
                choice("root", "Root drive (/)", true, ""),
            ],
            interactivity: vec![choice("default", "Not available", false, "The Linux sandbox has no automated interaction module yet.")],
            locales: vec![choice("default", "Base image locale", true, "")],
            command_line_pe_only: false,
        }),
        CAPE_ROUTE => Some(RouteSpec {
            route: CAPE_ROUTE,
            duration_default_seconds: default,
            duration_max_seconds: max,
            duration_min_seconds: MIN_SECONDS,
            capabilities: vec![
                cap("duration", true, ""),
                cap("start_location", true, ""),
                cap("change_extension", true, ""),
                cap("hide_source", true, ""),
                cap("command_line", true, ""),
                cap("browser", false, "Browser runs for URLs arrive with URL mode (phase 6)."),
                cap("auto_confirm_uac", false, "CAPE's human module does not answer UAC prompts."),
                cap("elevate", false, "CAPE runs the sample under the analyst account; there is no per-run elevation option."),
                cap("software_set", false, "The CAPE golden image has one software set."),
                cap("locale", false, "The CAPE golden image is en-US and CAPE has no locale option."),
                cap("interactivity", true, ""),
            ],
            start_locations: vec![
                choice("default", "CAPE default", true, ""),
                choice("appdata", "AppData", true, ""),
                choice("desktop", "Desktop", false, "CAPE's exe package only supports AppData (option appdata)."),
                choice("user_home", "User home", false, "CAPE's exe package only supports AppData (option appdata)."),
                choice("downloads", "Downloads", false, "CAPE's exe package only supports AppData (option appdata)."),
                choice("temp", "Temp", false, "CAPE's exe package only supports AppData (option appdata)."),
                choice("windows", "Windows dir", false, "CAPE's exe package only supports AppData (option appdata)."),
                choice("root", "Root drive", false, "CAPE's exe package only supports AppData (option appdata)."),
            ],
            interactivity: vec![
                choice("automated", "Automated interaction (CAPE human module)", true, ""),
                choice("off", "No interaction (nohuman)", true, ""),
            ],
            locales: vec![choice("default", "Golden image locale (en-US)", true, "")],
            command_line_pe_only: true,
        }),
        WINDOWS_ROUTE | GHOSTS_ROUTE => Some(RouteSpec {
            route: if route == GHOSTS_ROUTE { GHOSTS_ROUTE } else { WINDOWS_ROUTE },
            duration_default_seconds: default,
            duration_max_seconds: max,
            duration_min_seconds: MIN_SECONDS,
            capabilities: [
                "duration", "start_location", "change_extension", "hide_source", "command_line", "browser",
                "auto_confirm_uac", "elevate", "software_set", "locale", "interactivity",
            ]
            .into_iter()
            .map(|option| cap(option, false, "This route is not wired to run options yet (phase 1 covers the Linux sandbox and CAPE)."))
            .collect(),
            start_locations: vec![choice("default", "Route default", false, "Not wired yet.")],
            interactivity: vec![choice("default", "Route default", false, "Not wired yet.")],
            locales: vec![choice("default", "Route default", false, "Not wired yet.")],
            command_line_pe_only: false,
        }),
        _ => None,
    }
}

/// The spec as JSON for the registry; `null` for routes without run options.
pub fn spec_json(route: &str) -> Value {
    route_spec(route).map(|spec| json!(spec)).unwrap_or(Value::Null)
}

fn capability<'a>(spec: &'a RouteSpec, option: &str) -> Option<&'a Capability> {
    spec.capabilities.iter().find(|c| c.option == option)
}

/// Splits a command line into argv the way the runners do (see
/// `split_command_line` in guest-runner and cape-worker): whitespace
/// separates arguments, single or double quotes group, and backslashes are
/// refused so the two sides cannot disagree about escaping.
pub fn split_command_line(line: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_arg = false;
    let mut quote: Option<char> = None;
    for ch in line.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => current.push(ch),
            None if ch == '\'' || ch == '"' => {
                quote = Some(ch);
                in_arg = true;
            }
            None if ch.is_whitespace() => {
                if in_arg {
                    args.push(std::mem::take(&mut current));
                    in_arg = false;
                }
            }
            None => {
                current.push(ch);
                in_arg = true;
            }
        }
    }
    if quote.is_some() {
        return Err("command line has an unclosed quote".into());
    }
    if in_arg {
        args.push(current);
    }
    Ok(args)
}

fn check_command_line(line: &str) -> Result<(), String> {
    if line.chars().count() > MAX_COMMAND_LINE {
        return Err(format!("command line is longer than {MAX_COMMAND_LINE} characters"));
    }
    if line.chars().any(|c| c.is_control()) {
        return Err("command line may not contain control characters".into());
    }
    if line.contains('\\') {
        return Err("command line may not contain backslashes".into());
    }
    split_command_line(line).map(|_| ())
}

/// Validates one analyzer's options against its route and the sample.
/// Returns the normalized options (blanks filled with the route defaults).
pub fn normalize(route: &str, pe_executable: bool, raw: RunOptions) -> Result<RunOptions, String> {
    let Some(spec) = route_spec(route) else {
        // A route with no run options accepts none: a non-default value here is a
        // client mistake, not something to silently drop.
        if raw != RunOptions::default() {
            return Err(format!("{route} takes no run options"));
        }
        return Ok(RunOptions::default());
    };
    let mut options = raw;

    // Blanks become route defaults.
    if options.duration_seconds == 0 {
        options.duration_seconds = spec.duration_default_seconds;
    }
    if options.start_location.trim().is_empty() {
        options.start_location = spec.start_locations[0].id.to_string();
    }
    if options.interactivity.trim().is_empty() {
        options.interactivity = spec.interactivity[0].id.to_string();
    }
    if options.locale.trim().is_empty() {
        options.locale = "default".into();
    }
    if options.software_set.trim().is_empty() {
        options.software_set = "default".into();
    }
    if options.browser.trim().is_empty() {
        options.browser = "none".into();
    }
    options.command_line = options.command_line.trim().to_string();
    options.start_location = options.start_location.trim().to_string();
    options.interactivity = options.interactivity.trim().to_string();
    options.locale = options.locale.trim().to_string();
    options.software_set = options.software_set.trim().to_string();
    options.browser = options.browser.trim().to_string();

    // Every option the route cannot honour must be left at its neutral value.
    let refuse = |option: &str, why: &str| -> String {
        let reason = capability(&spec, option).map(|c| c.reason.clone()).unwrap_or_default();
        format!("{option} is not supported on {route}: {}{}", why, if reason.is_empty() { String::new() } else { format!(" ({reason})") })
    };
    let supported = |option: &str| capability(&spec, option).map(|c| c.supported).unwrap_or(false);

    if options.duration_seconds < spec.duration_min_seconds || options.duration_seconds > spec.duration_max_seconds {
        return Err(format!(
            "duration_seconds must be between {} and {} on {route}",
            spec.duration_min_seconds, spec.duration_max_seconds
        ));
    }
    if !supported("start_location") {
        if options.start_location != spec.start_locations[0].id {
            return Err(refuse("start_location", "not available"));
        }
    } else {
        match spec.start_locations.iter().find(|c| c.id == options.start_location) {
            Some(c) if c.supported => {}
            Some(c) => return Err(format!("start location {} is not available on {route}: {}", c.label, c.reason)),
            None => return Err(format!("unknown start location {}", options.start_location)),
        }
    }
    // CAPE's exe package reads the appdata option; its DLL package does not, so
    // AppData on a DLL would be accepted and then ignored. Refuse it instead.
    if route == CAPE_ROUTE && options.start_location == "appdata" && !pe_executable {
        return Err("start location AppData applies to PE executables only on cape".into());
    }
    // Locations that only root can write need elevate (the guest copies the
    // sample there as root only when elevate is on).
    if matches!(options.start_location.as_str(), "system" | "root") && !options.elevate {
        return Err(format!("start location {} needs elevate on {route}", options.start_location));
    }
    if options.change_extension && !supported("change_extension") {
        return Err(refuse("change_extension", "not available"));
    }
    if options.hide_source && !supported("hide_source") {
        return Err(refuse("hide_source", "not available"));
    }
    if !options.command_line.is_empty() {
        if !supported("command_line") {
            return Err(refuse("command_line", "not available"));
        }
        if spec.command_line_pe_only && !pe_executable {
            return Err(format!("command line on {route} applies to PE executables only"));
        }
        // CAPE's option string is comma-separated key=value pairs, so a comma in
        // the argument would be read as a new option.
        if route == CAPE_ROUTE && options.command_line.contains(',') {
            return Err("command line on cape may not contain commas (CAPE splits its options on commas)".into());
        }
        check_command_line(&options.command_line)?;
    }
    if options.browser != "none" {
        return Err("browser runs arrive with URL mode (phase 6); leave browser at none".into());
    }
    if options.auto_confirm_uac && !supported("auto_confirm_uac") {
        return Err(refuse("auto_confirm_uac", "not available"));
    }
    if options.elevate && !supported("elevate") {
        return Err(refuse("elevate", "not available"));
    }
    if options.software_set != "default" {
        return Err(refuse("software_set", "not available"));
    }
    if options.locale != "default" {
        return Err(refuse("locale", "not available"));
    }
    if !supported("interactivity") {
        if options.interactivity != spec.interactivity[0].id {
            return Err(refuse("interactivity", "not available"));
        }
    } else if !spec.interactivity.iter().any(|c| c.id == options.interactivity && c.supported) {
        return Err(format!("unknown interactivity {}", options.interactivity));
    }
    Ok(options)
}

/// Validates run-level privacy. link and public are refused: they need
/// unauthenticated access, which the authorization matrix does not allow.
pub fn normalize_privacy(raw: RunPrivacy) -> Result<RunPrivacy, String> {
    let visibility = match raw.visibility.trim() {
        "" | "only_me" => "only_me".to_string(),
        "team" => "team".to_string(),
        "link" | "public" => {
            return Err(format!(
                "visibility {} is not available: it needs unauthenticated access; team and only-me are supported",
                raw.visibility.trim()
            ))
        }
        other => return Err(format!("unknown visibility {other}")),
    };
    if raw.auto_delete_days > MAX_AUTO_DELETE_DAYS {
        return Err(format!("auto_delete_days must be between 0 and {MAX_AUTO_DELETE_DAYS} (0 keeps the run)"));
    }
    Ok(RunPrivacy { visibility, auto_delete_days: raw.auto_delete_days })
}

/// The body written into the request marker. The host reads `options` and
/// nothing else; `version` lets the runners refuse a shape they do not know.
pub fn marker_body(route: &str, hash: &str, options: &RunOptions) -> String {
    json!({
        "version": 1,
        "route": route,
        "sha256": hash,
        "options": options,
    })
    .to_string()
}

/// Expiry for a run created now, or "" when the run is kept.
pub fn expires_at(now: chrono::DateTime<chrono::Utc>, days: u32) -> String {
    if days == 0 {
        String::new()
    } else {
        (now + chrono::Duration::days(i64::from(days))).to_rfc3339()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn linux_raw() -> RunOptions {
        RunOptions::default()
    }

    #[test]
    fn blanks_take_route_defaults() {
        let out = normalize(LINUX_ROUTE, false, linux_raw()).expect("defaults validate");
        assert_eq!(out.duration_seconds, duration_bounds(LINUX_ROUTE).0);
        assert_eq!(out.start_location, "home");
        assert_eq!(out.browser, "none");
        assert_eq!(out.locale, "default");
        assert_eq!(out.software_set, "default");
    }

    #[test]
    fn duration_is_bounded_by_the_route() {
        let mut raw = linux_raw();
        raw.duration_seconds = 500;
        assert!(normalize(LINUX_ROUTE, false, raw.clone()).is_err());
        raw.duration_seconds = 10;
        assert!(normalize(LINUX_ROUTE, false, raw.clone()).is_err());
        raw.duration_seconds = 90;
        assert_eq!(normalize(LINUX_ROUTE, false, raw).unwrap().duration_seconds, 90);
    }

    #[test]
    fn unsupported_options_are_refused_with_the_reason() {
        let raw = RunOptions { auto_confirm_uac: true, ..Default::default() };
        let err = normalize(LINUX_ROUTE, false, raw).unwrap_err();
        assert!(err.contains("auto_confirm_uac") && err.contains("UAC"), "{err}");
        let raw = RunOptions { elevate: true, ..Default::default() };
        assert!(normalize(CAPE_ROUTE, true, raw).is_err());
        let raw = RunOptions { locale: "de_DE.UTF-8".into(), ..Default::default() };
        assert!(normalize(CAPE_ROUTE, true, raw).is_err());
    }

    #[test]
    fn cape_start_location_is_appdata_or_default_only() {
        let appdata = RunOptions { start_location: "appdata".into(), ..Default::default() };
        assert!(normalize(CAPE_ROUTE, true, appdata).is_ok());
        let desktop = RunOptions { start_location: "desktop".into(), ..Default::default() };
        assert!(normalize(CAPE_ROUTE, true, desktop).is_err());
    }

    #[test]
    fn cape_command_line_needs_a_pe_executable() {
        let raw = RunOptions { command_line: "--flag value".into(), ..Default::default() };
        assert!(normalize(CAPE_ROUTE, false, raw.clone()).is_err());
        assert!(normalize(CAPE_ROUTE, true, raw).is_ok());
    }

    #[test]
    fn command_line_rules() {
        assert_eq!(split_command_line(r#"a "b c" 'd e'"#).unwrap(), vec!["a", "b c", "d e"]);
        assert!(split_command_line("a 'unclosed").is_err());
        let raw = RunOptions { command_line: "C:\\temp\\x".into(), ..Default::default() };
        assert!(normalize(LINUX_ROUTE, false, raw).is_err());
        let raw = RunOptions { command_line: "x\ny".into(), ..Default::default() };
        assert!(normalize(LINUX_ROUTE, false, raw).is_err());
    }

    #[test]
    fn browser_is_refused_until_phase_six() {
        let raw = RunOptions { browser: "chrome".into(), ..Default::default() };
        assert!(normalize(LINUX_ROUTE, false, raw).is_err());
    }

    #[test]
    fn non_sandbox_routes_take_no_options() {
        assert!(normalize("deterministic", false, RunOptions::default()).is_ok());
        let raw = RunOptions { duration_seconds: 60, ..Default::default() };
        assert!(normalize("ghidra", false, raw).is_err());
    }

    #[test]
    fn privacy_refuses_link_and_public() {
        for visibility in ["link", "public"] {
            let raw = RunPrivacy { visibility: visibility.into(), auto_delete_days: 0 };
            assert!(normalize_privacy(raw).is_err());
        }
        let ok = normalize_privacy(RunPrivacy { visibility: "team".into(), auto_delete_days: 7 }).unwrap();
        assert_eq!(ok.visibility, "team");
        assert!(normalize_privacy(RunPrivacy { visibility: String::new(), auto_delete_days: 400 }).is_err());
    }

    #[test]
    fn cape_appdata_is_refused_for_a_dll() {
        let appdata = RunOptions { start_location: "appdata".into(), ..Default::default() };
        assert!(normalize(CAPE_ROUTE, false, appdata.clone()).is_err(), "a DLL is not an exe");
        assert!(normalize(CAPE_ROUTE, true, appdata).is_ok());
    }

    #[test]
    fn windows_routes_are_not_wired_yet() {
        let spec = route_spec(WINDOWS_ROUTE).unwrap();
        assert!(spec.capabilities.iter().all(|c| !c.supported));
    }
}
