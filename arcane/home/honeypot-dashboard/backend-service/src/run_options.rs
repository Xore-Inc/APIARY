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
/// The Windows runner's detonation window, bounded below the child's
/// 1800 s workbench timeout with room for boot, collection and export.
const WINDOWS_HARD_MAX_SECONDS: u32 = 900;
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
    /// #4102 phase 3: how the guest reaches the network. Blank means isolated.
    pub network_mode: String,
    /// Decrypt the guest's HTTPS with the sandbox's interception CA (guarded
    /// mode only; the mitm mode intercepts by definition).
    pub tls_intercept: bool,
    /// Exit country for the tor mode, a two-letter code or "any".
    pub tor_exit_country: String,
    /// #4227: which guest OS image runs the sample. Blank means the route's
    /// default image; routes with one image accept only blank or "default".
    pub guest_image: String,
    /// #4220: stream the guest screen to the run's owner or an admin (live
    /// view) and record it for the report. Interactivity "live" additionally
    /// hands them mouse and keyboard.
    pub live_video: bool,
}

/// #4220: a recording without a run-level auto-delete is kept this long.
pub const RECORDING_DEFAULT_DAYS: i64 = 30;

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
    pub network_modes: Vec<Choice>,
    pub tor_countries: Vec<Choice>,
    /// #4227: the guest OS images, default first. A route with one image
    /// lists a single `default` choice.
    pub guest_images: Vec<Choice>,
}

/// #4220: the interactivity choice that hands mouse and keyboard to the analyst.
const LIVE_CONTROL_LABEL: &str = "Analyst control in the live view (needs live video)";

/// Network modes in the order the dialog lists them.
pub const NETWORK_MODES: &[(&str, &str)] = &[
    ("isolated", "Isolated (fake internet, no route out)"),
    ("fakenet", "Fake net (INetSim with catch-all)"),
    ("mitm", "HTTPS MITM (decrypted TLS on the fake internet)"),
    ("tor", "Tor (exit country choice)"),
    ("guarded", "Guarded internet (rate limits, abuse ports blocked)"),
    ("proxy", "Residential proxy / VPN (provider you configure)"),
];

/// Guest images of the Windows sandbox, default first (#4227). The host keeps
/// one golden image per id (`<id>-sandbox.qcow2`) and its probe reports each
/// one's readiness under `guest_images["windows-sandbox"]`.
pub const WINDOWS_GUEST_IMAGES: &[(&str, &str)] = &[
    ("win11", "Windows 11 Enterprise 26H2 (evaluation)"),
    ("win10", "Windows 10 22H2"),
    ("server2025", "Windows Server 2025 (evaluation)"),
];

/// The single image of a route that has only one.
fn single_image() -> Vec<Choice> {
    vec![choice("default", "Route image", true, "")]
}

/// True when the route has more than its single default image, so each
/// image's readiness comes from the host probe.
fn has_guest_images(route: &str) -> bool {
    route == WINDOWS_ROUTE
}

/// Exit countries the tor mode accepts. The host (netgw.py TOR_COUNTRIES) keeps
/// the same list and checks it again.
pub const TOR_COUNTRIES: &[&str] = &[
    "any", "at", "ca", "ch", "cz", "de", "es", "fi", "fr", "gb", "ie", "is", "it", "nl", "no", "pl", "ro", "se", "us",
];

fn network_choices(supported: bool, why: &str) -> Vec<Choice> {
    NETWORK_MODES
        .iter()
        .map(|(id, label)| choice(id, label, supported, if supported { "" } else { why }))
        .collect()
}

fn tor_country_choices() -> Vec<Choice> {
    TOR_COUNTRIES
        .iter()
        .map(|code| choice(code, if *code == "any" { "Any country" } else { code }, true, ""))
        .collect()
}

/// Duration bounds from server config. Unset or unparsable env falls back to
/// the built-in defaults; the hard maxima above always win.
pub fn duration_bounds(route: &str) -> (u32, u32) {
    let (default_key, max_key, default_value, max_value, hard) = match route {
        LINUX_ROUTE => ("RUN_DURATION_LINUX_DEFAULT_SECONDS", "RUN_DURATION_LINUX_MAX_SECONDS", 120, 200, LINUX_HARD_MAX_SECONDS),
        WINDOWS_ROUTE => ("RUN_DURATION_WINDOWS_DEFAULT_SECONDS", "RUN_DURATION_WINDOWS_MAX_SECONDS", 120, 600, WINDOWS_HARD_MAX_SECONDS),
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
                cap("interactivity", true, ""),
                cap("live_video", true, ""),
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
            interactivity: vec![
                choice("default", "No automated interaction (the Linux guest has no interaction module yet)", true, ""),
                choice("live", LIVE_CONTROL_LABEL, true, ""),
            ],
            locales: vec![choice("default", "Base image locale", true, "")],
            command_line_pe_only: false,
            network_modes: network_choices(true, ""),
            tor_countries: tor_country_choices(),
            guest_images: single_image(),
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
                cap("live_video", true, ""),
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
                choice("live", LIVE_CONTROL_LABEL, true, ""),
            ],
            locales: vec![choice("default", "Golden image locale (en-US)", true, "")],
            command_line_pe_only: true,
            network_modes: network_choices(true, ""),
            tor_countries: tor_country_choices(),
            guest_images: single_image(),
        }),
        WINDOWS_ROUTE => Some(RouteSpec {
            route: WINDOWS_ROUTE,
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
                cap("auto_confirm_uac", true, ""),
                cap("elevate", true, ""),
                cap("software_set", false, "One software set per guest image; pick the guest OS instead."),
                cap("locale", false, "The Windows images are en-US; other locales need an image rebuild."),
                cap("interactivity", true, ""),
                cap("live_video", true, ""),
            ],
            start_locations: vec![
                choice("downloads", "Downloads", true, ""),
                choice("desktop", "Desktop", true, ""),
                choice("user_home", "User home", true, ""),
                choice("appdata", "AppData (Roaming)", true, ""),
                choice("temp", "Temp (%TEMP%)", true, ""),
                choice("windows", "Windows dir (C:\\Windows, needs elevate)", true, ""),
                choice("root", "Root drive (C:\\, needs elevate)", true, ""),
            ],
            interactivity: vec![
                choice("automated", "Automated interaction (mouse, keyboard, dialog clicks)", true, ""),
                choice("off", "No interaction", true, ""),
                choice("live", LIVE_CONTROL_LABEL, true, ""),
            ],
            locales: vec![choice("default", "Image locale (en-US)", true, "")],
            command_line_pe_only: true,
            network_modes: network_choices(true, ""),
            tor_countries: tor_country_choices(),
            guest_images: WINDOWS_GUEST_IMAGES.iter().map(|(id, label)| choice(id, label, true, "")).collect(),
        }),
        // #4227 wires the Windows sandbox only; the WAN-permitted GHOSTS route
        // stays without run options until its own phase.
        GHOSTS_ROUTE => Some(RouteSpec {
            route: GHOSTS_ROUTE,
            duration_default_seconds: default,
            duration_max_seconds: max,
            duration_min_seconds: MIN_SECONDS,
            capabilities: [
                "duration", "start_location", "change_extension", "hide_source", "command_line", "browser",
                "auto_confirm_uac", "elevate", "software_set", "locale", "interactivity", "live_video",
            ]
            .into_iter()
            .map(|option| cap(option, false, "This route is not wired to run options yet (phase 1 covers the Linux sandbox and CAPE)."))
            .collect(),
            start_locations: vec![choice("default", "Route default", false, "Not wired yet.")],
            interactivity: vec![choice("default", "Route default", false, "Not wired yet.")],
            locales: vec![choice("default", "Route default", false, "Not wired yet.")],
            command_line_pe_only: false,
            network_modes: network_choices(false, "This route is not wired to run options yet."),
            tor_countries: tor_country_choices(),
            guest_images: single_image(),
        }),
        _ => None,
    }
}

/// The spec as JSON for the registry; `null` for routes without run options.
pub fn spec_json(route: &str) -> Value {
    route_spec(route).map(|spec| json!(spec)).unwrap_or(Value::Null)
}

/// What the host says about one network mode right now: supported with no
/// reason, or the reason it is refused. A missing, stale or silent probe is a
/// refusal, never a yes. Isolated needs nothing beyond the route being ready.
pub fn network_mode_status(
    route: &str,
    mode: &str,
    report: Option<&crate::analyzer_readiness::ReadinessReport>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), String> {
    if mode == "isolated" {
        return Ok(());
    }
    let Some(report) = report else {
        return Err("readiness probe has not reported on this host".into());
    };
    if !crate::analyzer_readiness::is_fresh(report, now) {
        return Err("readiness probe is stale".into());
    }
    match report.network_modes.get(route).and_then(|modes| modes.get(mode)) {
        None => Err("the host reports nothing for this network mode (netgw is not installed)".into()),
        Some(probe) if probe.ready => Ok(()),
        Some(probe) if probe.reason.trim().is_empty() => Err("not ready".into()),
        Some(probe) => Err(probe.reason.clone()),
    }
}

/// What the host says about one guest image right now. Routes with a single
/// image always pass; for the others a missing, stale or silent probe is a
/// refusal, as for network modes.
pub fn guest_image_status(
    route: &str,
    image: &str,
    report: Option<&crate::analyzer_readiness::ReadinessReport>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), String> {
    if !has_guest_images(route) {
        return Ok(());
    }
    let Some(report) = report else {
        return Err("readiness probe has not reported on this host".into());
    };
    if !crate::analyzer_readiness::is_fresh(report, now) {
        return Err("readiness probe is stale".into());
    }
    match report.guest_images.get(route).and_then(|images| images.get(image)) {
        None => Err("the host reports nothing for this guest image".into()),
        Some(probe) if probe.ready => Ok(()),
        Some(probe) if probe.reason.trim().is_empty() => Err("not ready".into()),
        Some(probe) => Err(probe.reason.clone()),
    }
}

/// `spec_json` with each network mode's and guest image's live status filled in.
pub fn spec_json_live(
    route: &str,
    report: Option<&crate::analyzer_readiness::ReadinessReport>,
    now: chrono::DateTime<chrono::Utc>,
) -> Value {
    let Some(mut spec) = route_spec(route) else {
        return Value::Null;
    };
    for entry in &mut spec.network_modes {
        if !entry.supported {
            continue;
        }
        if let Err(reason) = network_mode_status(route, entry.id, report, now) {
            entry.supported = false;
            entry.reason = reason;
        }
    }
    for entry in &mut spec.guest_images {
        if !entry.supported {
            continue;
        }
        if let Err(reason) = guest_image_status(route, entry.id, report, now) {
            entry.supported = false;
            entry.reason = reason;
        }
    }
    json!(spec)
}

/// Refuses a run whose network mode the host has not proven right now. Called
/// at run creation, after `normalize`, with the live probe report.
pub fn check_network_live(
    route: &str,
    options: &RunOptions,
    report: Option<&crate::analyzer_readiness::ReadinessReport>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), String> {
    if route_spec(route).is_none() {
        return Ok(());
    }
    let mode = if options.network_mode.is_empty() { "isolated" } else { options.network_mode.as_str() };
    network_mode_status(route, mode, report, now).map_err(|reason| format!("network mode {mode} is not available on {route}: {reason}"))
}

/// Refuses a run whose guest image the host has not reported ready right now.
/// Called at run creation, after `normalize`, with the live probe report.
pub fn check_guest_image_live(
    route: &str,
    options: &RunOptions,
    report: Option<&crate::analyzer_readiness::ReadinessReport>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), String> {
    let Some(spec) = route_spec(route) else {
        return Ok(());
    };
    let image = if options.guest_image.is_empty() { spec.guest_images[0].id } else { options.guest_image.as_str() };
    guest_image_status(route, image, report, now).map_err(|reason| format!("guest image {image} is not available on {route}: {reason}"))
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
    options.network_mode = options.network_mode.trim().to_string();
    if options.network_mode.is_empty() {
        options.network_mode = "isolated".into();
    }
    options.tor_exit_country = options.tor_exit_country.trim().to_lowercase();
    if options.tor_exit_country.is_empty() {
        options.tor_exit_country = "any".into();
    }
    options.guest_image = options.guest_image.trim().to_string();
    if options.guest_image.is_empty() {
        options.guest_image = spec.guest_images[0].id.to_string();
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
    // Locations that only root (Linux) or an administrator (Windows) can write
    // need elevate: the guest copies the sample there only when elevate is on.
    let needs_elevate = match route {
        WINDOWS_ROUTE => matches!(options.start_location.as_str(), "windows" | "root"),
        _ => matches!(options.start_location.as_str(), "system" | "root"),
    };
    if needs_elevate && !options.elevate {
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
    match spec.network_modes.iter().find(|c| c.id == options.network_mode) {
        Some(c) if c.supported => {}
        Some(c) => return Err(format!("network mode {} is not available on {route}: {}", c.label, c.reason)),
        None => return Err(format!("unknown network mode {}", options.network_mode)),
    }
    if options.tls_intercept && options.network_mode != "guarded" {
        return Err("tls_intercept applies to the guarded mode only (the mitm mode already intercepts; Tor and provider modes are not intercepted)".into());
    }
    if !TOR_COUNTRIES.contains(&options.tor_exit_country.as_str()) {
        return Err(format!("unknown Tor exit country {}", options.tor_exit_country));
    }
    if options.network_mode != "tor" && options.tor_exit_country != "any" {
        return Err("tor_exit_country applies to the tor mode only".into());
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
    if options.live_video && !supported("live_video") {
        return Err(refuse("live_video", "not available"));
    }
    if options.interactivity == "live" && !options.live_video {
        return Err("interactivity live (analyst control) needs live video".into());
    }
    match spec.guest_images.iter().find(|c| c.id == options.guest_image) {
        Some(c) if c.supported => {}
        Some(c) => return Err(format!("guest image {} is not available on {route}: {}", c.label, c.reason)),
        None if spec.guest_images.len() == 1 => {
            return Err(format!("{route} has one guest image; leave guest_image blank or \"default\" (got {})", options.guest_image))
        }
        None => return Err(format!("unknown guest image {} on {route}", options.guest_image)),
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
pub fn marker_body(route: &str, hash: &str, options: &RunOptions, run: &MarkerRun) -> String {
    json!({
        "version": 1,
        "route": route,
        "sha256": hash,
        "options": options,
        "run_id": run.run_id,
        "recording_expires_at": run.recording_expires_at,
    })
    .to_string()
}

/// #4220: the run-level facts a sandbox runner needs beside the options: the
/// Workbench run id (the live view's token names it) and when the run's screen
/// recording expires.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MarkerRun {
    pub run_id: String,
    pub recording_expires_at: String,
}

impl MarkerRun {
    pub fn new(run_id: &str, run_expires_at: &str, now: chrono::DateTime<chrono::Utc>) -> Self {
        Self { run_id: run_id.to_string(), recording_expires_at: recording_expires_at(now, run_expires_at) }
    }
}

/// A recording follows the run's auto-delete; a run that keeps itself keeps
/// its recording for RECORDING_DEFAULT_DAYS (Xore, 2026-12-02).
pub fn recording_expires_at(now: chrono::DateTime<chrono::Utc>, run_expires_at: &str) -> String {
    if run_expires_at.trim().is_empty() {
        (now + chrono::Duration::days(RECORDING_DEFAULT_DAYS)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    } else {
        run_expires_at.trim().to_string()
    }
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
    fn network_mode_defaults_to_isolated_and_is_validated() {
        let out = normalize(LINUX_ROUTE, false, RunOptions::default()).unwrap();
        assert_eq!(out.network_mode, "isolated");
        assert_eq!(out.tor_exit_country, "any");
        let tor = RunOptions { network_mode: "tor".into(), tor_exit_country: "DE".into(), ..Default::default() };
        assert_eq!(normalize(CAPE_ROUTE, true, tor).unwrap().tor_exit_country, "de");
        let bad = RunOptions { network_mode: "open".into(), ..Default::default() };
        assert!(normalize(LINUX_ROUTE, false, bad).is_err());
        let country = RunOptions { network_mode: "guarded".into(), tor_exit_country: "de".into(), ..Default::default() };
        assert!(normalize(LINUX_ROUTE, false, country).is_err());
        let nonsense = RunOptions { network_mode: "tor".into(), tor_exit_country: "zz".into(), ..Default::default() };
        assert!(normalize(LINUX_ROUTE, false, nonsense).is_err());
    }

    #[test]
    fn tls_intercept_needs_the_guarded_mode() {
        let ok = RunOptions { network_mode: "guarded".into(), tls_intercept: true, ..Default::default() };
        assert!(normalize(LINUX_ROUTE, false, ok).is_ok());
        for mode in ["isolated", "fakenet", "mitm", "tor", "proxy"] {
            let raw = RunOptions { network_mode: mode.into(), tls_intercept: true, ..Default::default() };
            assert!(normalize(LINUX_ROUTE, false, raw).is_err(), "{mode}");
        }
    }

    fn report_with(route: &str, mode: &str, ready: bool, reason: &str) -> crate::analyzer_readiness::ReadinessReport {
        let mut modes = std::collections::HashMap::new();
        modes.insert(mode.to_string(), crate::analyzer_readiness::RouteProbe { ready, reason: reason.into() });
        let mut by_route = std::collections::HashMap::new();
        by_route.insert(route.to_string(), modes);
        crate::analyzer_readiness::ReadinessReport {
            probed_at: "2026-12-01T00:00:00Z".into(),
            routes: Default::default(),
            isolation: Default::default(),
            network_modes: by_route,
            guest_images: Default::default(),
        }
    }

    fn report_with_images(images: &[(&str, bool, &str)]) -> crate::analyzer_readiness::ReadinessReport {
        let mut report = report_with(WINDOWS_ROUTE, "fakenet", true, "");
        let probes = images
            .iter()
            .map(|(id, ready, reason)| ((*id).to_string(), crate::analyzer_readiness::RouteProbe { ready: *ready, reason: (*reason).into() }))
            .collect();
        report.guest_images.insert(WINDOWS_ROUTE.to_string(), probes);
        report
    }

    fn at(secs: i64) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z").unwrap().with_timezone(&chrono::Utc) + chrono::Duration::seconds(secs)
    }

    #[test]
    fn a_mode_is_offered_only_when_the_host_says_ready() {
        let ready = report_with(LINUX_ROUTE, "tor", true, "");
        assert!(network_mode_status(LINUX_ROUTE, "tor", Some(&ready), at(30)).is_ok());
        let refused = report_with(LINUX_ROUTE, "proxy", false, "no provider configured");
        assert_eq!(network_mode_status(LINUX_ROUTE, "proxy", Some(&refused), at(30)), Err("no provider configured".into()));
        // another route's answer does not carry over
        assert!(network_mode_status(CAPE_ROUTE, "tor", Some(&ready), at(30)).is_err());
        // silent, stale and missing probes are refusals
        assert!(network_mode_status(LINUX_ROUTE, "guarded", Some(&ready), at(30)).is_err());
        assert!(network_mode_status(LINUX_ROUTE, "tor", Some(&ready), at(3600)).is_err());
        assert!(network_mode_status(LINUX_ROUTE, "tor", None, at(30)).is_err());
        // isolated needs nothing from the network probe
        assert!(network_mode_status(LINUX_ROUTE, "isolated", None, at(30)).is_ok());
    }

    #[test]
    fn the_live_spec_shows_the_reason_on_a_refused_mode() {
        let refused = report_with(LINUX_ROUTE, "proxy", false, "no provider configured");
        let spec = spec_json_live(LINUX_ROUTE, Some(&refused), at(30));
        let modes = spec["network_modes"].as_array().unwrap();
        let proxy = modes.iter().find(|m| m["id"] == "proxy").unwrap();
        assert_eq!(proxy["supported"], false);
        assert_eq!(proxy["reason"], "no provider configured");
        let isolated = modes.iter().find(|m| m["id"] == "isolated").unwrap();
        assert_eq!(isolated["supported"], true);
        let options = RunOptions { network_mode: "proxy".into(), ..Default::default() };
        assert!(check_network_live(LINUX_ROUTE, &options, Some(&refused), at(30)).unwrap_err().contains("no provider configured"));
    }

    #[test]
    fn ghosts_route_is_not_wired_yet() {
        let spec = route_spec(GHOSTS_ROUTE).unwrap();
        assert!(spec.capabilities.iter().all(|c| !c.supported));
        assert!(spec.network_modes.iter().all(|c| !c.supported));
        assert_eq!(spec.guest_images.len(), 1);
        let raw = RunOptions { elevate: true, ..Default::default() };
        assert!(normalize(GHOSTS_ROUTE, true, raw).is_err());
    }

    #[test]
    fn windows_sandbox_capabilities_follow_the_contract() {
        let spec = route_spec(WINDOWS_ROUTE).unwrap();
        let supported: Vec<&str> = spec.capabilities.iter().filter(|c| c.supported).map(|c| c.option).collect();
        assert_eq!(
            supported,
            ["duration", "start_location", "change_extension", "hide_source", "command_line", "auto_confirm_uac", "elevate", "interactivity", "live_video"]
        );
        for refused in ["browser", "software_set", "locale"] {
            let c = capability(&spec, refused).unwrap();
            assert!(!c.supported && !c.reason.is_empty(), "{refused}");
        }
        assert!(spec.command_line_pe_only);
        let locations: Vec<&str> = spec.start_locations.iter().map(|c| c.id).collect();
        assert_eq!(locations, ["downloads", "desktop", "user_home", "appdata", "temp", "windows", "root"]);
        let interactivity: Vec<&str> = spec.interactivity.iter().map(|c| c.id).collect();
        assert_eq!(interactivity, ["automated", "off", "live"]);
        let images: Vec<&str> = spec.guest_images.iter().map(|c| c.id).collect();
        assert_eq!(images, ["win11", "win10", "server2025"]);
        assert!(spec.network_modes.iter().all(|c| c.supported), "statically every mode is offered; the live probe gates them");
    }

    #[test]
    fn windows_defaults_fill_blanks() {
        let out = normalize(WINDOWS_ROUTE, true, RunOptions::default()).unwrap();
        assert_eq!(out.duration_seconds, duration_bounds(WINDOWS_ROUTE).0);
        assert_eq!(out.start_location, "downloads");
        assert_eq!(out.interactivity, "automated");
        assert_eq!(out.guest_image, "win11");
        assert_eq!(out.network_mode, "isolated");
    }

    #[test]
    fn windows_duration_bounds_default_to_120_and_600() {
        // The env vars are unset in tests; the built-in defaults apply.
        if std::env::var("RUN_DURATION_WINDOWS_MAX_SECONDS").is_err() && std::env::var("RUN_DURATION_WINDOWS_DEFAULT_SECONDS").is_err() {
            assert_eq!(duration_bounds(WINDOWS_ROUTE), (120, 600));
        }
        let spec = route_spec(WINDOWS_ROUTE).unwrap();
        assert!(spec.duration_max_seconds <= WINDOWS_HARD_MAX_SECONDS);
        let mut raw = RunOptions { duration_seconds: spec.duration_max_seconds, ..Default::default() };
        assert!(normalize(WINDOWS_ROUTE, true, raw.clone()).is_ok());
        raw.duration_seconds = spec.duration_max_seconds + 1;
        assert!(normalize(WINDOWS_ROUTE, true, raw.clone()).is_err());
        raw.duration_seconds = MIN_SECONDS - 1;
        assert!(normalize(WINDOWS_ROUTE, true, raw).is_err());
    }

    #[test]
    fn windows_dir_and_root_need_elevate() {
        for location in ["windows", "root"] {
            let raw = RunOptions { start_location: location.into(), ..Default::default() };
            let err = normalize(WINDOWS_ROUTE, true, raw.clone()).unwrap_err();
            assert!(err.contains("needs elevate"), "{err}");
            let elevated = RunOptions { elevate: true, ..raw };
            assert!(normalize(WINDOWS_ROUTE, true, elevated).is_ok(), "{location}");
        }
        // The Linux id is not a Windows location.
        let raw = RunOptions { start_location: "system".into(), elevate: true, ..Default::default() };
        assert!(normalize(WINDOWS_ROUTE, true, raw).unwrap_err().contains("unknown start location"));
        for location in ["downloads", "desktop", "user_home", "appdata", "temp"] {
            let raw = RunOptions { start_location: location.into(), ..Default::default() };
            assert!(normalize(WINDOWS_ROUTE, true, raw).is_ok(), "{location}");
        }
    }

    #[test]
    fn windows_supported_options_are_accepted() {
        let raw = RunOptions {
            change_extension: true,
            hide_source: true,
            auto_confirm_uac: true,
            elevate: true,
            interactivity: "off".into(),
            command_line: "--quiet /x".into(),
            guest_image: "server2025".into(),
            network_mode: "fakenet".into(),
            ..Default::default()
        };
        let out = normalize(WINDOWS_ROUTE, true, raw).unwrap();
        assert_eq!(out.guest_image, "server2025");
        assert_eq!(out.interactivity, "off");
    }

    #[test]
    fn windows_refuses_what_it_cannot_honour_with_the_reason() {
        let cases: [(RunOptions, &str); 6] = [
            (RunOptions { software_set: "office".into(), ..Default::default() }, "pick the guest OS"),
            (RunOptions { locale: "de-DE".into(), ..Default::default() }, "en-US"),
            (RunOptions { browser: "edge".into(), ..Default::default() }, "URL mode"),
            (RunOptions { interactivity: "frantic".into(), ..Default::default() }, "unknown interactivity"),
            (RunOptions { guest_image: "win7".into(), ..Default::default() }, "unknown guest image"),
            (RunOptions { command_line: "C:\\x".into(), ..Default::default() }, "backslashes"),
        ];
        for (raw, needle) in cases {
            let err = normalize(WINDOWS_ROUTE, true, raw).unwrap_err();
            assert!(err.contains(needle), "{err} should mention {needle}");
        }
        // Command lines are for PE executables only on this route.
        let raw = RunOptions { command_line: "--flag".into(), ..Default::default() };
        assert!(normalize(WINDOWS_ROUTE, false, raw).unwrap_err().contains("PE executables only"));
    }

    #[test]
    fn single_image_routes_accept_only_the_default_image() {
        for route in [LINUX_ROUTE, CAPE_ROUTE] {
            let out = normalize(route, true, RunOptions::default()).unwrap();
            assert_eq!(out.guest_image, "default", "{route}");
            let explicit = RunOptions { guest_image: "default".into(), ..Default::default() };
            assert!(normalize(route, true, explicit).is_ok(), "{route}");
            let windows = RunOptions { guest_image: "win11".into(), ..Default::default() };
            let err = normalize(route, true, windows).unwrap_err();
            assert!(err.contains("one guest image"), "{route}: {err}");
        }
        // A route without run options still refuses any image value.
        let raw = RunOptions { guest_image: "win11".into(), ..Default::default() };
        assert!(normalize("deterministic", false, raw).is_err());
    }

    #[test]
    fn a_guest_image_is_offered_only_when_the_host_says_ready() {
        let report = report_with_images(&[("win11", true, ""), ("win10", false, "golden image win10-sandbox.qcow2 is not built")]);
        assert!(guest_image_status(WINDOWS_ROUTE, "win11", Some(&report), at(30)).is_ok());
        assert_eq!(
            guest_image_status(WINDOWS_ROUTE, "win10", Some(&report), at(30)),
            Err("golden image win10-sandbox.qcow2 is not built".into())
        );
        // silent, stale and missing probes are refusals
        assert!(guest_image_status(WINDOWS_ROUTE, "server2025", Some(&report), at(30)).is_err());
        assert!(guest_image_status(WINDOWS_ROUTE, "win11", Some(&report), at(3600)).is_err());
        assert!(guest_image_status(WINDOWS_ROUTE, "win11", None, at(30)).is_err());
        // single-image routes need nothing from the probe
        assert!(guest_image_status(LINUX_ROUTE, "default", None, at(30)).is_ok());
        assert!(check_guest_image_live(CAPE_ROUTE, &RunOptions::default(), None, at(30)).is_ok());
        assert!(check_guest_image_live("deterministic", &RunOptions::default(), None, at(30)).is_ok());
    }

    #[test]
    fn the_live_windows_spec_marks_images_and_modes_from_the_probe() {
        let report = report_with_images(&[("win11", true, ""), ("win10", false, "golden image win10-sandbox.qcow2 is not built")]);
        let spec = spec_json_live(WINDOWS_ROUTE, Some(&report), at(30));
        let images = spec["guest_images"].as_array().unwrap();
        let by_id = |id: &str| images.iter().find(|m| m["id"] == id).unwrap().clone();
        assert_eq!(by_id("win11")["supported"], true);
        assert_eq!(by_id("win10")["supported"], false);
        assert_eq!(by_id("win10")["reason"], "golden image win10-sandbox.qcow2 is not built");
        assert_eq!(by_id("server2025")["supported"], false);
        let modes = spec["network_modes"].as_array().unwrap();
        let mode = |id: &str| modes.iter().find(|m| m["id"] == id).unwrap().clone();
        assert_eq!(mode("fakenet")["supported"], true);
        assert_eq!(mode("isolated")["supported"], true);
        assert_eq!(mode("tor")["supported"], false);
        // run creation applies the same refusal
        let win10 = RunOptions { guest_image: "win10".into(), ..Default::default() };
        let normalized = normalize(WINDOWS_ROUTE, true, win10).unwrap();
        assert!(check_guest_image_live(WINDOWS_ROUTE, &normalized, Some(&report), at(30)).unwrap_err().contains("not built"));
        let default = normalize(WINDOWS_ROUTE, true, RunOptions::default()).unwrap();
        assert!(check_guest_image_live(WINDOWS_ROUTE, &default, Some(&report), at(30)).is_ok());
        assert!(check_guest_image_live(WINDOWS_ROUTE, &default, None, at(30)).is_err());
        let tor = RunOptions { network_mode: "tor".into(), ..default };
        assert!(check_network_live(WINDOWS_ROUTE, &tor, Some(&report), at(30)).is_err());
        // a live spec without a probe report refuses every image
        let none = spec_json_live(WINDOWS_ROUTE, None, at(30));
        assert!(none["guest_images"].as_array().unwrap().iter().all(|c| c["supported"] == false));
    }

    #[test]
    fn live_video_and_analyst_control() {
        for route in [LINUX_ROUTE, CAPE_ROUTE, WINDOWS_ROUTE] {
            let spec = route_spec(route).unwrap();
            assert!(capability(&spec, "live_video").unwrap().supported, "{route}");
            assert!(spec.interactivity.iter().any(|c| c.id == "live" && c.supported), "{route}");
            let live = normalize(route, true, RunOptions { live_video: true, interactivity: "live".into(), ..Default::default() }).unwrap();
            assert!(live.live_video);
            let err = normalize(route, true, RunOptions { interactivity: "live".into(), ..Default::default() }).unwrap_err();
            assert!(err.contains("needs live video"), "{route}: {err}");
        }
        let ghosts = normalize(GHOSTS_ROUTE, true, RunOptions { live_video: true, ..Default::default() });
        assert!(ghosts.is_err());
        // the Linux default stays "default" (no automated module), now selectable
        let linux = normalize(LINUX_ROUTE, false, RunOptions::default()).unwrap();
        assert_eq!(linux.interactivity, "default");
        assert!(!linux.live_video);
    }

    #[test]
    fn the_marker_carries_the_run_and_the_recording_expiry() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-02T00:00:00Z").unwrap().with_timezone(&chrono::Utc);
        let run = MarkerRun::new("run_abc", "", now);
        assert_eq!(run.recording_expires_at, "2027-01-01T00:00:00Z");
        assert_eq!(MarkerRun::new("run_abc", "2026-12-09T00:00:00+00:00", now).recording_expires_at, "2026-12-09T00:00:00+00:00");
        let options = normalize(WINDOWS_ROUTE, true, RunOptions { live_video: true, ..Default::default() }).unwrap();
        let body: Value = serde_json::from_str(&marker_body(WINDOWS_ROUTE, "abc", &options, &run)).unwrap();
        assert_eq!(body["run_id"], "run_abc");
        assert_eq!(body["recording_expires_at"], "2027-01-01T00:00:00Z");
        assert_eq!(body["options"]["live_video"], true);
    }

    #[test]
    fn the_marker_carries_the_guest_image() {
        let options = normalize(WINDOWS_ROUTE, true, RunOptions { guest_image: "win10".into(), ..Default::default() }).unwrap();
        let body: Value = serde_json::from_str(&marker_body(WINDOWS_ROUTE, "abc", &options, &MarkerRun::default())).unwrap();
        assert_eq!(body["route"], WINDOWS_ROUTE);
        assert_eq!(body["options"]["guest_image"], "win10");
        // an old client without guest_image still deserializes
        let old: RunOptions = serde_json::from_str(r#"{"duration_seconds":60}"#).unwrap();
        assert_eq!(old.guest_image, "");
    }
}
