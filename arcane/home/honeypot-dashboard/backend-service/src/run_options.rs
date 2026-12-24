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
/// #4221: the Browser-only check. A disposable browser in a Windows sandbox
/// guest opens one URL; no sample runs. It shares the Windows sandbox host
/// (its spool, images, network modes and kill switch).
pub const BROWSER_ROUTE: &str = "browser-check";

/// Browsers a URL run can ask for, in the order the dialog lists them. Which
/// ones a guest image really has comes from its inventory (#4224).
pub const BROWSERS: &[(&str, &str)] = &[
    ("edge", "Microsoft Edge"),
    ("chrome", "Google Chrome"),
    ("firefox", "Mozilla Firefox"),
    ("ie", "Internet Explorer"),
];

/// The route whose host readiness (network modes, guest images, inventory)
/// a route uses. The Browser-only check runs on the Windows sandbox host.
pub fn host_route(route: &str) -> &str {
    if route == BROWSER_ROUTE {
        WINDOWS_ROUTE
    } else {
        route
    }
}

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
/// The Browser-only check is short by design.
const BROWSER_HARD_MAX_SECONDS: u32 = 300;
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
    /// #4338: who drives a live run: "automatic" (blank), "manual" (the analyst
    /// from the start, automation after `idle_fallback_seconds` without input)
    /// or "hybrid" (the automation, until the analyst takes control). Manual and
    /// hybrid need live video and analyst control.
    pub control_mode: String,
    /// #4338: the most time the analyst may add to a manual or hybrid run.
    pub extend_max_seconds: u32,
    /// #4338: seconds without analyst input before the automation takes over.
    pub idle_fallback_seconds: u32,
    /// #4338: the automation profile: "" none, "auto" the payload type's
    /// default, or a profile id (automation_profiles.rs).
    pub automation_profile: String,
    /// #4338: the profile's actions and timing, embedded by the backend when the
    /// run is created; never accepted from a client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub automation: Option<crate::automation_profiles::AutomationSpec>,
}

pub const CONTROL_MODES: &[(&str, &str)] = &[
    ("automatic", "Automatic: the automation drives for the whole run"),
    ("manual", "Manual: you drive; the automation takes over when you go idle"),
    ("hybrid", "Hybrid: the automation drives; take control live and hand it back"),
];
const IDLE_FALLBACK_DEFAULT: u32 = 120;

/// #4338: the most a manual or hybrid run of `route` may be extended by, and
/// why a route has no control modes. #4370: CAPE hands the guest between the
/// analyst and its own human module (paused and resumed by APIARY's module in
/// CAPE's analyzer), but its scheduler owns the analysis timer: nothing can be
/// added and the analysis cannot be stopped early.
pub fn control_bounds(route: &str) -> Result<u32, &'static str> {
    match route {
        WINDOWS_ROUTE | BROWSER_ROUTE => Ok(600),
        LINUX_ROUTE => Ok(300),
        CAPE_ROUTE => Ok(0),
        _ => Err("This route has no live control."),
    }
}

/// #4370: why a route's live session has a fixed end (no added time, no early
/// stop), or "" when the analyst may add time and stop.
pub fn fixed_end_reason(route: &str) -> &'static str {
    if route == CAPE_ROUTE {
        "CAPE keeps its own analysis timer: the analysis runs for the chosen duration, with no added time and no early stop."
    } else {
        ""
    }
}

/// #4338: the control part of a route's spec, merged into its JSON.
pub fn control_json(route: &str) -> Value {
    let bounds = control_bounds(route);
    let (max_extend, reason) = match bounds {
        Ok(max) => (max, ""),
        Err(reason) => (0, reason),
    };
    let modes: Vec<Choice> = CONTROL_MODES
        .iter()
        .map(|(id, label)| choice(id, label, *id == "automatic" || bounds.is_ok(), if *id == "automatic" { "" } else { reason }))
        .collect();
    json!({"control_modes": modes, "extend_max_seconds": max_extend, "idle_fallback_default_seconds": IDLE_FALLBACK_DEFAULT,
           "automation_profiles": route != CAPE_ROUTE, "reboot_reason": crate::automation_profiles::reboot_reason(route),
           "fixed_end_reason": fixed_end_reason(route),
           "automation_reason": if route == CAPE_ROUTE { "CAPE's own human module is the automation on this route; APIARY's automation profiles drive the Windows and Linux sandboxes." } else { "" }})
}

fn with_control(route: &str, mut spec: Value) -> Value {
    if let Some(map) = spec.as_object_mut() {
        map.insert("control".into(), control_json(route));
    }
    spec
}

/// #4220: a recording without a run-level auto-delete is kept this long.
pub const RECORDING_DEFAULT_DAYS: i64 = 30;

/// Run-level privacy and retention, from the dialog's privacy section.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct RunPrivacy {
    pub visibility: String,
    pub auto_delete_days: u32,
    /// #4228: share links to create when the run is queued (visibility link).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub share_links: Vec<QueueShareLink>,
}

/// One share link requested at queue time (#4228).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct QueueShareLink {
    pub label: String,
    pub expires_in_days: u32,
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
    /// #4221: what the route can analyze: "file", "url" or both.
    pub targets: Vec<&'static str>,
    /// #4221: the browsers a URL run may ask for. Statically every browser
    /// the route knows how to start; the live spec keeps a browser supported
    /// only while at least one image's inventory lists it, and
    /// `image_browsers` says which image has which.
    pub browsers: Vec<Choice>,
    /// #4224: software sets; one per image today.
    pub software_sets: Vec<Choice>,
    /// #4224: each image's inventory from the host probe (live spec only).
    pub inventory: std::collections::BTreeMap<String, crate::analyzer_readiness::ImageInventory>,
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
    ("win11", "Windows 11 Pro 26H2"),
    ("win10", "Windows 10 Pro 22H2"),
    ("server2025", "Windows Server 2025 (evaluation)"),
];

/// Guest images of the Linux sandbox, default first (#4182). The host's probe
/// reports each one's readiness under `guest_images["linux-sandbox"]`: the
/// Ubuntu desktop (or the older console image) as `default`, the Debian ARM
/// server (QEMU aarch64, emulated) and Android 14 (the AOSP emulator image).
pub const LINUX_GUEST_IMAGES: &[(&str, &str)] = &[
    ("default", LINUX_IMAGE_LABEL),
    ("debian-arm64", "Debian 13 ARM64 server (emulated arm64, headless)"),
    ("android14", "Android 14 (AOSP emulator image, x86_64)"),
];

/// What a Linux guest image other than the desktop cannot do (#4182). The
/// host runner refuses the same options with the same reasons.
pub fn linux_guest_refusal(image: &str, options: &RunOptions, url_run: bool) -> Option<String> {
    match image {
        "debian-arm64" => {
            if url_run {
                Some("the Debian ARM guest is a headless server with no browser; URL runs need the desktop image".into())
            } else if options.live_video {
                Some("the Debian ARM guest is a headless server: there is no display for live video".into())
            } else {
                None
            }
        }
        "android14" => {
            if url_run {
                Some("URL runs are not wired on the Android guest yet; submit an APK".into())
            } else if options.live_video {
                Some("live video is not wired on the Android guest yet (the emulator runs headless)".into())
            } else if options.elevate {
                Some("the Android guest installs the APK as an ordinary app; elevate does not apply".into())
            } else if options.interactivity == "live" {
                Some("analyst control needs live video, which the Android guest does not have yet".into())
            } else {
                None
            }
        }
        _ => None,
    }
}

/// #4182: the Linux guest an APK needs, and the payloads the Android guest takes.
pub fn linux_guest_payload_refusal(guest_image: &str, payload_code: &str) -> Option<String> {
    match (guest_image, payload_code) {
        ("android14", "apk") => None,
        ("android14", _) => Some("the Android guest takes APK files; pick another Linux guest for this sample".into()),
        (_, "apk") => Some("an APK runs on the Android 14 guest; pick Android 14 as the operating system".into()),
        _ => None,
    }
}

/// The single image of a route that has only one.
fn single_image() -> Vec<Choice> {
    vec![choice("default", "Route image", true, "")]
}

/// True when the route has more than its single default image, so each
/// image's readiness comes from the host probe.
fn has_guest_images(route: &str) -> bool {
    route == WINDOWS_ROUTE || route == BROWSER_ROUTE || route == LINUX_ROUTE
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
        BROWSER_ROUTE => ("RUN_DURATION_BROWSER_DEFAULT_SECONDS", "RUN_DURATION_BROWSER_MAX_SECONDS", 60, 180, BROWSER_HARD_MAX_SECONDS),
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

fn browser_choices(supported: bool, why: &str) -> Vec<Choice> {
    BROWSERS.iter().map(|(id, label)| choice(id, label, supported, if supported { "" } else { why })).collect()
}

fn default_set() -> Vec<Choice> {
    vec![choice("default", "Image default", true, "")]
}

/// #4182: the Linux sandbox's guest: Ubuntu LTS with the XFCE desktop, the
/// persona signed in, LibreOffice, Firefox and Google Chrome (the image's
/// inventory lists what exactly; the host falls back to the console image only
/// when the desktop image is not installed, and then has no browser).
const LINUX_IMAGE_LABEL: &str = "Ubuntu LTS desktop (XFCE, LibreOffice, Firefox, Chrome)";
const NO_BROWSER_CAPE: &str = "CAPE's URL tasks are not wired to the run dialog; URL runs use the Windows sandbox or the Browser-only check.";
const URL_ONLY: &str = "The Browser-only check opens a link only; use Deep analysis for this option.";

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
                cap("browser", true, ""),
                cap("url_target", true, ""),
                cap("tools_upload", true, ""),
                cap("auto_confirm_uac", false, "Linux guests have no UAC prompt."),
                cap("elevate", true, ""),
                cap("software_set", false, "The Linux base image has one software set."),
                cap("locale", false, "Only the base image locale is installed."),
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
                // #4182: on the desktop image a document or URL run gets the simulated
                // user by default (someone has to enable the macros, open the download);
                // a program runs without one.
                choice("default", "Default (simulated desktop user for documents and URLs, none for programs)", true, ""),
                // #4227/#4182: guest-interact.py: on the desktop a virtual mouse and keyboard
                // in the persona's session (dialogs, LibreOffice macros, downloads, mouse
                // and scroll); on the console image a login typing on a virtual terminal.
                choice("automated", "Automated interaction (simulated user: dialogs, macros, downloads, mouse, keyboard)", true, ""),
                choice("off", "No interaction", true, ""),
                choice("live", LIVE_CONTROL_LABEL, true, ""),
            ],
            locales: vec![choice("default", "Base image locale", true, "")],
            command_line_pe_only: false,
            network_modes: network_choices(true, ""),
            tor_countries: tor_country_choices(),
            guest_images: LINUX_GUEST_IMAGES.iter().map(|(id, label)| choice(id, label, true, "")).collect(),
            targets: vec!["file", "url"],
            browsers: browser_choices(true, ""),
            software_sets: default_set(),
            inventory: Default::default(),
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
                cap("browser", false, NO_BROWSER_CAPE),
                cap("url_target", false, NO_BROWSER_CAPE),
                cap("tools_upload", false, "CAPE has no way to place extra files into its guest before the run."),
                cap("auto_confirm_uac", false, "UAC is off in the CAPE golden image (EnableLUA=0), so nothing prompts and there is nothing to confirm: every sample already runs with the full administrator token."),
                cap("elevate", false, "CAPE samples always run elevated: with UAC off the analyst account's token is the full administrator token (High integrity). A per-run choice would need UAC on, which this image does not have."),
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
            targets: vec!["file"],
            browsers: browser_choices(false, NO_BROWSER_CAPE),
            software_sets: default_set(),
            inventory: Default::default(),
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
                cap("browser", true, ""),
                cap("url_target", true, ""),
                cap("tools_upload", true, ""),
                cap("auto_confirm_uac", true, ""),
                cap("elevate", true, ""),
                cap("software_set", false, "One software set per guest image; pick the guest OS instead."),
                cap("locale", false, "The Windows images have one display language; other locales need an image with that language pack."),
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
            targets: vec!["file", "url"],
            browsers: browser_choices(true, ""),
            software_sets: default_set(),
            inventory: Default::default(),
        }),
        // #4221: a disposable browser in a Windows sandbox guest, one URL.
        BROWSER_ROUTE => Some(RouteSpec {
            route: BROWSER_ROUTE,
            duration_default_seconds: default,
            duration_max_seconds: max,
            duration_min_seconds: MIN_SECONDS,
            capabilities: vec![
                cap("duration", true, ""),
                cap("start_location", false, URL_ONLY),
                cap("change_extension", false, URL_ONLY),
                cap("hide_source", false, URL_ONLY),
                cap("command_line", false, URL_ONLY),
                cap("browser", true, ""),
                cap("url_target", true, ""),
                cap("tools_upload", false, URL_ONLY),
                cap("auto_confirm_uac", false, URL_ONLY),
                cap("elevate", false, URL_ONLY),
                cap("software_set", false, URL_ONLY),
                cap("locale", false, URL_ONLY),
                cap("interactivity", true, ""),
                cap("live_video", true, ""),
            ],
            start_locations: vec![choice("downloads", "Downloads (where the browser saves files)", true, "")],
            interactivity: vec![
                choice("off", "No interaction (the page is loaded and watched)", true, ""),
                choice("live", LIVE_CONTROL_LABEL, true, ""),
            ],
            locales: vec![choice("default", "Image locale", true, "")],
            command_line_pe_only: false,
            network_modes: network_choices(true, ""),
            tor_countries: tor_country_choices(),
            guest_images: WINDOWS_GUEST_IMAGES.iter().map(|(id, label)| choice(id, label, true, "")).collect(),
            targets: vec!["url"],
            browsers: browser_choices(true, ""),
            software_sets: default_set(),
            inventory: Default::default(),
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
            .chain(["url_target", "tools_upload"])
            .map(|option| cap(option, false, "This route is not wired to run options yet (phase 1 covers the Linux sandbox and CAPE)."))
            .collect(),
            start_locations: vec![choice("default", "Route default", false, "Not wired yet.")],
            interactivity: vec![choice("default", "Route default", false, "Not wired yet.")],
            locales: vec![choice("default", "Route default", false, "Not wired yet.")],
            command_line_pe_only: false,
            network_modes: network_choices(false, "This route is not wired to run options yet."),
            tor_countries: tor_country_choices(),
            guest_images: single_image(),
            targets: vec!["file"],
            browsers: browser_choices(false, "Not wired yet."),
            software_sets: default_set(),
            inventory: Default::default(),
        }),
        _ => None,
    }
}

/// The spec as JSON for the registry; `null` for routes without run options.
pub fn spec_json(route: &str) -> Value {
    route_spec(route).map(|spec| with_control(route, json!(spec))).unwrap_or(Value::Null)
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
    match report.network_modes.get(host_route(route)).and_then(|modes| modes.get(mode)) {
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
    // #4182: the Linux route's default image needs nothing from the probe, as
    // before the route had other images; the Debian ARM and Android guests do.
    if route == LINUX_ROUTE && image == "default" {
        return Ok(());
    }
    let Some(report) = report else {
        return Err("readiness probe has not reported on this host".into());
    };
    if !crate::analyzer_readiness::is_fresh(report, now) {
        return Err("readiness probe is stale".into());
    }
    match report.guest_images.get(host_route(route)).and_then(|images| images.get(image)) {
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
    apply_inventory(&mut spec, report, now);
    with_control(route, json!(spec))
}

/// #4224/#4221: fills the spec's inventory from the probe and turns the
/// browser, locale and software-set choices on only where an image's
/// inventory lists them. Without an inventory nothing is offered beyond the
/// image default, and the reason says so.
fn apply_inventory(spec: &mut RouteSpec, report: Option<&crate::analyzer_readiness::ReadinessReport>, now: chrono::DateTime<chrono::Utc>) {
    let host = host_route(spec.route);
    for image in spec.guest_images.iter().map(|c| c.id) {
        if let Some(inventory) = crate::analyzer_readiness::inventory_for(report, host, image, now) {
            spec.inventory.insert(image.to_string(), inventory.clone());
        }
    }
    if spec.targets.contains(&"url") {
        for entry in &mut spec.browsers {
            if !entry.supported {
                continue;
            }
            let has = spec.inventory.values().any(|inv| inv.browsers.iter().any(|b| b.id == entry.id));
            if !has {
                entry.supported = false;
                entry.reason = if spec.inventory.is_empty() {
                    "no image inventory reported yet, so no browser is known to be installed".into()
                } else {
                    "no guest image of this route has this browser installed".into()
                };
            }
        }
        if !spec.browsers.iter().any(|b| b.supported) {
            for c in spec.capabilities.iter_mut().filter(|c| c.option == "browser" || c.option == "url_target") {
                c.supported = false;
                c.reason = "no guest image reports an installed browser (image inventory)".into();
            }
        }
    }
    // Locales and software sets: offered when an image has more than one.
    let locales: Vec<String> = unique(spec.inventory.values().flat_map(|inv| inv.locales.iter().cloned()));
    let multi_locale = spec.inventory.values().any(|inv| inv.locales.len() > 1);
    let sets: Vec<String> = unique(spec.inventory.values().flat_map(|inv| inv.software_sets.iter().cloned()));
    let multi_set = spec.inventory.values().any(|inv| inv.software_sets.len() > 1);
    let installed = |list: &[String]| if list.is_empty() { "none reported".to_string() } else { list.join(", ") };
    let reasons = [
        ("locale", multi_locale, format!("every guest image has one display language installed ({}); another locale needs an image with that language pack", installed(&locales))),
        ("software_set", multi_set, format!("each guest image has one software set ({}); pick the guest OS for another", installed(&sets))),
    ];
    for (option, offered, why) in reasons {
        if let Some(c) = spec.capabilities.iter_mut().find(|c| c.option == option && c.reason != URL_ONLY) {
            c.supported = offered;
            if offered {
                c.reason.clear();
            } else if !spec.inventory.is_empty() {
                c.reason = why;
            }
        }
    }
    if multi_locale {
        spec.locales = std::iter::once(choice("default", "Image default", true, ""))
            .chain(locales.iter().map(|l| Choice { id: leak_free(l), label: leak_free(l), supported: true, reason: String::new() }))
            .collect();
    }
    if multi_set {
        spec.software_sets = std::iter::once(choice("default", "Image default", true, ""))
            .chain(sets.iter().map(|l| Choice { id: leak_free(l), label: leak_free(l), supported: true, reason: String::new() }))
            .collect();
    }
}

fn unique(items: impl Iterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

/// Choice ids are `&'static str` for the fixed tables; an inventory value is
/// matched against a small fixed set of known ids instead of being leaked.
fn leak_free(value: &str) -> &'static str {
    const KNOWN: &[&str] = &[
        "en-US", "en-GB", "de-DE", "fr-FR", "es-ES", "it-IT", "nl-NL", "pt-BR", "pt-PT", "ru-RU", "pl-PL", "tr-TR", "ja-JP",
        "zh-CN", "zh-TW", "ko-KR", "ar-SA", "uk-UA", "cs-CZ", "sv-SE", "office", "base", "minimal", "developer",
    ];
    KNOWN.iter().find(|k| k.eq_ignore_ascii_case(value)).copied().unwrap_or("other")
}

/// #4221/#4224: refuses a browser, locale or software set the chosen image's
/// inventory does not list, and resolves the "default" browser to the
/// image's first browser. Called at run creation after `normalize_target`.
pub fn check_inventory_live(
    route: &str,
    options: &mut RunOptions,
    url_run: bool,
    report: Option<&crate::analyzer_readiness::ReadinessReport>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), String> {
    let Some(spec) = route_spec(route) else {
        return Ok(());
    };
    let image = if options.guest_image.is_empty() { spec.guest_images[0].id.to_string() } else { options.guest_image.clone() };
    let inventory = crate::analyzer_readiness::inventory_for(report, host_route(route), &image, now);
    if url_run {
        let Some(inventory) = inventory else {
            return Err(format!("guest image {image} on {route} has no inventory, so no browser is known to be installed"));
        };
        if options.browser == "default" || options.browser == "none" {
            let first = inventory
                .browsers
                .iter()
                .find(|b| BROWSERS.iter().any(|(id, _)| *id == b.id))
                .ok_or_else(|| format!("guest image {image} has no browser installed"))?;
            options.browser = first.id.clone();
        } else if !inventory.browsers.iter().any(|b| b.id == options.browser) {
            return Err(format!("browser {} is not installed on guest image {image}", options.browser));
        }
    }
    if options.locale != "default" {
        let ok = inventory.is_some_and(|inv| inv.locales.len() > 1 && inv.locales.iter().any(|l| l.eq_ignore_ascii_case(&options.locale)));
        if !ok {
            return Err(format!("locale {} is not installed on guest image {image}", options.locale));
        }
    }
    if options.software_set != "default" {
        let ok = inventory.is_some_and(|inv| inv.software_sets.len() > 1 && inv.software_sets.iter().any(|l| l == &options.software_set));
        if !ok {
            return Err(format!("software set {} is not available on guest image {image}", options.software_set));
        }
    }
    Ok(())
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
    normalize_target(route, pe_executable, false, raw)
}

/// `normalize` for a run's target: a stored sample (`url_run` false) or a URL
/// (#4221). A URL run takes the browser options and none of the options that
/// only make sense for a file.
pub fn normalize_target(route: &str, pe_executable: bool, url_run: bool, raw: RunOptions) -> Result<RunOptions, String> {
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
        options.browser = if url_run { "default".into() } else { "none".into() };
    }
    options.network_mode = options.network_mode.trim().to_string();
    if options.network_mode.is_empty() {
        // #4221: the Browser-only check runs in the guarded network unless the
        // operator picks another mode.
        options.network_mode = if route == BROWSER_ROUTE { "guarded".into() } else { "isolated".into() };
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

    // #4221: what a URL run can and cannot take, before the file options.
    if url_run {
        if !supported("url_target") || !spec.targets.contains(&"url") {
            return Err(refuse("url_target", "it cannot open a URL"));
        }
        if options.browser != "default" && !BROWSERS.iter().any(|(id, _)| *id == options.browser) {
            return Err(format!("unknown browser {}", options.browser));
        }
        if !options.command_line.is_empty() {
            return Err("command line applies to file runs only".into());
        }
        if options.change_extension || options.hide_source {
            return Err("change_extension and hide_source apply to file runs only".into());
        }
        if options.elevate {
            return Err("elevate applies to file runs only: the browser runs as the signed-in user".into());
        }
        if options.start_location != spec.start_locations[0].id {
            return Err(format!("a URL run saves downloads to {}; other start locations apply to file runs", spec.start_locations[0].label));
        }
    } else {
        if !spec.targets.contains(&"file") {
            return Err(format!("{route} opens URLs only; it does not run a file"));
        }
        if options.browser != "none" {
            return Err("browser applies to URL runs only; leave browser at none for a file".into());
        }
    }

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
    // #4224: a locale or software set other than the image default is only
    // checked for shape here; whether the chosen image has it is decided by
    // its inventory at run creation (`check_inventory_live`).
    for (option, value) in [("software_set", &options.software_set), ("locale", &options.locale)] {
        if value == "default" {
            continue;
        }
        if capability(&spec, option).is_some_and(|c| c.reason == URL_ONLY) {
            return Err(refuse(option, "not available"));
        }
        if leak_free(value) == "other" {
            return Err(format!("unknown {option} {value}"));
        }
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
    // #4338: control modes.
    options.control_mode = options.control_mode.trim().to_string();
    if options.control_mode.is_empty() {
        options.control_mode = "automatic".into();
    }
    if !CONTROL_MODES.iter().any(|(id, _)| *id == options.control_mode) {
        return Err(format!("unknown control mode {}", options.control_mode));
    }
    if options.control_mode == "automatic" {
        options.extend_max_seconds = 0;
        options.idle_fallback_seconds = 0;
    } else {
        let max_extend = control_bounds(route).map_err(|reason| format!("control mode {} is not available on {route}: {reason}", options.control_mode))?;
        if !options.live_video {
            return Err(format!("control mode {} needs live video", options.control_mode));
        }
        // The analyst-control choice is implied by the mode.
        if options.interactivity == spec.interactivity[0].id && spec.interactivity.iter().any(|c| c.id == "live" && c.supported) {
            options.interactivity = "live".into();
        }
        if options.interactivity != "live" {
            return Err(format!("control mode {} needs analyst control (interactivity live)", options.control_mode));
        }
        let room = spec.duration_max_seconds.saturating_sub(options.duration_seconds).max(if route == LINUX_ROUTE { max_extend } else { 0 });
        let cap = max_extend.min(room);
        if options.extend_max_seconds > cap {
            return Err(format!("extend_max_seconds on {route} is at most {cap} for a {} s run", options.duration_seconds));
        }
        if options.idle_fallback_seconds == 0 {
            options.idle_fallback_seconds = IDLE_FALLBACK_DEFAULT;
        }
        if !(30..=900).contains(&options.idle_fallback_seconds) {
            return Err("idle_fallback_seconds must be between 30 and 900".into());
        }
    }
    if options.automation.is_some() {
        return Err("automation is filled in by the server from automation_profile; send the profile id".into());
    }
    options.automation_profile = options.automation_profile.trim().to_string();
    if !options.automation_profile.is_empty() && options.automation_profile != "auto" && !crate::automation_profiles::valid_profile_ref(&options.automation_profile) {
        return Err(format!("unknown automation profile {}", options.automation_profile));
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
    if route == LINUX_ROUTE {
        if let Some(reason) = linux_guest_refusal(&options.guest_image, &options, url_run) {
            return Err(reason);
        }
    }
    Ok(options)
}

/// Most share links a run can be queued with (#4228); more can be added on
/// the report afterwards, up to run_shares::MAX_LIVE_SHARES.
pub const MAX_QUEUE_SHARE_LINKS: usize = 5;

/// Validates run-level privacy.
///
/// #4228 (decision recorded on the issue): "link" means the run itself is
/// only-me, and share links (each with its own label, expiry and access code,
/// run_shares.rs) are created when it is queued. Anonymous visitors get the
/// redacted report through a link and its code, nothing else. "public" stays
/// refused: it would give unauthenticated access with no code.
pub fn normalize_privacy(raw: RunPrivacy) -> Result<RunPrivacy, String> {
    let visibility = match raw.visibility.trim() {
        "" | "only_me" => "only_me".to_string(),
        "team" => "team".to_string(),
        "link" => {
            if raw.share_links.is_empty() {
                return Err("visibility link needs at least one share link (label and expiry)".into());
            }
            "link".to_string()
        }
        "public" => {
            return Err("visibility public is not available: it would give unauthenticated access without a code; use link (share links with access codes)".into())
        }
        other => return Err(format!("unknown visibility {other}")),
    };
    if raw.auto_delete_days > MAX_AUTO_DELETE_DAYS {
        return Err(format!("auto_delete_days must be between 0 and {MAX_AUTO_DELETE_DAYS} (0 keeps the run)"));
    }
    if visibility != "link" && !raw.share_links.is_empty() {
        return Err("share links at queue time need visibility link".into());
    }
    if raw.share_links.len() > MAX_QUEUE_SHARE_LINKS {
        return Err(format!("at most {MAX_QUEUE_SHARE_LINKS} share links when queuing a run"));
    }
    let now = chrono::Utc::now();
    for link in &raw.share_links {
        crate::run_shares::new_share("check", link.expires_in_days, &link.label, now)?;
    }
    Ok(RunPrivacy { visibility, auto_delete_days: raw.auto_delete_days, share_links: raw.share_links })
}

/// A preset's privacy (#4228): it keeps the visibility, never links (links are
/// made per run, each with its own code), so "link" is accepted without any.
pub fn normalize_preset_privacy(raw: RunPrivacy) -> Result<RunPrivacy, String> {
    if raw.visibility.trim() == "link" {
        if raw.auto_delete_days > MAX_AUTO_DELETE_DAYS {
            return Err(format!("auto_delete_days must be between 0 and {MAX_AUTO_DELETE_DAYS} (0 keeps the run)"));
        }
        return Ok(RunPrivacy { visibility: "link".into(), auto_delete_days: raw.auto_delete_days, share_links: Vec::new() });
    }
    normalize_privacy(RunPrivacy { share_links: Vec::new(), ..raw })
}

/// The body written into the request marker. The host reads `options` and
/// nothing else; `version` lets the runners refuse a shape they do not know.
pub fn marker_body(route: &str, hash: &str, options: &RunOptions, run: &MarkerRun) -> String {
    // #4221: a URL run names its target; the host opens it in the guest's
    // browser and resolves no sample. A file run says "file" (old hosts read
    // no target and treat every marker as a file run).
    let target = match &run.url {
        Some(url) => json!({"kind": "url", "url": url.url, "mode": url.mode}),
        None => json!({"kind": "file"}),
    };
    json!({
        "version": 1,
        "route": route,
        "sha256": hash,
        "options": options,
        "run_id": run.run_id,
        "recording_expires_at": run.recording_expires_at,
        "target": target,
        // #4223: operator tools placed into the guest before the run starts.
        "tools": run.tools,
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
    /// #4221: the URL a URL run opens.
    pub url: Option<crate::run_target::UrlTarget>,
    /// #4223: the run's tools collection, by SHA-256 and the name it gets in
    /// the guest.
    pub tools: Vec<crate::run_tools::ToolRef>,
    /// Whose run it is, for the account's share of a queue. Not written to
    /// the marker.
    pub owner: String,
}

impl MarkerRun {
    pub fn new(run_id: &str, run_expires_at: &str, now: chrono::DateTime<chrono::Utc>) -> Self {
        Self { run_id: run_id.to_string(), recording_expires_at: recording_expires_at(now, run_expires_at), url: None, tools: Vec::new(), owner: String::new() }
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
    fn browser_applies_to_url_runs_only() {
        let raw = RunOptions { browser: "chrome".into(), ..Default::default() };
        assert!(normalize(LINUX_ROUTE, false, raw.clone()).is_err());
        assert!(normalize(WINDOWS_ROUTE, true, raw).unwrap_err().contains("URL runs only"));
    }

    #[test]
    fn non_sandbox_routes_take_no_options() {
        assert!(normalize("deterministic", false, RunOptions::default()).is_ok());
        let raw = RunOptions { duration_seconds: 60, ..Default::default() };
        assert!(normalize("ghidra", false, raw).is_err());
    }

    #[test]
    fn privacy_link_needs_share_links_and_public_is_refused() {
        let link = |links: Vec<QueueShareLink>| RunPrivacy { visibility: "link".into(), auto_delete_days: 0, share_links: links };
        assert!(normalize_privacy(link(vec![])).is_err(), "link without a share link");
        let one = QueueShareLink { label: "vendor".into(), expires_in_days: 7 };
        assert_eq!(normalize_privacy(link(vec![one.clone()])).unwrap().visibility, "link");
        assert!(normalize_privacy(link(vec![QueueShareLink { label: "x".into(), expires_in_days: 0 }])).is_err(), "expiry bounds");
        assert!(normalize_privacy(link(vec![one.clone(); MAX_QUEUE_SHARE_LINKS + 1])).is_err(), "too many");
        let public = RunPrivacy { visibility: "public".into(), ..Default::default() };
        assert!(normalize_privacy(public).unwrap_err().contains("without a code"));
        let preset = normalize_preset_privacy(RunPrivacy { visibility: "link".into(), ..Default::default() }).unwrap();
        assert_eq!((preset.visibility.as_str(), preset.share_links.len()), ("link", 0));
        let team_with_links = RunPrivacy { visibility: "team".into(), auto_delete_days: 0, share_links: vec![one] };
        assert!(normalize_privacy(team_with_links).is_err(), "links only with visibility link");
        let ok = normalize_privacy(RunPrivacy { visibility: "team".into(), auto_delete_days: 7, ..Default::default() }).unwrap();
        assert_eq!(ok.visibility, "team");
        assert!(normalize_privacy(RunPrivacy { visibility: String::new(), auto_delete_days: 400, ..Default::default() }).is_err());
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
            image_inventory: Default::default(),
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
            ["duration", "start_location", "change_extension", "hide_source", "command_line", "browser", "url_target", "tools_upload", "auto_confirm_uac", "elevate", "interactivity", "live_video"]
        );
        for refused in ["software_set", "locale"] {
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
        // A locale or software set passes the shape check and is refused by the
        // image's inventory at run creation.
        for raw in [RunOptions { software_set: "office".into(), ..Default::default() }, RunOptions { locale: "de-DE".into(), ..Default::default() }] {
            let mut out = normalize(WINDOWS_ROUTE, true, raw).unwrap();
            assert!(check_inventory_live(WINDOWS_ROUTE, &mut out, false, None, at(30)).is_err());
        }
        let cases: [(RunOptions, &str); 6] = [
            (RunOptions { software_set: "nonsense".into(), ..Default::default() }, "unknown software_set"),
            (RunOptions { locale: "xx-YY".into(), ..Default::default() }, "unknown locale"),
            (RunOptions { browser: "edge".into(), ..Default::default() }, "URL runs only"),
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
        let route = CAPE_ROUTE;
        let out = normalize(route, true, RunOptions::default()).unwrap();
        assert_eq!(out.guest_image, "default", "{route}");
        let explicit = RunOptions { guest_image: "default".into(), ..Default::default() };
        assert!(normalize(route, true, explicit).is_ok(), "{route}");
        let windows = RunOptions { guest_image: "win11".into(), ..Default::default() };
        let err = normalize(route, true, windows).unwrap_err();
        assert!(err.contains("one guest image"), "{route}: {err}");
        // A route without run options still refuses any image value.
        let raw = RunOptions { guest_image: "win11".into(), ..Default::default() };
        assert!(normalize("deterministic", false, raw).is_err());
    }

    #[test]
    fn apks_go_to_the_android_guest_only() {
        assert!(linux_guest_payload_refusal("android14", "apk").is_none());
        assert!(linux_guest_payload_refusal("android14", "elf-exe").unwrap().contains("APK files"));
        assert!(linux_guest_payload_refusal("default", "apk").unwrap().contains("Android 14"));
        assert!(linux_guest_payload_refusal("debian-arm64", "elf-exe").is_none());
    }

    #[test]
    fn the_linux_route_offers_its_other_guests_with_their_limits() {
        let spec = route_spec(LINUX_ROUTE).unwrap();
        let ids: Vec<&str> = spec.guest_images.iter().map(|c| c.id).collect();
        assert_eq!(ids, ["default", "debian-arm64", "android14"]);
        assert_eq!(normalize(LINUX_ROUTE, false, RunOptions::default()).unwrap().guest_image, "default");
        let arm = RunOptions { guest_image: "debian-arm64".into(), ..Default::default() };
        assert_eq!(normalize(LINUX_ROUTE, false, arm.clone()).unwrap().guest_image, "debian-arm64");
        let arm_live = RunOptions { live_video: true, ..arm.clone() };
        assert!(normalize(LINUX_ROUTE, false, arm_live).unwrap_err().contains("headless"));
        assert!(normalize_target(LINUX_ROUTE, false, true, arm).unwrap_err().contains("no browser"));
        let android = RunOptions { guest_image: "android14".into(), elevate: true, ..Default::default() };
        assert!(normalize(LINUX_ROUTE, false, android).unwrap_err().contains("elevate"));
        // #4182: the Linux route's gate proves its network modes on the
        // Android guest too, so a mode is offered as readiness reports it.
        for mode in ["fakenet", "mitm", "tor", "guarded"] {
            let android = RunOptions { guest_image: "android14".into(), network_mode: mode.into(), ..Default::default() };
            assert!(normalize(LINUX_ROUTE, false, android).is_ok(), "{mode}");
        }
        let windows = RunOptions { guest_image: "win11".into(), ..Default::default() };
        assert!(normalize(LINUX_ROUTE, false, windows).unwrap_err().contains("unknown guest image"));
        // the default image needs no probe; the others do
        assert!(guest_image_status(LINUX_ROUTE, "default", None, at(30)).is_ok());
        assert!(guest_image_status(LINUX_ROUTE, "debian-arm64", None, at(30)).is_err());
        let mut report = report_with_images(&[]);
        report.guest_images.insert(
            LINUX_ROUTE.to_string(),
            [("debian-arm64".to_string(), crate::analyzer_readiness::RouteProbe { ready: true, reason: String::new() }),
             ("android14".to_string(), crate::analyzer_readiness::RouteProbe { ready: false, reason: "no KVM".into() })]
                .into_iter()
                .collect(),
        );
        assert!(guest_image_status(LINUX_ROUTE, "debian-arm64", Some(&report), at(30)).is_ok());
        assert_eq!(guest_image_status(LINUX_ROUTE, "android14", Some(&report), at(30)), Err("no KVM".into()));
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
    fn cape_offers_manual_and_hybrid_with_a_fixed_end() {
        // #4370: the host pauses and resumes CAPE's human module; CAPE's timer stays.
        let control = control_json(CAPE_ROUTE);
        assert!(control["control_modes"].as_array().unwrap().iter().all(|m| m["supported"] == true));
        assert_eq!(control["extend_max_seconds"], 0);
        assert!(control["fixed_end_reason"].as_str().unwrap().contains("CAPE"));
        assert_eq!(control["automation_profiles"], false);
        let live = RunOptions { live_video: true, interactivity: "live".into(), ..Default::default() };
        let hybrid = normalize(CAPE_ROUTE, true, RunOptions { control_mode: "hybrid".into(), ..live.clone() }).unwrap();
        assert_eq!((hybrid.control_mode.as_str(), hybrid.idle_fallback_seconds), ("hybrid", IDLE_FALLBACK_DEFAULT));
        let err = normalize(CAPE_ROUTE, true, RunOptions { control_mode: "manual".into(), extend_max_seconds: 60, ..live }).unwrap_err();
        assert!(err.contains("at most 0"), "{err}");
        assert_eq!(fixed_end_reason(WINDOWS_ROUTE), "");
    }

    #[test]
    fn the_linux_guest_offers_automated_interaction_once_the_module_exists() {
        // #4227: guest-interact.py is in the guest runner, proven in a run.
        // #4182: on the desktop "off" turns the default simulated user of
        // document and URL runs off.
        let spec = route_spec(LINUX_ROUTE).unwrap();
        let ids: Vec<&str> = spec.interactivity.iter().map(|c| c.id).collect();
        assert_eq!(ids, ["default", "automated", "off", "live"]);
        assert!(spec.interactivity.iter().all(|c| c.supported));
        let out = normalize(LINUX_ROUTE, false, RunOptions { interactivity: "automated".into(), ..Default::default() }).unwrap();
        assert_eq!(out.interactivity, "automated");
        assert_eq!(normalize(LINUX_ROUTE, false, RunOptions { interactivity: "off".into(), ..Default::default() }).unwrap().interactivity, "off");
    }

    #[test]
    fn the_linux_desktop_opens_urls_in_its_browsers() {
        // #4182: URL runs on the Linux desktop guest; the browser defaults to
        // the image's first (inventory), the file-only options are refused.
        let spec = route_spec(LINUX_ROUTE).unwrap();
        assert_eq!(spec.targets, ["file", "url"]);
        assert!(capability(&spec, "url_target").unwrap().supported && capability(&spec, "browser").unwrap().supported);
        let out = normalize_target(LINUX_ROUTE, false, true, RunOptions::default()).unwrap();
        assert_eq!((out.browser.as_str(), out.network_mode.as_str()), ("default", "isolated"));
        assert!(normalize_target(LINUX_ROUTE, false, true, RunOptions { command_line: "--x".into(), ..Default::default() }).is_err());
        assert!(normalize_target(LINUX_ROUTE, false, false, RunOptions { browser: "firefox".into(), ..Default::default() }).is_err());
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

    fn inventory(image: &str, browsers: &[&str], locales: &[&str]) -> crate::analyzer_readiness::ImageInventory {
        crate::analyzer_readiness::ImageInventory {
            image: image.into(),
            locales: locales.iter().map(|s| s.to_string()).collect(),
            software_sets: vec!["office".into()],
            browsers: browsers.iter().map(|b| crate::analyzer_readiness::InventoryBrowser { id: b.to_string(), label: b.to_string(), version: "1".into() }).collect(),
            ..Default::default()
        }
    }

    fn report_with_inventory() -> crate::analyzer_readiness::ReadinessReport {
        let mut report = report_with_images(&[("win11", true, ""), ("server2025", true, "")]);
        let mut images = std::collections::HashMap::new();
        images.insert("win11".to_string(), inventory("win11", &["edge", "firefox"], &["en-US"]));
        images.insert("server2025".to_string(), inventory("server2025", &["edge"], &["en-US", "de-DE"]));
        report.image_inventory.insert(WINDOWS_ROUTE.to_string(), images);
        report
    }

    #[test]
    fn url_runs_take_the_browser_options_and_refuse_file_options() {
        let out = normalize_target(WINDOWS_ROUTE, false, true, RunOptions::default()).unwrap();
        assert_eq!(out.browser, "default");
        assert_eq!(out.start_location, "downloads");
        for (raw, needle) in [
            (RunOptions { command_line: "--x".into(), ..Default::default() }, "file runs only"),
            (RunOptions { change_extension: true, ..Default::default() }, "file runs only"),
            (RunOptions { elevate: true, ..Default::default() }, "signed-in user"),
            (RunOptions { start_location: "temp".into(), ..Default::default() }, "Downloads"),
            (RunOptions { browser: "netscape".into(), ..Default::default() }, "unknown browser"),
        ] {
            let err = normalize_target(WINDOWS_ROUTE, false, true, raw).unwrap_err();
            assert!(err.contains(needle), "{err} should mention {needle}");
        }
        assert!(normalize_target(CAPE_ROUTE, false, true, RunOptions::default()).unwrap_err().contains("url_target"));
    }

    #[test]
    fn the_browser_check_opens_urls_only_in_the_guarded_network_by_default() {
        let out = normalize_target(BROWSER_ROUTE, false, true, RunOptions::default()).unwrap();
        assert_eq!(out.network_mode, "guarded");
        assert_eq!(out.interactivity, "off");
        assert_eq!(out.duration_seconds, duration_bounds(BROWSER_ROUTE).0);
        assert!(duration_bounds(BROWSER_ROUTE).1 <= BROWSER_HARD_MAX_SECONDS);
        assert!(normalize_target(BROWSER_ROUTE, true, false, RunOptions::default()).unwrap_err().contains("opens URLs only"));
        assert!(normalize_target(BROWSER_ROUTE, false, true, RunOptions { auto_confirm_uac: true, ..Default::default() }).is_err());
        let isolated = RunOptions { network_mode: "isolated".into(), ..Default::default() };
        assert_eq!(normalize_target(BROWSER_ROUTE, false, true, isolated).unwrap().network_mode, "isolated");
        // It reads the Windows sandbox host's probe.
        let report = report_with(WINDOWS_ROUTE, "guarded", true, "");
        assert!(network_mode_status(BROWSER_ROUTE, "guarded", Some(&report), at(30)).is_ok());
    }

    #[test]
    fn browsers_and_locales_follow_each_images_inventory() {
        let report = report_with_inventory();
        let spec = spec_json_live(WINDOWS_ROUTE, Some(&report), at(30));
        let browsers = spec["browsers"].as_array().unwrap();
        let by = |id: &str| browsers.iter().find(|b| b["id"] == id).unwrap().clone();
        assert_eq!(by("edge")["supported"], true);
        assert_eq!(by("firefox")["supported"], true);
        assert_eq!(by("chrome")["supported"], false);
        assert_eq!(spec["inventory"]["win11"]["browsers"].as_array().unwrap().len(), 2);
        let caps = spec["capabilities"].as_array().unwrap();
        let cap = |id: &str| caps.iter().find(|c| c["option"] == id).unwrap().clone();
        assert_eq!(cap("locale")["supported"], true, "server2025 has two languages");
        assert_eq!(cap("software_set")["supported"], false);
        assert!(cap("software_set")["reason"].as_str().unwrap().contains("office"));

        let mut firefox = normalize_target(WINDOWS_ROUTE, false, true, RunOptions { browser: "firefox".into(), ..Default::default() }).unwrap();
        assert!(check_inventory_live(WINDOWS_ROUTE, &mut firefox, true, Some(&report), at(30)).is_ok());
        let mut on_server = RunOptions { guest_image: "server2025".into(), ..firefox.clone() };
        assert!(check_inventory_live(WINDOWS_ROUTE, &mut on_server, true, Some(&report), at(30)).unwrap_err().contains("not installed"));
        let mut default = normalize_target(WINDOWS_ROUTE, false, true, RunOptions::default()).unwrap();
        check_inventory_live(WINDOWS_ROUTE, &mut default, true, Some(&report), at(30)).unwrap();
        assert_eq!(default.browser, "edge", "default resolves to the image's first browser");
        assert!(check_inventory_live(WINDOWS_ROUTE, &mut default.clone(), true, None, at(30)).is_err(), "no inventory, no browser");

        let mut german = RunOptions { guest_image: "server2025".into(), locale: "de-DE".into(), ..normalize(WINDOWS_ROUTE, true, RunOptions::default()).unwrap() };
        assert!(check_inventory_live(WINDOWS_ROUTE, &mut german, false, Some(&report), at(30)).is_ok());
        let mut german_win11 = RunOptions { guest_image: "win11".into(), ..german.clone() };
        assert!(check_inventory_live(WINDOWS_ROUTE, &mut german_win11, false, Some(&report), at(30)).is_err());

        // Without any inventory no browser is offered and the reason says why.
        let bare = spec_json_live(WINDOWS_ROUTE, Some(&report_with_images(&[("win11", true, "")])), at(30));
        assert!(bare["browsers"].as_array().unwrap().iter().all(|b| b["supported"] == false));
        assert!(bare["capabilities"].as_array().unwrap().iter().any(|c| c["option"] == "url_target" && c["supported"] == false));
    }

    #[test]
    fn the_marker_names_a_url_target_and_the_tools() {
        let mut run = MarkerRun::new("run_abc", "", chrono::Utc::now());
        run.url = Some(crate::run_target::url_target("https://example.com/x", "download").unwrap());
        run.tools = vec![crate::run_tools::ToolRef { sha256: "a".repeat(64), name: "procmon.exe".into(), size: 1, kind: "pe-exe".into() }];
        let options = normalize_target(WINDOWS_ROUTE, false, true, RunOptions::default()).unwrap();
        let body: Value = serde_json::from_str(&marker_body(WINDOWS_ROUTE, &run.url.clone().unwrap().sha256, &options, &run)).unwrap();
        assert_eq!(body["target"]["kind"], "url");
        assert_eq!(body["target"]["url"], "https://example.com/x");
        assert_eq!(body["target"]["mode"], "download");
        assert_eq!(body["tools"][0]["name"], "procmon.exe");
        let file: Value = serde_json::from_str(&marker_body(LINUX_ROUTE, "abc", &RunOptions::default(), &MarkerRun::default())).unwrap();
        assert_eq!(file["target"]["kind"], "file");
    }
}
