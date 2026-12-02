//! URL targets for analysis runs (APIARY #4221).
//!
//! A run analyzes either a stored sample (its SHA-256) or a URL. The backend
//! never fetches a URL, never resolves its host and never connects to it: the
//! only thing that opens it is a browser inside a sandbox guest, behind that
//! run's network mode and the host's kill switch. This module is the
//! server-side check every URL passes before it is stored on a run or written
//! into a request marker. The sandbox host repeats the same rules before it
//! hands the URL to a guest (sandbox/windows/orchestrate/winsbx.py
//! `check_url`).
//!
//! The normalized URL contains only ASCII from a small set (letters, digits
//! and `-._~:/?#[]@!$&()*+,;=%`), so it can be quoted in the guest's launcher
//! script without any escaping question.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_URL_CHARS: usize = 2048;

/// What a URL run does with the address: open it in the browser, or let the
/// browser download what it serves and start that file inside the guest.
pub const URL_MODES: &[&str] = &["open", "download"];

/// The URL target of a run, as stored on the run and carried in the marker.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct UrlTarget {
    /// The normalized URL (see `normalize_url`).
    pub url: String,
    /// "open" or "download".
    pub mode: String,
    /// SHA-256 of the normalized URL: the run's target key and the request
    /// marker's name, in place of a sample hash.
    pub sha256: String,
}

/// Host names that only make sense inside a private network.
const PRIVATE_SUFFIXES: &[&str] = &[".local", ".localhost", ".internal", ".lan", ".home", ".corp", ".intranet", ".home.arpa", ".localdomain"];

fn blocked_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF protocol assignments
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmarking 198.18/15
        || o[0] >= 240 // reserved
}

fn blocked_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return blocked_v4(v4);
    }
    let s = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
        || (s[0] & 0xffc0) == 0xfe80 // link local fe80::/10
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || (s[0] == 0x0064 && s[1] == 0xff9b) // NAT64 (maps private v4 too)
        || s[0] == 0x2002 // 6to4 (embeds an arbitrary v4)
}

/// Characters the normalized URL may keep as they are. Everything else is
/// percent-encoded. `'`, `"`, backtick, backslash, `<`, `>`, `^`, `|`, `{`, `}`
/// and whitespace never survive.
fn keep(c: char) -> bool {
    c.is_ascii_alphanumeric() || "-._~:/?#[]@!$&()*+,;=%".contains(c)
}

fn hex_digit(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_ascii_hexdigit())
}

/// Validates and normalizes one URL. Only http and https, a public host name
/// or public address, no user name or password in it, ports 80, 443 and
/// 1024 and up. The result is ASCII, with every other character
/// percent-encoded, and a `%` that does not start an escape is encoded too.
pub fn normalize_url(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("the URL is empty".into());
    }
    if raw.chars().count() > MAX_URL_CHARS {
        return Err(format!("the URL is longer than {MAX_URL_CHARS} characters"));
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err("the URL contains control characters".into());
    }
    let parsed = url::Url::parse(raw).map_err(|e| format!("not a valid URL: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => return Err(format!("only http and https URLs can be analyzed (got {other}:)")),
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("the URL may not carry a user name or password".into());
    }
    let host = parsed.host().ok_or_else(|| "the URL has no host".to_string())?;
    match host {
        url::Host::Ipv4(ip) if blocked_v4(ip) => return Err(format!("{ip} is not a public address")),
        url::Host::Ipv6(ip) if blocked_v6(ip) => return Err(format!("{ip} is not a public address")),
        url::Host::Domain(name) => {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            if !name.contains('.') {
                return Err(format!("{name} is not a public host name (no domain)"));
            }
            if name == "localhost" || PRIVATE_SUFFIXES.iter().any(|s| name.ends_with(s)) {
                return Err(format!("{name} is a private host name"));
            }
            // An all-numeric name the URL parser did not read as an address
            // (e.g. 10.1) is refused rather than guessed at.
            if name.split('.').all(|label| label.chars().all(|c| c.is_ascii_digit())) {
                return Err(format!("{name} is not a host name"));
            }
            if name.parse::<IpAddr>().is_ok() {
                return Err(format!("{name} is not a host name"));
            }
        }
        _ => {}
    }
    if let Some(port) = parsed.port() {
        if port != 80 && port != 443 && port < 1024 {
            return Err(format!("port {port} is not allowed for URL runs (80, 443 and 1024 and up are)"));
        }
    }
    let serialized = parsed.as_str();
    let mut out = String::with_capacity(serialized.len());
    let mut chars = serialized.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            let mut ahead = chars.clone();
            if hex_digit(ahead.next()) && hex_digit(ahead.next()) {
                out.push('%');
                continue;
            }
            out.push_str("%25");
        } else if keep(c) {
            out.push(c);
        } else {
            let mut buf = [0u8; 4];
            for byte in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    if out.chars().count() > MAX_URL_CHARS {
        return Err(format!("the URL is longer than {MAX_URL_CHARS} characters once encoded"));
    }
    Ok(out)
}

/// SHA-256 of the normalized URL, lowercase hex.
pub fn url_key(normalized: &str) -> String {
    let digest = Sha256::digest(normalized.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// A checked URL target for a run.
pub fn url_target(raw: &str, mode: &str) -> Result<UrlTarget, String> {
    let url = normalize_url(raw)?;
    let mode = match mode.trim() {
        "" | "open" => "open",
        "download" => "download",
        other => return Err(format!("unknown URL mode {other} (open or download)")),
    };
    Ok(UrlTarget { sha256: url_key(&url), url, mode: mode.to_string() })
}

/// URLs found in text (an email body), each normalized; invalid ones are
/// dropped, duplicates kept once, at most `limit`.
pub fn extract_urls(text: &str, limit: usize) -> Vec<String> {
    let mut found = Vec::new();
    let lower = text.to_ascii_lowercase();
    let mut at = 0;
    while found.len() < limit {
        let next = [lower[at..].find("http://"), lower[at..].find("https://")].into_iter().flatten().min();
        let Some(offset) = next else { break };
        let start = at + offset;
        let end = text[start..]
            .char_indices()
            .find(|(_, c)| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`' | ')' | ']' | '}'))
            .map(|(i, _)| start + i)
            .unwrap_or(text.len());
        let candidate = text[start..end].trim_end_matches(['.', ',', ';', ':', '!', '?']);
        if let Ok(url) = normalize_url(candidate) {
            if !found.contains(&url) {
                found.push(url);
            }
        }
        at = end.max(start + 1);
        if at >= text.len() {
            break;
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_http_and_https_urls_pass_and_are_normalized() {
        assert_eq!(normalize_url("https://Example.COM/a b?q='x'").unwrap(), "https://example.com/a%20b?q=%27x%27");
        assert_eq!(normalize_url("http://example.com:8080/").unwrap(), "http://example.com:8080/");
        assert_eq!(normalize_url("https://bücher.example/").unwrap(), "https://xn--bcher-kva.example/");
        assert_eq!(normalize_url("https://8.8.8.8/x").unwrap(), "https://8.8.8.8/x");
        let n = normalize_url("https://example.com/p\"<>`^|{}\\").unwrap();
        assert!(n.chars().all(keep), "{n}");
    }

    #[test]
    fn other_schemes_credentials_and_private_hosts_are_refused() {
        for bad in [
            "ftp://example.com/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            concat!("https://user", ":pw@example.com/"),
            "https://user@example.com/",
            "http://localhost/",
            "http://127.0.0.1/",
            "http://10.0.0.5/",
            "http://192.168.7.20/",
            "http://172.16.6.200:9243/",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.1.1/",
            "http://[::1]/",
            "http://[fd00::1]/",
            "http://[fe80::1]/",
            "http://[::ffff:10.0.0.1]/",
            "http://0.0.0.0/",
            "http://printer/",
            "http://nas.local/",
            "http://grafana.internal/",
            "http://router.home.arpa/",
            "https://example.com:22/",
            "https://example.com:25/",
            "http://2130706433/",
            "",
            "   ",
            "https://exa\nmple.com/",
        ] {
            assert!(normalize_url(bad).is_err(), "{bad:?} should be refused");
        }
        assert!(normalize_url(&format!("https://example.com/{}", "a".repeat(MAX_URL_CHARS))).is_err());
    }

    #[test]
    fn the_target_key_is_the_hash_of_the_normalized_url() {
        let a = url_target("https://Example.com/x", "").unwrap();
        let b = url_target("https://example.com/x", "open").unwrap();
        assert_eq!(a, b);
        assert_eq!(a.sha256.len(), 64);
        assert_eq!(url_target("https://example.com/x", "download").unwrap().mode, "download");
        assert!(url_target("https://example.com/x", "run").is_err());
    }

    #[test]
    fn urls_are_extracted_from_text() {
        let text = "Click https://evil.example/login?a=1. or <a href=\"http://x.example/p\">here</a> http://10.0.0.1/ https://evil.example/login?a=1";
        assert_eq!(extract_urls(text, 10), vec!["https://evil.example/login?a=1", "http://x.example/p"]);
        assert_eq!(extract_urls(text, 1).len(), 1);
        assert!(extract_urls("no links", 10).is_empty());
    }
}
