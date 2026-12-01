//! Validation for the outbound webhook targets the backend is configured
//! with (#3992): `ALERT_WEBHOOK_URL` and `CANARYTOKENS_ADAPTER_WEBHOOK_URL`.
//!
//! Rule (Xore, 2026-11-27): `http://` is allowed only when the target is
//! private or loopback. Any other target must be `https://`. "Private" means
//! a loopback address, an RFC 1918 or ULA (fc00::/7) address, a link-local
//! literal (169.254.0.0/16, fe80::/10), or a single-label service name such
//! as `canarytokens-adapter`, which only resolves inside one docker network.
//! A dotted name is public for this purpose, even under `.internal`.
//!
//! Errors name the variable and never echo the URL, so a rejected value
//! does not end up in logs or API responses.

use std::net::IpAddr;

/// Checks one configured webhook target. `var` is the environment variable
/// the value came from, used only to name it in the error.
pub fn validate(var: &str, raw: &str) -> Result<String, String> {
    let url = reqwest::Url::parse(raw.trim()).map_err(|_| format!("{var} is not a valid URL"))?;
    match url.scheme() {
        "http" | "https" => {}
        _ => return Err(format!("{var} must be an http or https URL")),
    }
    let host = url.host_str().filter(|h| !h.is_empty()).ok_or_else(|| format!("{var} has no host"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("{var} must not carry credentials in the URL"));
    }
    if url.fragment().is_some() {
        return Err(format!("{var} must not contain a fragment"));
    }
    if url.scheme() == "http" && !is_private_host(host) {
        return Err(format!(
            "{var} must use https:// unless its host is loopback, private or a single-label service name"
        ));
    }
    Ok(url.to_string())
}

/// Reads an optional webhook variable: `Ok(None)` when it is unset or empty,
/// the validated value otherwise, and the error text when it is set but
/// refused.
pub fn from_env(var: &str) -> Result<Option<String>, String> {
    match std::env::var(var) {
        Ok(raw) if !raw.trim().is_empty() => validate(var, &raw).map(Some),
        _ => Ok(None),
    }
}

/// Whether an http target's host is one the rule lets through without TLS.
/// `host` is `Url::host_str`, so an IPv6 literal still carries its brackets.
pub fn is_private_host(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    match bare.parse::<IpAddr>() {
        Ok(ip) => is_private_ip(ip),
        // A name with no dot is a single-label service name (or localhost).
        Err(_) => !bare.contains('.'),
    }
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
                || v6.to_ipv4_mapped().is_some_and(|v4| is_private_ip(IpAddr::V4(v4)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAR: &str = "ALERT_WEBHOOK_URL";

    #[test]
    fn https_to_a_public_host_is_accepted() {
        assert_eq!(validate(VAR, "https://hooks.example.test/a").unwrap(), "https://hooks.example.test/a");
        assert!(validate(VAR, "https://203.0.113.9/hook").is_ok());
    }

    #[test]
    fn http_to_a_loopback_or_private_target_is_accepted() {
        for url in [
            "http://127.0.0.1:9000/hook",
            "http://localhost:9000/hook",
            "http://[::1]:9000/hook",
            "http://10.8.0.1/hook",
            "http://172.16.36.5:8090/",
            "http://192.168.42.250/hook",
            "http://169.254.10.1/hook",
            "http://[fd00::5]/hook",
            "http://[fe80::1]/hook",
            "http://[::ffff:10.0.0.7]/hook",
            "http://canarytokens-adapter:8090/",
        ] {
            assert!(validate(VAR, url).is_ok(), "rejected private target {url}");
        }
    }

    #[test]
    fn http_to_a_public_host_is_rejected() {
        for url in [
            "http://hooks.example.test/hook",
            "http://8.8.8.8/hook",
            "http://[2001:db8::1]/hook",
            "http://canarytokens-adapter.internal:8090/",
            "http://172.32.0.1/hook",
        ] {
            let err = validate(VAR, url).unwrap_err();
            assert!(err.contains("https://"), "{url}: {err}");
        }
    }

    #[test]
    fn userinfo_and_fragments_are_rejected_whatever_the_scheme() {
        assert!(validate(VAR, "https://user:pass@hooks.example.test/").is_err());
        assert!(validate(VAR, "http://user@127.0.0.1/").is_err());
        assert!(validate(VAR, "https://hooks.example.test/#frag").is_err());
    }

    #[test]
    fn other_schemes_and_garbage_are_rejected() {
        for url in ["", "not-a-url", "file:///tmp/hook", "ftp://127.0.0.1/", "javascript:alert(1)"] {
            assert!(validate(VAR, url).is_err(), "accepted {url:?}");
        }
    }

    #[test]
    fn the_error_names_the_variable_and_never_the_url() {
        let secret_like = "http://hooks.example.test/a-very-specific-path-7731";
        let err = validate("CANARYTOKENS_ADAPTER_WEBHOOK_URL", secret_like).unwrap_err();
        assert!(err.contains("CANARYTOKENS_ADAPTER_WEBHOOK_URL"), "{err}");
        assert!(!err.contains("a-very-specific-path"), "the URL was echoed: {err}");
        assert!(!err.contains("hooks.example.test"), "the host was echoed: {err}");
    }

    #[test]
    fn from_env_treats_unset_and_blank_as_disabled() {
        let var = "APIARY_TEST_WEBHOOK_URL_3992";
        std::env::remove_var(var);
        assert_eq!(from_env(var), Ok(None));
        std::env::set_var(var, "   ");
        assert_eq!(from_env(var), Ok(None));
        std::env::set_var(var, "http://hooks.example.test/");
        assert!(from_env(var).is_err());
        std::env::remove_var(var);
    }
}
