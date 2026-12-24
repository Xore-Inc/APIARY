//! Addresses of the sensor fleet, independent of the host running the API.
//! The VPS relay and homeserver sensor addresses describe captured traffic;
//! moving an HTTP API to another machine must not change their meaning.

use std::{net::Ipv4Addr, sync::OnceLock};

pub const DEFAULT_TUNNEL_PEER_IP: &str = "10.8.0.1";
pub const DEFAULT_TUNNEL_SENSOR_IP: &str = "10.8.0.2";

fn validated_ip(name: &str, value: &str) -> Result<String, String> {
    let value = value.trim();
    value
        .parse::<Ipv4Addr>()
        .map(|ip| ip.to_string())
        .map_err(|_| format!("{name} must be an IPv4 address"))
}

fn configured_ip(name: &str, default: &str) -> String {
    let value = std::env::var(name).unwrap_or_else(|_| default.to_string());
    validated_ip(name, &value).unwrap_or_else(|error| panic!("{error}"))
}

pub fn tunnel_peer_ip() -> &'static str {
    static IP: OnceLock<String> = OnceLock::new();
    IP.get_or_init(|| configured_ip("HONEYPOT_TUNNEL_PEER_IP", DEFAULT_TUNNEL_PEER_IP))
}

pub fn tunnel_sensor_ip() -> &'static str {
    static IP: OnceLock<String> = OnceLock::new();
    IP.get_or_init(|| configured_ip("HONEYPOT_TUNNEL_SENSOR_IP", DEFAULT_TUNNEL_SENSOR_IP))
}

/// Ports on the sensor host that only the fleet's own services listen on: the
/// operator UIs the VPS gateways reach through the tunnel (Kibana, EveBox,
/// Arkime, Tanner, RevDeck, Arcane, Keycloak, the dashboard)
/// and the swarm gossip port. Their traffic crosses the tunnel from the same
/// peer address as forwarded attacker connections, so the address alone cannot
/// tell them apart; the port can, because no portbridge rule forwards them.
/// Override with `HONEYPOT_FLEET_SERVICE_PORTS` (comma or space separated).
pub const DEFAULT_FLEET_SERVICE_PORTS: &[u16] = &[19500, 8899, 19601, 19091, 19636, 19080, 19092, 18080, 3552, 7946];

fn parse_ports(raw: &str) -> Option<Vec<u16>> {
    let mut ports = Vec::new();
    for part in raw.split(|c: char| c == ',' || c.is_whitespace()).filter(|part| !part.is_empty()) {
        ports.push(part.parse::<u16>().ok()?);
    }
    (!ports.is_empty()).then_some(ports)
}

pub fn fleet_service_ports() -> &'static [u16] {
    static PORTS: OnceLock<Vec<u16>> = OnceLock::new();
    PORTS.get_or_init(|| {
        std::env::var("HONEYPOT_FLEET_SERVICE_PORTS")
            .ok()
            .and_then(|raw| parse_ports(&raw))
            .unwrap_or_else(|| DEFAULT_FLEET_SERVICE_PORTS.to_vec())
    })
}

/// The addresses whose traffic is the fleet's own, from the maintained list
/// (`HONEYPOT_SELF_IPS`, which `dashboard::self_addresses` resolves) plus the
/// homeserver's tunnel address. The tunnel peer is deliberately NOT in it: a
/// connection from the peer address is a forwarded attacker whose real address
/// has not been recovered, not our own traffic.
pub fn fleet_internal_addresses(self_addresses: &[String], tunnel_peer: &str, tunnel_sensor: &str) -> Vec<String> {
    let mut out: Vec<String> = self_addresses.iter().filter(|ip| ip.as_str() != tunnel_peer).cloned().collect();
    if !out.iter().any(|ip| ip == tunnel_sensor) {
        out.push(tunnel_sensor.to_string());
    }
    out
}

/// The filter that selects documents produced by the fleet itself, among those
/// that carry no `source.ip` (the ingest pipeline drops fleet addresses from
/// `source.ip`, so "no source address" mixes attackers whose address was not
/// recovered with our own DNS, NTP, ICMP, health checks and operator UIs).
///
/// A document is fleet-internal when the originating address Zeek saw is one of
/// ours (`zeek.id.orig_h`: the VPS public address, the homeserver, link-local,
/// loopback), when a sensor kept one of ours as `honeypot.fleet_peer`, or when
/// it came from the tunnel peer to a port only the fleet's own services use.
pub fn fleet_internal_filter() -> serde_json::Value {
    use serde_json::json;
    let peer = tunnel_peer_ip();
    let ours = fleet_internal_addresses(&crate::dashboard::self_addresses(), peer, tunnel_sensor_ip());
    json!({"bool": {"minimum_should_match": 1, "should": [
        {"terms": {"zeek.id.orig_h": ours}},
        {"terms": {"honeypot.fleet_peer": ours}},
        crate::viewer_search::decides_nothing(json!({"prefix": {"zeek.id.orig_h": "fe80:"}})),
        crate::viewer_search::decides_nothing(json!({"prefix": {"zeek.id.orig_h": "127."}})),
        crate::viewer_search::decides_nothing(json!({"prefix": {"zeek.id.orig_h": "169.254."}})),
        {"term": {"zeek.id.orig_h": "::1"}},
        {"bool": {"filter": [
            {"term": {"zeek.id.orig_h": peer}},
            {"terms": {"destination.port": fleet_service_ports()}}
        ]}}
    ]}})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fleet_addresses_accept_host_specific_ipv4() {
        assert_eq!(validated_ip("peer", " 192.0.2.7 "), Ok("192.0.2.7".into()));
    }

    #[test]
    fn malformed_fleet_addresses_fail_closed() {
        for value in ["", "not-an-ip", "2001:db8::1", "10.8.0.1:1234"] {
            assert_eq!(
                validated_ip("peer", value),
                Err("peer must be an IPv4 address".into())
            );
        }
    }

    #[test]
    fn the_tunnel_peer_is_never_fleet_internal_but_the_homeserver_is() {
        let ours = fleet_internal_addresses(
            &["203.0.113.7".to_string(), "10.8.0.1".to_string()],
            "10.8.0.1",
            "10.8.0.2",
        );
        assert_eq!(ours, vec!["203.0.113.7".to_string(), "10.8.0.2".to_string()]);
        // A configured homeserver address is not listed twice.
        let again = fleet_internal_addresses(&["10.8.0.2".to_string()], "10.8.0.1", "10.8.0.2");
        assert_eq!(again, vec!["10.8.0.2".to_string()]);
    }

    #[test]
    fn service_ports_parse_or_fall_back() {
        assert_eq!(parse_ports("19500, 8899 3552"), Some(vec![19500, 8899, 3552]));
        assert_eq!(parse_ports(""), None);
        assert_eq!(parse_ports("19500,banana"), None);
        assert_eq!(parse_ports("70000"), None);
        // No portbridge-forwarded attacker port is on the default list.
        for forwarded in [22u16, 23, 445, 5060, 19022, 19023, 5900, 8443] {
            assert!(!DEFAULT_FLEET_SERVICE_PORTS.contains(&forwarded), "{forwarded}");
        }
    }

    #[test]
    fn the_filter_keeps_the_peer_out_of_the_address_list_and_gates_it_by_port() {
        let filter = fleet_internal_filter();
        let should = filter["bool"]["should"].as_array().unwrap();
        let addresses = should[0]["terms"]["zeek.id.orig_h"].as_array().unwrap();
        assert!(addresses.iter().all(|ip| ip != tunnel_peer_ip()));
        assert!(addresses.iter().any(|ip| ip == tunnel_sensor_ip()));
        let gated = should.last().unwrap();
        assert_eq!(gated["bool"]["filter"][0]["term"]["zeek.id.orig_h"], tunnel_peer_ip());
        assert!(gated["bool"]["filter"][1]["terms"]["destination.port"].as_array().unwrap().len() >= 5);
    }
}
