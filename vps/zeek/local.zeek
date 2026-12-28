# Zeek site config for the VPS sensor (#1742, S5 per #1727 §0).
#
# Kept close to dev/sensing-lab/local.zeek on purpose: what the lab measured is
# only evidence about production if production loads the same scripts. The
# differences below are all about running live rather than over a pcap.

# Every zkg-installed package: JA4+, HASSH, and the ICSNPP parsers.
@load packages

# Do not discard packets whose TCP/UDP checksum looks wrong.
#
# Both sensors capture on interfaces where the checksum is computed after the
# packet is handed to the kernel -- NIC transmit offload on the VPS NIC, and
# the tunnel on wg0 -- so outbound packets are seen before the checksum exists.
# Zeek validates by default and silently drops the payload of anything that
# fails, which meant it was discarding almost everything the *responder* sent.
#
# Measured over six hours before this was set:
#
#   sensor        flows    responder bad-checksum   responder data   responder SYN-ACK
#   zeek (VPS)   58,153            66.4%                 0.7%              0.0%
#   zeek-proxy   15,483            94.5%                 0.9%              0.0%
#
# ('c' and 'd' and 'h' in conn.log's history string; lowercase is the
# responder.) A sensor that sees one side of every conversation is not a
# partial sensor, it is a misleading one: server banners never appeared, so
# ssh.log carried a client version and nothing else and HASSH could never fire
# (#1730); resp_bytes was ~0, so any byte total counted a single direction;
# and conn_state was dominated by SH/S0, which reads as "no response" rather
# than "response discarded".
#
# This is the standard treatment for live capture off an offloading NIC. The
# cost is that genuinely corrupt packets are now analysed too -- acceptable
# here, because on this perimeter a malformed packet is far more likely to be
# our own offload artifact than a real transmission error, and the alternative
# is not seeing the honeypots answer at all.
redef ignore_checksums = T;

# JSON, one object per line, so Filebeat's ndjson parser reads it directly.
@load policy/tuning/json-logs

# Community ID on conn.log. Built in since Zeek 6, and the key that joins these
# records to Suricata, portbridge and huginn-sidecar. Seed 0 to match
# suricata.yaml's community-id-seed -- a different seed still produces
# well-formed IDs that silently never match anything.
@load policy/protocols/conn/community-id-logging

# #4654: capture_loss.log, an estimate every 15 minutes of TCP bytes that were
# acknowledged but never seen. Its records go to capture-stats-v1-*.
@load policy/misc/capture-loss
# Its notices would be events: a Zeek that hears nothing would write one every
# interval and read as alive. The records themselves say the same thing.
redef Notice::ignored_types += { CaptureLoss::Too_Little_Traffic, CaptureLoss::Too_Much_Loss };

# #1764: IEC-104 on 2404. ICSNPP covers every other ICS port we expose but
# not this one, so without it 2404 produces a conn.log row and nothing else.
@load /usr/local/share/zeek-site/iec104/iec104.hlto
@load /usr/local/share/zeek-site/iec104/iec104.zeek

# MD5/SHA1/SHA256 for every file seen on the wire, so an artefact joins to
# honeypot.shasum and the payload pipeline by hash.
@load base/files/hash

# NOT loaded: policy/frameworks/files/extract-all-files.zeek.
# That writes every file crossing the wire -- live attacker-delivered malware
# included -- to disk. It is the subject of #1738 and needs a storage and
# handling posture attached before it goes anywhere near the VPS.

# Hourly rotation. Zeek renames the active file rather than creating a new one,
# which is inode-stable: a Filebeat harvester already attached follows the
# rename through to EOF and then picks up the freshly created log, exactly the
# property that makes Suricata's own rotate-interval safe here. Copytruncate
# would not be.
redef Log::default_rotation_interval = 1hr;
# No gzip postprocessor: Filebeat cannot read a compressed rotated file, and
# retention is the ILM policy's job, not the sensor's.
redef Log::default_rotation_postprocessor_cmd = "";

# The VPS's own addresses. Without this Zeek has no notion of inside vs
# outside, and every scan looks like it originates locally.
#
# The public address is deployment-specific and this repository is public, so
# it comes from the environment rather than being written here -- the same
# reasoning as suricata.yaml's SURICATA_HOME_NET, which is injected at runtime
# for exactly this. ZEEK_LOCAL_NETS is a comma-free Zeek subnet list; the
# tunnel subnet is always ours and is safe to state.
#
# Unset degrades honestly: Zeek still parses every packet and every log still
# carries the full 5-tuple, it simply cannot label a direction as inbound.
const local_nets_env = getenv("ZEEK_LOCAL_NETS") &redef;

redef Site::local_nets = { 10.8.0.0/24 };

event zeek_init() &priority=10 {
    if ( local_nets_env == "" )
        return;

    local parts = split_string(local_nets_env, / /);
    for ( i in parts ) {
        if ( parts[i] != "" )
            add Site::local_nets[to_subnet(parts[i])];
    }
}
