# Requests to the platform's own services are kept without content.
#
# This sensor watches wg0, which carries every VPS-to-homeserver flow, not only
# the relayed decoy sessions. The dashboard, the sign-in service and the
# operators' tools are reached over the same interface. They are not decoys, so
# a request to one of them is recorded as what it was (when, method, status,
# sizes) in own_service.log, and nothing it said is written anywhere.
#
# own_service.log is a list of fields to keep. A field that a later Zeek or
# package adds to http.log or websocket.log therefore stays out by itself.
#
# The port decides, never the Host header or another name: anybody can send one
# of our names to a decoy, and that request is a decoy's record.

@load base/frameworks/analyzer/logging
@load base/frameworks/notice/weird
@load base/protocols/http
@load base/protocols/websocket

module OwnServices;

export {
    redef enum Log::ID += { LOG };

    ## The published ports of our own services on the homeserver. extract.zeek
    ## reads the same list. Every port that is not a decoy's belongs in it:
    ## scripts/tests/test_own_service_records.py compares it with the ports the
    ## host guard knows.
    const ports: set[port] = {
        19092/tcp,   # dashboard
        18080/tcp,   # sign-in service
        19601/tcp,   # Kibana
        19636/tcp,   # EveBox
        19080/tcp,   # Arkime viewer
        19091/tcp,   # TANNER web
        19426/tcp,   # canary token management
        19428/tcp,   # file system helper of the backend
        19500/tcp,   # decompiler page
        3552/tcp,    # Arcane
        9200/tcp,    # Elasticsearch
        5601/tcp,    # Kibana, its own port
    } &redef;

    type Info: record {
        ts: time &log;
        uid: string &log;
        id: conn_id &log;
        trans_depth: count &log &optional;
        ## The method when it is one HTTP knows, otherwise "other": the word is
        ## the client's to choose.
        method: string &log &optional;
        status_code: count &log &optional;
        request_body_len: count &log &optional;
        response_body_len: count &log &optional;
    };
}

event zeek_init() &priority=5
    {
    Log::create_stream(OwnServices::LOG, [$columns=Info, $path="own_service"]);
    }

hook HTTP::log_policy(rec: HTTP::Info, id: Log::ID, filter: Log::Filter)
    {
    if ( rec$id$resp_p !in ports )
        return;

    local kept = Info($ts=rec$ts, $uid=rec$uid, $id=rec$id, $trans_depth=rec$trans_depth,
                      $request_body_len=rec$request_body_len,
                      $response_body_len=rec$response_body_len);
    if ( rec?$method )
        kept$method = rec$method in HTTP::http_methods ? rec$method : "other";
    if ( rec?$status_code )
        kept$status_code = rec$status_code;
    Log::write(OwnServices::LOG, kept);
    break;
    }

# That a WebSocket was opened stays (own_service.log has its request); without
# any row of this kind the freshness watch would take the log for dead.
hook WebSocket::log_policy(rec: WebSocket::Info, id: Log::ID, filter: Log::Filter)
    {
    if ( rec$id$resp_p !in ports )
        return;
    delete rec$host;
    delete rec$uri;
    delete rec$user_agent;
    delete rec$subprotocol;
    delete rec$client_protocols;
    delete rec$server_extensions;
    delete rec$client_extensions;
    }

# What runs inside it is not looked at: every protocol found there would be a log
# of its own.
hook WebSocket::configure_analyzer(c: connection, aid: count, config: WebSocket::AnalyzerConfig)
    {
    if ( c$id$resp_p in ports )
        config$use_dpd = F;
    }

# What was odd stays, the piece of the request it was found in does not.
hook Weird::log_policy(rec: Weird::Info, id: Log::ID, filter: Log::Filter)
    {
    if ( rec?$id && rec$id$resp_p in ports )
        delete rec$addl;
    }

# A file's row says what became of it (#4670); its name is content.
hook Files::log_policy(rec: Files::Info, id: Log::ID, filter: Log::Filter)
    {
    if ( rec?$id && rec$id$resp_p in ports )
        delete rec$filename;
    }

hook Analyzer::Logging::log_policy(rec: Analyzer::Logging::Info, id: Log::ID, filter: Log::Filter)
    {
    if ( ! rec?$id || rec$id$resp_p !in ports )
        return;
    # The parser's words can quote what it could not read.
    rec$failure_reason = "";
    delete rec$failure_data;
    }
