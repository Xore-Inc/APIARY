"""Compatibility and response-safety patch for the pinned SNARE release."""

from pathlib import Path


cloner = Path("/opt/snare/snare/cloner.py")
source = cloner.read_text()
needle = '            "content-length",\n            "date",'
replacement = (
    '            "content-length",\n'
    '            "keep-alive",\n'
    '            "proxy-authenticate",\n'
    '            "proxy-authorization",\n'
    '            "te",\n'
    '            "trailer",\n'
    '            "transfer-encoding",\n'
    '            "upgrade",\n'
    '            "date",'
)
if needle not in source:
    raise SystemExit("SNARE cloner header patch target was not found")
cloner.write_text(source.replace(needle, replacement, 1))

server = Path("/opt/snare/snare/server.py")
source = server.read_text()
needle = "        return web.Response(body=content, status=status_code, headers=headers)"
replacement = """        # Cached metadata can predate the cloner filter. Never replay HTTP
        # framing or hop-by-hop headers; aiohttp generates correct framing.
        for name in (
            \"Connection\",
            \"Content-Length\",
            \"Keep-Alive\",
            \"Proxy-Authenticate\",
            \"Proxy-Authorization\",
            \"TE\",
            \"Trailer\",
            \"Transfer-Encoding\",
            \"Upgrade\",
        ):
            headers.popall(name, None)

        return web.Response(body=content, status=status_code, headers=headers)"""
if needle not in source:
    raise SystemExit("SNARE response header patch target was not found")
server.write_text(source.replace(needle, replacement, 1))

# #3119: upstream issues sess_uuid pre-auth and on every request with no
# cookie attributes at all -- cookie-confidentiality-only today (no
# fixation, no reachable state-changing endpoint on this decoy), but a
# session-theft enabler the moment any XSS or authenticated flow lands here.
source = server.read_text()
needle = '                headers.add("Set-Cookie", "sess_uuid=" + cur_sess_id)'
replacement = (
    '                headers.add(\n'
    '                    "Set-Cookie",\n'
    '                    "sess_uuid=" + cur_sess_id + "; HttpOnly; Secure; SameSite=Lax",\n'
    '                )'
)
if needle not in source:
    raise SystemExit("SNARE session cookie patch target was not found")
server.write_text(source.replace(needle, replacement, 1))

# #3941 B6 (Python 3.15, aiohttp 3.14): since Python 3.14,
# asyncio.get_event_loop() raises when no loop has been set, and the snare
# entry script calls it twice at top level. Create and set the loop once;
# the second call then returns the same loop, as it did before.
entry = Path("/opt/snare/bin/snare")
source = entry.read_text()
needle = "    loop = asyncio.get_event_loop()\n    loop.run_until_complete(check_tanner())"
replacement = (
    "    loop = asyncio.new_event_loop()\n"
    "    asyncio.set_event_loop(loop)\n"
    "    loop.run_until_complete(check_tanner())"
)
if needle not in source:
    raise SystemExit("SNARE event loop patch target was not found")
entry.write_text(source.replace(needle, replacement, 1))

# verify_ssl is deprecated in aiohttp 3.x and removed in 4; ssl=False is the
# same setting (the decoy fetches its own cloned pages, certificate checks
# are off on purpose upstream).
source = server.read_text()
needle = "aiohttp.TCPConnector(verify_ssl=False)"
if needle not in source:
    raise SystemExit("SNARE TCPConnector patch target was not found")
server.write_text(source.replace(needle, "aiohttp.TCPConnector(ssl=False)", 1))
