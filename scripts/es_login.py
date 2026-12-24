"""Elasticsearch login for the one-off scripts that use urllib (#3981).

Env:
    ES_CURL_CONFIG   a file with `user = "name:password"`, as in
                     /etc/apiary/es-clients/<user>.curlrc
    ES_CA_CERT       the CA certificate the cluster's certificate is checked with

`install()` applies both to every later urllib request in the process. The
login goes to https URLs only: a plain-HTTP address may be the Elasticsearch
decoy, which must never see it.
"""

from __future__ import annotations

import base64
import os
import re
import ssl
import urllib.request


class _HTTPSLogin(urllib.request.HTTPSHandler):
    def __init__(self, context: ssl.SSLContext, header: str):
        super().__init__(context=context)
        self._header = header

    def https_request(self, request):
        if self._header:
            request.add_unredirected_header("Authorization", self._header)
        return super().https_request(request)


def install() -> None:
    context = ssl.create_default_context(cafile=os.environ.get("ES_CA_CERT") or None)
    header = ""
    if path := os.environ.get("ES_CURL_CONFIG"):
        with open(path, encoding="utf-8") as handle:
            match = re.search(r'^\s*user\s*=\s*"?([^"\n]+)"?\s*$', handle.read(), re.M)
        if not match:
            raise SystemExit(f"{path} has no `user = ...` line")
        header = "Basic " + base64.b64encode(match[1].encode()).decode()
    urllib.request.install_opener(urllib.request.build_opener(_HTTPSLogin(context, header)))
