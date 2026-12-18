"""Build-time patch: frontend/app.py on FastAPI/Starlette 1.x (#4575).

The releases that fix the Starlette and FastAPI advisories of #4575
(Starlette 1.x, FastAPI 0.16x) dropped two old call forms that upstream's
frontend/app.py still uses:

- `FastAPI(..., openapi_prefix=...)`: FastAPI had kept `openapi_prefix` only as
  an alias (`self.root_path = root_path or openapi_prefix`) and removed it; the
  frontend then fails at import. `root_path=` is the replacement the alias
  pointed at.
- `templates.TemplateResponse(name, {"request": request})`: Starlette 1.0
  removed the name-first signature; the request is now the first argument.
  Every page served through a template (the Vue index, the 404 and 500 pages)
  answered 500 with "unhashable type: 'dict'" until this was changed.

Exact-match replace + idempotency marker, same convention as
webhook_ssrf_allowlist_patch.py. Drop it once upstream's app.py moves.
"""

import pathlib
import sys

TARGET = pathlib.Path("/srv/frontend/app.py")
MARKER = "# apiary-patch: FastAPI/Starlette 1.x call forms (#4575)"

REPLACEMENTS = [
    (
        "    openapi_prefix=ROOT_API_ENDPOINT,\n",
        "    root_path=ROOT_API_ENDPOINT,\n",
    ),
    (
        'vue_index.TemplateResponse("index.html", {"request": request})',
        'vue_index.TemplateResponse(request, "index.html")',
    ),
    (
        'templates.TemplateResponse("500.html", {"request": request})',
        'templates.TemplateResponse(request, "500.html")',
    ),
    (
        'templates.TemplateResponse("404.html", {"request": request})',
        'templates.TemplateResponse(request, "404.html")',
    ),
]

text = TARGET.read_text()

if MARKER in text:
    sys.exit(0)  # already patched, idempotent no-op

for old, new in REPLACEMENTS:
    count = text.count(old)
    if count != 1:
        sys.exit(
            f"starlette_1_patch: expected exactly 1 match for {old!r}, found {count} in {TARGET}"
        )
    text = text.replace(old, new, 1)

TARGET.write_text(f"{MARKER}\n{text}")
