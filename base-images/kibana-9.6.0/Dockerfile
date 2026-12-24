# Derived base image (#3923): ghcr.io/xore-inc/base-kibana:9.6.0.
# The upstream image below, patched where a package upgrade does not reach:
# - the Red Hat fixes (curl, glibc, openssl, python, sqlite, ...) applied with microdnf;
# - the node modules the gate flags are replaced in place with their fixed releases:
#   cross-spawn 7.0.6 -> 7.1.1, dompurify 3.4.17 -> 3.5.0, minimatch 11.0.4 -> 11.0.7,
#   ws 8.22.0 -> 8.23.0, tedious 20.0.0 -> 20.4.1, mysql2 3.24.3 -> 3.25.0,
#   axios 1.20.0 -> 1.22.0 (same majors),
#   tar 7.5.22 -> 8.0.2 (the 7.x line has no fix for most of its findings; tar 8 has no
#   dependencies of its own), parse5 7.3.0 -> 8.1.1 and domutils 3.2.2 -> 4.1.2
#   (the 3.x line has no fix; both ship only as an ES module, which Kibana's
#   node 24 can require()). Each package is
#   installed with its dependencies by npm in a throwaway stage (Debian's own npm,
#   which does not use the tar module being replaced) and copied over the old
#   directory with the dependencies nested next to it, so no other module sees a
#   different version.
# - domutils 4.1.2 is NOT the released module byte for byte: two lines are added
#   at the end of its dist/index.js (#5156),
#       export { isTag, isText, isComment, isCDATA, isDocument, hasChildren } from "domhandler";
#       export function findOneChild(test, nodes) { return nodes.find(test); }
#   Version 4 stopped passing on these seven names. css-select 5 uses the whole
#   domutils namespace as its adapter and calls adapter.isTag, and cheerio-select 2
#   takes isTag from it, so without them every cheerio select throws (Kibana's
#   reporting request validator and the security solution's feed adapter use
#   cheerio). No release of cheerio or cheerio-select takes domutils 4 yet. The six
#   type checks come from the module's own domhandler; findOneChild is version 3's
#   one line. The code that fixes the findings (getFeed, removeSubsets) is the
#   released 4.1.2 unchanged. The build fails if the released module exports one
#   of the names already, or if one is missing afterwards. The addition goes when
#   cheerio and cheerio-select take domutils 4, or with the review trigger below.
# - the last step calls the users of domutils and axios with Kibana's own node, the
#   way Kibana's server code does, and compares with the answers of the upstream
#   image; then a feed of nested items and a find() below deeply nested elements,
#   the two fixed findings, which have to stay quick.
# The change is exercised against a live Elasticsearch (Kibana starts, answers its
# status API and a saved-object request) before a re-pin merges. Review trigger: a
# Kibana 9.6.1 or later that ships these modules fixed.
# See docs/CI-CD.md, "Derived base images".
FROM docker.elastic.co/kibana/kibana:9.6.0@sha256:3f5058edf5156bd99aa0c0fb0dac50a662f46e87b56fbbc64a98aa4b21a1e3d4 AS upstream

FROM ghcr.io/xore-inc/base-debian:trixie-slim@sha256:03dcdbd5884394f64fe80fd54aff9ed7687af2a9d3e4ad09a62ff43c5d9a32f5 AS modules
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y install --no-install-recommends nodejs npm ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# every spec in the loop is pinned to an exact version
# hadolint ignore=DL3016
RUN set -eu; \
    for spec in cross-spawn@7.1.1 dompurify@3.5.0 minimatch@11.0.7 ws@8.23.0 tedious@20.4.1 mysql2@3.25.0 parse5@8.1.1 tar@8.0.2 axios@1.22.0 domutils@4.1.2; do \
        name=${spec%@*}; \
        mkdir -p "/stage/$name"; cd "/stage/$name"; \
        npm install --omit=dev --ignore-scripts --no-audit --no-fund --no-package-lock --prefix . "$spec"; \
        mkdir -p "/out/$name"; \
        cp -a "node_modules/$name/." "/out/$name/"; \
        rm -rf "/out/$name/node_modules"; \
        for dep in node_modules/* node_modules/.bin; do \
            [ "$dep" = "node_modules/$name" ] && continue; [ "$dep" = "node_modules/.bin" ] && continue; \
            mkdir -p "/out/$name/node_modules"; cp -a "$dep" "/out/$name/node_modules/"; \
        done; \
    done; \
    ls /out
# The seven names domutils 3 passed on and 4 does not (see the header). The file
# ends without a newline, after a comment: the addition starts on a line of its own.
RUN set -eu; \
    names='isTag isText isComment isCDATA isDocument hasChildren findOneChild'; \
    NAMES="$names" node -e 'const d = require("/out/domutils"); const there = process.env.NAMES.split(" ").filter((n) => n in d); if (there.length) { console.error("domutils exports " + there.join(", ") + " itself now: take these out of the addition"); process.exit(1); }'; \
    printf '%s\n' '' \
        'export { isTag, isText, isComment, isCDATA, isDocument, hasChildren } from "domhandler";' \
        'export function findOneChild(test, nodes) { return nodes.find(test); }' >>/out/domutils/dist/index.js; \
    NAMES="$names" node -e 'const d = require("/out/domutils"); const missing = process.env.NAMES.split(" ").filter((n) => typeof d[n] !== "function"); if (missing.length) { console.error("domutils still lacks " + missing.join(", ")); process.exit(1); }'; \
    tail -n 2 /out/domutils/dist/index.js

FROM upstream
USER root
RUN microdnf -y upgrade && microdnf clean all
RUN for p in cross-spawn dompurify minimatch ws tedious mysql2 parse5 tar axios domutils; do rm -rf "/usr/share/kibana/node_modules/$p"; done
COPY --from=modules --chown=root:root /out/ /usr/share/kibana/node_modules/
RUN cd /usr/share/kibana/node_modules \
    && chown -R root:root cross-spawn dompurify minimatch ws tedious mysql2 parse5 tar axios domutils \
    && chmod -R go-w,a+rX cross-spawn dompurify minimatch ws tedious mysql2 parse5 tar axios domutils
USER 1000:0
# The users of the replaced domutils and axios, called with Kibana's own node.
RUN cd /usr/share/kibana && node/default/bin/node - <<'EOF'
// The users of the replaced domutils and axios, called the way Kibana's
// server code calls them (cheerio.load, select, text, html), with the
// answers the upstream image gives; then the two fixed behaviours.
const assert = require("node:assert/strict");
const cheerio = require("cheerio");
const htmlparser2 = require("htmlparser2");
const cssSelect = require("css-select");
const html =
  '<html><body><div id=a class="x y"><p>one <b>two</b></p><p class=k>three &amp; four</p>' +
  '<ul><li>1</li><li class=k>2</li><li>3</li></ul><a href="/u?a=1&amp;b=2">link</a><!-- c --></div>' +
  "<div id=b><span>five</span></div></body></html>";
const $ = cheerio.load(html);
const calls = [
  ["domutils loads", () => typeof require("domutils").getFeed, "function"],
  ["cheerio.load", () => typeof $, "function"],
  ["select p", () => $("p").length, 2],
  ["select .k", () => $(".k").map((i, e) => $(e).text()).get(), ["three & four", "2"]],
  ["select li:nth-child(2)", () => $("li:nth-child(2)").text(), "2"],
  ["select div > p + p", () => $("div > p + p").text(), "three & four"],
  ["select :contains", () => $("p:contains(two)").length, 1],
  ["select [href^=/u]", () => $('a[href^="/u"]').attr("href"), "/u?a=1&b=2"],
  ["select :not(.k):has(b)", () => $("p:not(.k):has(b)").html(), "one <b>two</b>"],
  ["text()", () => $("#a").text(), "one twothree & four123link"],
  ["html()", () => $("#a").html(),
    '<p>one <b>two</b></p><p class="k">three &amp; four</p><ul><li>1</li><li class="k">2</li><li>3</li></ul><a href="/u?a=1&amp;b=2">link</a><!-- c -->'],
  ["outer html", () => $.html("#b"), '<div id="b"><span>five</span></div>'],
  ["find, parents, siblings", () => [$("b").parents().length, $("li").first().siblings().length, $("#a").find("li").length], [4, 2, 3]],
  ["remove, replaceWith, append, prepend", () => {
    const c = cheerio.load(html);
    c("ul").remove();
    c("p.k").replaceWith("<i>r</i>");
    c("#b").append("<em>x</em>").prepend("<u>y</u>");
    return c("body").html();
  }, '<div id="a" class="x y"><p>one <b>two</b></p><i>r</i><a href="/u?a=1&amp;b=2">link</a><!-- c --></div><div id="b"><u>y</u><span>five</span><em>x</em></div>'],
  ["closest, next, prev", () => [$("b").closest("div").attr("id"), $("p").first().next().text(), $("ul").prev().text()], ["a", "three & four", "three & four"]],
  ["htmlparser2.parseDocument and its DomUtils", () => {
    const d = htmlparser2.parseDocument("<r><x id=q>t<y/></x><x>u</x></r>", { xmlMode: true });
    const D = htmlparser2.DomUtils;
    return [D.getElementsByTagName("x", d).length, D.textContent(d), D.getOuterHTML(D.getElementById("q", d), { xmlMode: true }), D.findAll((e) => e.name === "y", d.children).length, typeof D.isTag];
  }, [2, "tu", '<x id="q">t<y/></x>', 1, "function"]],
  ["htmlparser2.parseFeed", () => {
    const f = htmlparser2.parseFeed('<rss version="2.0"><channel><title>T</title><item><title>i1</title><link>http://e/1</link></item></channel></rss>');
    return [f.type, f.title, f.items.length, f.items[0].link];
  }, ["rss", "T", 1, "http://e/1"]],
  ["css-select", () => {
    const d = htmlparser2.parseDocument(html);
    return [cssSelect.selectAll("li.k, span", d).length, cssSelect.is(cssSelect.selectOne("p", d), "p:first-child"), cssSelect.selectAll("div:has(> span)", d).length];
  }, [2, true, 1]],
  ["Kibana's reporting request validator", () => {
    const { validateJobParams } = require("/usr/share/kibana/node_modules/@kbn/reporting-plugin/server/routes/common/request_handler/validator.js");
    return validateJobParams({ title: "a<script>x</script><b>b</b> &amp; c", objectType: "search<style>p{}</style>", version: "9.6.0" });
  }, { objectType: "search", title: "ab & c", version: "9.6.0" }],
  ["axios", () => {
    const a = require("axios");
    return [typeof a, typeof a.get, typeof a.create, typeof a.isAxiosError, typeof a.AxiosError];
  }, ["function", "function", "function", "function", "function"]],
];
let failed = 0;
for (const [name, run, want] of calls) {
  try {
    assert.deepEqual(run(), want);
    console.log(`ok   ${name}`);
  } catch (error) {
    failed++;
    console.log(`FAIL ${name}: ${String(error.message).split("\n")[0]}`);
  }
}
// The two findings fixed in domutils 4.1: each used to take time and memory
// that grow with N * M (domutils 3.2.2 on the build host: 4.3 s for 4,000,000
// media entries, and 2.7 s; 4.1.2: about 20 ms each). They have to stay quick.
const N = 2000;
const M = 2000;
const LIMIT_MS = Number(process.env.LIMIT_MS || 1000);
const timed = [
  ["a feed of nested items", () => {
    const media = '<media:content url="http://e/m" medium="image"/>'.repeat(M);
    const feed = htmlparser2.parseFeed(`<rss version="2.0"><channel><title>T</title>${"<item><title>t</title>".repeat(N)}${media}${"</item>".repeat(N)}</channel></rss>`);
    const entries = feed.items.reduce((sum, item) => sum + item.media.length, 0);
    assert.ok(feed.items.length >= 1 && entries <= M, `${entries} media entries from ${M} elements`);
    return `${feed.items.length} item(s), ${entries} media entries`;
  }],
  ["find() below deeply nested elements", () => {
    const deep = cheerio.load(`${"<div>".repeat(N)}${"<p><i>x</i></p>".repeat(M)}${"</div>".repeat(N)}`, { xml: true });
    const found = deep("p").find("i").length;
    assert.equal(found, M);
    return `${found} found`;
  }],
];
for (const [name, run] of timed) {
  const start = process.hrtime.bigint();
  let said;
  try { said = run(); } catch (error) { said = `threw ${String(error.message).split("\n")[0]}`; failed++; }
  const ms = Number((process.hrtime.bigint() - start) / 1000000n);
  if (ms > LIMIT_MS) failed++;
  console.log(`${ms > LIMIT_MS || said.startsWith("threw") ? "FAIL" : "ok  "} ${name}: ${said} in ${ms} ms (limit ${LIMIT_MS})`);
}
if (failed) { console.error(`${failed} call(s) failed`); process.exit(1); }
EOF
