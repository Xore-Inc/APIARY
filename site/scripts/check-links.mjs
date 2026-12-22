// Every link in the built site must lead to a page, a file or a heading that
// exists, and every page must be reachable from the first one. Links to other
// sites are in the weekly report (docs-report.yml), not here.
import { preview } from 'astro'

const server = await preview({ logLevel: 'error', server: { port: 0 } })
const origin = `http://localhost:${server.port}`
const base = '/APIARY/docs/'
const published = 'https://xore-inc.github.io'

const seen = new Map()
async function visit(path) {
  if (!seen.has(path)) {
    const answer = await fetch(origin + path)
    const page = answer.headers.get('content-type')?.startsWith('text/html') ?? false
    const html = page ? await answer.text() : ''
    seen.set(path, { ok: answer.ok, html, ids: new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1])) })
  }
  return seen.get(path)
}

const broken = new Set()
const queue = [base]
const done = new Set(queue)
let count = 0
while (queue.length > 0) {
  const here = queue.shift()
  const { html } = await visit(here)
  for (const [, raw] of html.matchAll(/<(?:a|img|source|link|script)\b[^>]*?\s(?:href|src|srcset)="([^"]+)"/g)) {
    const url = new URL(raw.replaceAll('&amp;', '&'), origin + here)
    if (url.origin !== origin && url.origin !== published) continue
    // The branding page is built separately, one level up.
    if (!url.pathname.startsWith('/APIARY/') || url.pathname === '/APIARY/') continue
    count += 1
    const { ok, html: found, ids } = await visit(url.pathname)
    if (!ok) broken.add(`${here}: ${raw}`)
    else if (url.hash && !ids.has(decodeURIComponent(url.hash.slice(1)))) broken.add(`${here}: ${raw} (no such heading)`)
    if (found && !done.has(url.pathname)) {
      done.add(url.pathname)
      queue.push(url.pathname)
    }
  }
}
const sitemap = await (await fetch(`${origin}${base}sitemap-0.xml`)).text()
for (const [, page] of sitemap.matchAll(/<loc>([^<]+)<\/loc>/g)) {
  const { pathname } = new URL(page)
  if (!done.has(pathname)) broken.add(`${pathname}: no page links here`)
}
await server.stop()
console.log(`${count} links on ${done.size} pages, ${broken.size} broken`)
for (const line of broken) console.log(`  ${line}`)
process.exit(broken.size > 0 ? 1 : 0)
