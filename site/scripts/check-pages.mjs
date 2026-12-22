// Opens pages of the built site in a browser, light and dark, on a desktop and
// on a phone. Fails on accessibility findings (axe), on a page that is wider
// than the screen, on a diagram that didn't draw, and on script errors.
//
//   node scripts/check-pages.mjs                    one page of each type
//   node scripts/check-pages.mjs --all              every page
//   node scripts/check-pages.mjs --shots DIR page…  also save pictures
import path from 'node:path'
import { AxeBuilder } from '@axe-core/playwright'
import { preview } from 'astro'
import { chromium } from 'playwright'

const base = '/APIARY/docs/'
const server = await preview({ logLevel: 'error', server: { port: 0 } })
const origin = `http://localhost:${server.port}`

const args = process.argv.slice(2)
const shots = args[0] === '--shots' ? args.splice(0, 2)[1] : undefined
const all = args[0] === '--all' && args.shift()

const sitemap = await (await fetch(`${origin}${base}sitemap-0.xml`)).text()
const built = [...sitemap.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => new URL(m[1]).pathname.slice(base.length)).sort()
function sample() {
  // The first page of every folder stands for its type.
  const seen = new Map(built.map((page) => [path.dirname(page), page]).reverse())
  return [...new Set(['', ...seen.values(), 'start/overview/', 'understand/security-model/'])]
}
const pages = args.length > 0 ? args : all ? built : sample()

const browser = await chromium.launch()
const problems = []
for (const theme of ['light', 'dark']) {
  for (const [screen, viewport] of Object.entries({
    desktop: { width: 1440, height: 900 },
    phone: { width: 390, height: 844 },
  })) {
    const context = await browser.newContext({ viewport, reducedMotion: 'reduce' })
    await context.addInitScript((value) => localStorage.setItem('starlight-theme', value), theme)
    const page = await context.newPage()
    let where = ''
    page.on('pageerror', (error) => problems.push(`${where}: script error: ${error.message}`))
    for (const name of pages) {
      where = `/${name} (${screen}, ${theme})`
      const answer = await page.goto(`${origin}${base}${name}`, { waitUntil: 'networkidle' })
      if (!answer.ok()) {
        problems.push(`${where}: answered ${answer.status()}`)
        continue
      }
      for (const img of await page.locator('main img').all()) await img.scrollIntoViewIfNeeded()
      if ((await page.locator('pre.mermaid').count()) > 0) {
        await page.waitForFunction(() => [...document.querySelectorAll('pre.mermaid')].every((e) => e.querySelector('svg')), null, { timeout: 20000 }).catch(() => problems.push(`${where}: a diagram didn't draw`))
      }
      const extra = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
      if (extra > 0) problems.push(`${where}: ${extra} px wider than the screen`)
      const { violations } = await new AxeBuilder({ page }).analyze()
      for (const { id, help, nodes } of violations) {
        // Starlight's search button shows "Search" and the shortcut "Ctrl K"; its name is "Search".
        if (id === 'label-content-name-mismatch' && nodes.every((n) => `${n.target}`.startsWith('button[data-open-modal'))) continue
        problems.push(`${where}: ${id}: ${help}: ${nodes[0].target}`)
      }
      if (shots) {
        await page.evaluate(() => window.scrollTo(0, 0))
        await page.screenshot({ path: path.join(shots, `${name.replaceAll('/', '_') || 'index_'}${screen}-${theme}.png`), fullPage: true })
      }
    }
    await context.close()
  }
}
await browser.close()
await server.stop()
console.log(`${pages.length} pages, 4 views each, ${problems.length} problems`)
for (const problem of problems) console.log(`  ${problem}`)
process.exit(problems.length > 0 ? 1 : 0)
