// The same Markdown has to work on GitHub and on the site. This turns
//   [text](../start/overview.md#parts)   into a link to the page on the site,
//   [text](../../scripts/x.sh)           into a link to the file on GitHub,
//   ![alt](../assets/diagrams/x.svg)     into a picture with a phone version,
//   ```mermaid                           into a diagram.
// The pictures themselves reach the site through the link public/assets.
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const repo = 'https://github.com/Xore-Inc/APIARY'
const root = fileURLToPath(new URL('../../', import.meta.url))
const docs = path.join(root, 'docs')
const sections = /^(index\.md$|(start|use|operate|understand|reference|contribute)\/)/

const escape = (text) => text.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c])

function resolve(url, ctx) {
  if (/^([a-z]+:|\/|#)/i.test(url)) return undefined
  const [file, hash] = url.split('#')
  const from = path.dirname(ctx.fileURL ? fileURLToPath(ctx.fileURL) : ctx.filename)
  const target = path.resolve(from, file)
  if (!fs.existsSync(target)) throw new Error(`${ctx.filename ?? ctx.fileURL}: ${url} does not exist`)
  return { target, hash: hash ? `#${hash}` : '' }
}

export default function markdown(base) {
  const plugin = {
    name: 'apiary-markdown',
    link(node, ctx) {
      const found = resolve(node.url, ctx)
      if (!found) return
      const page = path.relative(docs, found.target)
      if (sections.test(page) && page.endsWith('.md')) {
        const slug = page.replace(/(^|\/)index\.md$/, '$1').replace(/\.md$/, '/')
        ctx.setProperty(node, 'url', `${base}/${slug}${found.hash}`)
        return
      }
      const kind = fs.statSync(found.target).isDirectory() ? 'tree' : 'blob'
      ctx.setProperty(node, 'url', `${repo}/${kind}/main/${path.relative(root, found.target)}${found.hash}`)
    },
    code(node, ctx) {
      // Drawn in the browser by src/components/Head.astro.
      if (node.lang === 'mermaid') ctx.replaceNode(node, { type: 'html', value: `<pre class="mermaid">${escape(node.value)}</pre>` })
    },
    image(node, ctx) {
      const found = resolve(node.url, ctx)
      if (!found) return
      const src = `${base}/${path.relative(docs, found.target)}`
      const narrow = found.target.replace(/\.svg$/, '-narrow.svg')
      const source = narrow !== found.target && fs.existsSync(narrow)
        ? `<source media="(max-width: 40rem)" srcset="${src.replace(/\.svg$/, '-narrow.svg')}">`
        : ''
      ctx.replaceNode(node, {
        type: 'html',
        value: `<picture class="figure">${source}<img src="${src}" alt="${escape(node.alt ?? '')}"></picture>`,
      })
    },
  }
  return {
    name: 'apiary-markdown',
    hooks: {
      'astro:config:setup': ({ config }) => {
        config.markdown.processor.options.mdastPlugins.unshift(plugin)
      },
    },
  }
}
