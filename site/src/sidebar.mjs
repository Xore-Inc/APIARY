// The menu follows the folders in docs/. `first` puts pages at the top of
// their folder; all others come after them, in alphabetical order.
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'

const docs = fileURLToPath(new URL('../../docs/', import.meta.url))

export function section(label, folder, first = [], collapsed = false) {
  const pages = fs
    .globSync(`${folder}/*.md`, { cwd: docs })
    .map((file) => file.slice(folder.length + 1, -'.md'.length))
    .sort()
  for (const name of first) if (!pages.includes(name)) throw new Error(`docs/${folder}/${name}.md does not exist`)
  const items = [...first, ...pages.filter((name) => !first.includes(name))].map((name) =>
    name === 'index' ? folder : `${folder}/${name}`,
  )
  // A folder inside becomes a closed group of its own, with its index page first.
  for (const file of fs.globSync(`${folder}/*/index.md`, { cwd: docs }).sort()) {
    const inner = file.slice(0, -'/index.md'.length)
    const name = inner.slice(folder.length + 1)
    items.push(...section(name[0].toUpperCase() + name.slice(1), inner, ['index'], true))
  }
  return items.length > 0 ? [{ label, collapsed, items }] : []
}
