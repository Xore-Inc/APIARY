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
  return items.length > 0 ? [{ label, collapsed, items }] : []
}
