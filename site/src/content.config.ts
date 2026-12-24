import { defineCollection } from 'astro:content'
import { glob } from 'astro/loaders'
import { docsSchema } from '@astrojs/starlight/schema'

// The pages live in docs/, so they also read well on GitHub. Only these
// folders are on the site; the rest of docs/ is still being rewritten (#5071).
const sections = ['start', 'use', 'operate', 'understand', 'reference', 'contribute']

export const collections = {
  docs: defineCollection({
    loader: glob({ base: '../docs', pattern: ['index.md', ...sections.map((name) => `${name}/**/*.md`)] }),
    schema: docsSchema(),
  }),
}
