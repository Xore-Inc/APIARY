import { defineConfig } from 'astro/config'
import starlight from '@astrojs/starlight'
import alerts from 'starlight-github-alerts'
import markdown from './src/markdown.mjs'
import { section } from './src/sidebar.mjs'

const base = '/APIARY/docs'

export default defineConfig({
  site: 'https://xore-inc.github.io',
  base,
  trailingSlash: 'always',
  integrations: [
    markdown(base),
    starlight({
      title: 'APIARY',
      description: 'A self-hosted honeypot: decoys, analysis lab and dashboard.',
      favicon: '/favicon.png',
      plugins: [alerts()],
      markdown: { processedDirs: ['../docs/'] },
      customCss: ['./src/styles/site.css'],
      components: { Head: './src/components/Head.astro' },
      social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/Xore-Inc/APIARY' }],
      editLink: { baseUrl: 'https://github.com/Xore-Inc/APIARY/edit/main/docs/' },
      sidebar: [
        ...section('Start', 'start', ['overview']),
        ...section('Use', 'use'),
        ...section('Operate', 'operate'),
        ...section('Understand', 'understand'),
        ...section('Reference', 'reference', [], true),
        ...section('Contribute', 'contribute', [], true),
      ],
    }),
  ],
})
