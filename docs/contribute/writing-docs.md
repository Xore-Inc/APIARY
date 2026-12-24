---
title: Writing documentation
description: How these pages are built, written, drawn and checked.
---

The pages are Markdown files in `docs/`. The site is built from them, and they also read well on GitHub. A change that alters how something behaves changes its page in the same pull request.

## Look at your change

You need Node 22 or newer.

```bash
cd site
npm ci
npm run dev
```

Open the address it prints. The page updates while you write. Search works only in the finished site: `npm run build && npm run preview`.

## Pick the right place

| Folder | Answers | Parts, in this order |
|---|---|---|
| `start/` | What is this, and how do I try it? | What you'll have at the end, what you need, numbered steps with the result you should see, where to go next |
| `use/`, `operate/` | How do I do this one thing? | When you need this, before you start, steps, how to check that it worked, if it fails, how to undo it |
| `understand/` | Why does it work this way? | The answer in three sentences, one diagram, how it works, why it was built this way, limits. Up to 1,200 words |
| `reference/` | What exactly is the value? | One line on scope, tables, link to the source. Generated where possible |
| `contribute/` | How do I change it? | Like `operate/` |

The pages on sensors, ports and stacks are generated. Change the add-on in apiary-sensors or the stack file here and run `python3 site/scripts/reference.py` (it needs PyYAML). `scripts/apiary_modules.py update` does that for you.

Notes that belong to one tool stay beside its code, as a README. They aren't on the site.

## Write it

1. **Write for one reader with one question.** Name the goal in the title: "Restore from a backup", not "Recovery concept".
2. **Use short sentences and common words.** Aim for under 25 words. Explain a special term the first time, or link to the [glossary](../start/glossary.md).
3. **Say "you" for the reader.** Write in the present and in the active voice.
4. **Put the answer first,** the reason after it, and the exception last.
5. **Use one name for each thing.** The glossary has the list.
6. **Make commands work as they are.** One step per block, with the expected result below. Put a warning before anything that deletes data.
7. **Link instead of repeating.** A fact has one home.
8. **Leave out** real addresses, domains, names, keys, and weaknesses that aren't fixed. Use `example.org` and `192.0.2.0/24`.
9. **Give every picture a text alternative,** and say the same in words below it.
10. **Leave out history.** Git and the issues keep it. Write what is true today.

Each page starts with this block. The title is the page's heading, so the text itself starts at `##`:

```yaml
---
title: Restore from a backup
description: One sentence for search results.
---
```

Link to other pages by file, as on GitHub: `[Glossary](../start/glossary.md)`. A link to a file outside the site leads to GitHub.

## Draw it

Use **Mermaid** for a small picture inside a page, up to about eight boxes. Begin it with `accTitle:` and `accDescr:`, the title and description for screen readers. Draw from top to bottom (`flowchart TB`), so it fits a phone.

Use **archify** for the main picture of a page. Its source is a JSON file in `docs/assets/diagrams/`. It holds two layouts, one for a wide screen and one for a phone. After a change, draw both again:

```bash
python3 site/scripts/diagrams.py --archify <folder of archify> <name>
```

- Show at most 12 boxes, named as in the glossary.
- Give one path the strongest colour: the one the reader should follow.
- Keep the text on arrows to three words.
- Look at the result on a desktop and on a phone, light and dark.

## Checks

| Check | Command | If it fails |
|---|---|---|
| Links and paths | `python3 scripts/check-doc-links.py` | Correct the link |
| Every page can be found | `python3 scripts/check-docs-reachable.py` | Link the page from `docs/index.md` or a page near it |
| Site builds, links to headings | `npm run build`, then `npm run check`, in `site/` | The message names the page |
| Accessibility | `npm run a11y` in `site/` | The message names the rule and the element |
| Generated pages match their source | `python3 site/scripts/reference.py --check` | Run it without `--check` |
| Pictures match their source | `python3 site/scripts/diagrams.py --check` | Draw them again |
