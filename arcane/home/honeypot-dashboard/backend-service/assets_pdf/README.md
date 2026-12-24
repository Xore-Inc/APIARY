# What the PDF reports are made of

`src/report_pdf.rs` embeds these files at compile time.

- `verbatim-tokens.json`: the colour roles of the look, a copy of
  `public/brand/verbatim/tokens.json` in Xore-Inc/apiary-dashboard, which is
  generated there from `src/themes/apiary/roles.ts`. Do not edit it here: when
  the roles change, copy the generated file again. The tests in
  `report_pdf.rs` hold every role a report draws with, and that the light
  report still reads when it is printed in grey.
- `fonts/`: Schibsted Grotesk (regular, semibold) and Atkinson Hyperlegible
  Mono (regular), the dashboard's two typefaces, under the SIL Open Font
  License 1.1 (licences beside them). They are static instances of the
  variable fonts in google/fonts (`ofl/schibstedgrotesk`,
  `ofl/atkinsonhyperlegiblemono`), with every glyph kept and the layout tables
  and hinting removed, because a report embeds them whole:

  ```
  from fontTools import subset
  from fontTools.ttLib import TTFont
  from fontTools.varLib import instancer

  font = instancer.instantiateVariableFont(TTFont(source), {"wght": 400}, static=True)  # 600 for semibold
  options = subset.Options()
  options.layout_features, options.hinting, options.notdef_outline = [], False, True
  options.name_IDs, options.glyph_names = [1, 2, 4, 6], False
  options.drop_tables += ["GSUB", "GPOS", "GDEF", "STAT", "DSIG", "gasp", "meta"]
  subsetter = subset.Subsetter(options)
  subsetter.populate(unicodes=list(font.getBestCmap()))
  subsetter.subset(font)
  font.save(target)
  ```
