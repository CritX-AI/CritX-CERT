---
name: "CritX CERT: Ares⁻¹"
description: Colors, typography, and artwork for the CERT manual.
colors:
  void: "#101216"
  surface: "#191d20"
  raised: "#26262f"
  silver: "#ccdbe7"
  ink: "#f5f7fa"
  muted-ink: "#bdb9c9"
  line: "#42414c"
  line-strong: "#817889"
  focus: "#c4dbe9"
  material-ink: "#c4dbe9"
  material-bright: "#74b9f4"
  weave-first: "#91b9d4"
  weave-middle: "#91a7b8"
  weave-last: "#c3e5f4"
  action: "#74b9f4"
  outcome-held: "#3fac4a"
  outcome-refused: "#a86bfd"
  outcome-failed: "#cd2e8b"
  light-void: "#ecebf0"
  light-surface: "#f5f3f7"
  light-ink: "#21222b"
  light-muted-ink: "#575364"
  light-focus: "#31526d"
  light-material-ink: "#31526d"
  light-material-bright: "#316180"
  light-weave-first: "#316180"
  light-weave-middle: "#52738b"
  light-weave-last: "#226f9b"
  light-action: "#316180"
  light-outcome-held: "#008622"
  light-outcome-refused: "#9c5eef"
  light-outcome-failed: "#c8626d"
typography:
  display:
    fontFamily: '"Space Grotesk", sans-serif'
    fontSize: "clamp(2rem, 3.5vw, 3.125rem)"
    fontWeight: 600
    lineHeight: 1.12
    letterSpacing: "-.025em"
  overview:
    fontFamily: '"Space Grotesk", sans-serif'
    fontSize: "clamp(2rem, 7cqi, 3.5rem)"
    fontWeight: 700
    lineHeight: 1.1
    letterSpacing: "-.035em"
  wordmark:
    fontFamily: '"Space Grotesk", Arial, sans-serif'
    fontSize: "1.3125rem"
    fontWeight: 700
    lineHeight: 1.1
    letterSpacing: "-.03em"
  overview-wordmark:
    fontFamily: '"Space Grotesk", Arial, sans-serif'
    fontSize: "clamp(1.25rem, 3.5cqi, 1.75rem)"
    fontWeight: 700
    lineHeight: 1.1
    letterSpacing: "-.015em"
  body:
    fontFamily: '"Exo 2", sans-serif'
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.7
  code:
    fontFamily: '"Terminess Nerd Font Mono", "Terminus", "Terminus (TTF)", ui-monospace, "DejaVu Sans Mono", monospace'
    fontSize: ".875rem"
    lineHeight: 1.65
rounded:
  control: "3px"
  panel: "6px"
spacing:
  control-inset: ".6rem .85rem"
  field-inset: ".75rem 1rem"
components:
  button-doc:
    backgroundColor: "{colors.void}"
    textColor: "{colors.ink}"
    rounded: "{rounded.control}"
    padding: "{spacing.control-inset}"
  input-doc:
    backgroundColor: "{colors.void}"
    textColor: "{colors.ink}"
    rounded: "{rounded.control}"
    padding: "{spacing.field-inset}"
---

# CERT release identity

<!-- impeccable:design-map -->
Name: CritX CERT: Ares⁻¹
Colors: void #101216, surface #191d20, raised #26262f, silver #ccdbe7, ink #f5f7fa, muted-ink #bdb9c9, line #42414c, line-strong #817889, focus #c4dbe9, material-ink #c4dbe9, material-bright #74b9f4, weave-first #91b9d4 (+20 more in the frontmatter)
Fonts: Space Grotesk (display, overview, wordmark, overview-wordmark); Exo 2 (body); Terminess Nerd Font Mono (code)
Type sizes: display clamp(2rem, 3.5vw, 3.125rem), overview clamp(2rem, 7cqi, 3.5rem), wordmark 1.3125rem, overview-wordmark clamp(1.25rem, 3.5cqi, 1.75rem), body 1rem, code .875rem
Spacing: control-inset .6rem .85rem, field-inset .75rem 1rem
Radius: control 3px, panel 6px
Components (3): Controls and navigation, Diagrams and originals, Identity boundary
Map: docs/identity.toml
Map: docs/content/en/pages/
Map: docs/artifact-catalog.json
Map: docs/assets/
Full: .impeccable/design-full.md (read a section when you need its detail)
