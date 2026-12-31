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

Write the release name as `Ares⁻¹`, pronounced "Ares inverse". In `docs/identity.toml`, CERT selects the `ares` theme from Workflow's shared manual renderer; keep the release name in the wordmark and display both the CERT package version and the supported Workflow release in the footer.

## Overview

The continuous weave joins the release name to the manual. Keep the structure of the evidence just as visible: a reader can move from a claim to a finding, then inspect the exact file behind it. The net is an identity, never an assessment seal.

CERT owns [the identity and guide order](docs/identity.toml), [pages](docs/content/en/pages/), [artifact catalog](docs/artifact-catalog.json) and [artwork](docs/assets/). The standalone publisher supplies the templates, styles, controls and glossary with `critx-regen --suite-shell`. Use its Mineral tokens, release contexts, type, component recipes and Carbon artwork. Keep one shell, including its font, icon and artwork notices.

## Guide structure

Organize assessment guidance by the decision and the originals needed to make it. For a new project, explain how to choose the required population and policy before results arrive. For an existing delivery, show how to recover the independently selected baseline and compare it with the supplied records. Both paths should work without running Workflow.

Lead a method page with what the examination establishes. Use numbered steps for procedures, and put input contracts and exit behavior beside their commands. Keep the finding, the next investigation and the human decision distinct. A CI reader needs to distinguish an unmet obligation from an invalid request.

Reserve narrative openings for worked examples and project stories. Readers who skip the examples should still be able to apply the method to their own evidence.

## Colors

The `ares` context keeps the Mineral reading planes, text, rules and feedback colors. `release-identities.css` and `identity-tokens.json` bind the cool material to these roles in both appearances:

| Role | Use |
| --- | --- |
| Material ink | Current guide and section, focus, icons, notes and open disclosures. Underline body links in neutral ink; use material ink on hover. |
| Bright point | Primary actions, selection, form accents and the inverse exponent. Hover uses the final weave color in dark mode and material ink in light mode. |
| Weave | First and last strands paint pictograms and distinguish code structure from values. The middle strand lights the etched cuts. Derive tinted planes and rules from the shared context. |
| Lineage outcomes | Reserve green for held, violet for refused and rose for failed. Use the light set in print. Keep these separate from diagram categories and CERT obligation labels. |

Keep at least 4.5:1 contrast for ordinary text and 3:1 for large text and meaningful graphics. Native diagrams inherit the shared planes and the Ares net palette (`#3F7DB6`, `#2F8B67`, `#5F7688`, `#4A8A9A`) unless the figure specifies its own.

## Typography

Use local Space Grotesk for headings and the wordmark, Exo 2 including its italic for prose, and Terminess Nerd Font Mono from `regen-fonts.css` for machine text. Preserve literal identifiers, tabular figures and text scaling. The root is 1.0625rem (17px at standard settings); body text uses the root size. **More space** changes article line height to 1.95 and word spacing to .05em.

In the masthead, place the net beside Ares⁻¹ with **CERT documentation** below. Use the home link label “Ares inverse, CERT documentation home”. Preserve the Unicode release name in source. The template sets the exponent as a real superscript in the same face at half size and weight 500.

On the overview, left-align **CritX CERT** beside the net with **Ares⁻¹** below the title. The lighter `CritX` uses the 380 weight axis. Size the net with `clamp(4rem, 15cqi, 8rem)` relative to the opening, not the viewport. Use “Exposing theater, demonstrating rigor.” from `docs/identity.toml` in the opening. Keep package and compatibility statements under **Versions**, out of headings and navigation.

## Layout

Cap the shell at 1520px. At 1180px and above, place the article between a 15rem guide list and a 13rem **On this page** rail. From 761px through 1179px, move sections above the article. At 760px and below, stack both disclosures above the article and the previous and next links below it.

Keep ordinary articles within 65ch. Figures and inspectors may use the article column; limit surrounding prose to 72ch. Wrap commands without changing their copied bytes. Keep overflow local to tables and figures, with focusable scrolling regions. Preserve the skip link and its focus target.

## Elevation & Depth

Use flat planes and thin rules. Keep the weave to the right of the overview lockup, seams at reading boundaries and etched cuts below the opening and above the footer. Never put texture behind evidence or prose. Remove ornament in print and forced colors.

## Shapes

Use 3px corners on controls and 6px on panels, code, the artwork plate and pager links. The masthead net is 44px square, 40px on narrow screens. At 760px and below, the overview uses a 3.5rem static net without the weave. Keep the half twist visible; independent rings or an infinity glyph change the mark.

### Artwork

The three SVG files in `docs/assets/` depict a single continuous, half-twisted woven net. Keep their supplied geometry unchanged and choose the variant that matches the viewing context:

- Use `ares-inverse-animated.svg` when the reader can view motion and has not requested reduced motion.
- Use `ares-inverse-static.svg` for reduced motion, still renders, or surfaces without animation support.
- Use `ares-inverse-mono.svg` for print output and forced-color environments.

Keep the dark backing plate behind the net in light mode, and give the mark the accessible label "Ares inverse: continuous woven net".

## Components

### Controls and navigation

Use the shared recipes and named Carbon controls. Keep the 2px focus outline with 4px offset, 44px minimum button and guide targets and 48px text fields. Use a strong rule for active controls, a context tint on hover and dim ink with a quieter rule when disabled.

The masthead links to CritX.AI, Projects and Open-source integrations. Follow the grouped guide order for previous and next links. Mark the current page with weight and `aria-current`. Outside editable fields, `/` reveals navigation and focuses **Find a guide**. Search titles separately from source fields. Keep match counts, a no-match recovery action and Clear or Escape. Preserve matching ancestors in the inspector and reveal disclosures containing a linked fragment.

**Reading options** defaults to dark, standard spacing, visible navigation and animation enabled. Offer light and device appearance, more space, hidden navigation, a motion switch and reset. Store `{theme, spacing, focus, motion}` in tab-local `critx.documentation.reading.v1` when available. Without storage, apply changes to the page. Without script, keep dark styling, still artwork, native disclosures and links.

Honor reduced motion and forced colors even when the animation switch is on. The shared script switches the masthead image and pauses the overview net and weave according to visibility. Keep static and monochrome alternatives available independently of animation.

### Diagrams and originals

Use native `regen-diagram` figures with specific node descriptions, labeled relationships and a text reading. Selection and camera controls belong inside the viewport. Keep detail beside the figure on wide screens and below it on phones without displacing the article. Check keyboard access, reflow, text enlargement, reduced motion, forced colors, print and no-script reading on the rendered surface.

Keep **Exact page source**, the unchanged Markdown download and its SHA-256 together. The artifact inspector presents original fields, pointers and downloads separately from the assessor’s interpretation. Build outside the checkout; never replace recorded evidence or ship generated manual pages as source.

### Identity boundary

Pair every outcome color with both a text label and an icon so status never relies on color alone, and distinguish unavailable evidence explicitly from evaluated results. Visual marks, colors, navigation state, and source digests convey presentation only; they never indicate certification, Domain Acceptance, or authority to act.
