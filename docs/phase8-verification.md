# Phase 8 verification

Interface finishing: what the phase delivered, what was measured,
what the external review did not do, and what the owner should
check by hand. This phase is the first one that closes without an
adversarial round behind it, and the difference is stated here
rather than glossed over in the roadmap.

## What the phase delivered

- A window-sized shell shared by the four views: the page itself
  never scrolls, only the table does, the table header stays
  pinned with an opaque fill, and the footer is anchored at the
  bottom. The report therefore reads as one composed screen
  instead of a stack that happens to fit.
- The report view rebuilt around the quantum block: dark theme,
  red rail and 48px figure as the anchor, severity chips in a
  toolbar above the table, categories behind a native `<details>`
  disclosure, and a four-column table (severity, rule, algorithm,
  recommendation) with the location folded under the rule id.
- The actions and export views brought onto the same shell: a
  bordered viewport that clips instead of a page that slices a
  card mid-row, and a gradient at the panel's bottom edge so the
  cut reads as "more rows below" rather than as a broken edge.
- One left grid line. The header content is constrained to the
  same column as the main content, so the brand and the report
  start on the same vertical.
- Secondary text moved off `slate-500`: every caption, path and
  preview line is `slate-400`.
- Application icon replaced by the Blackberrylabs D4a shield, in
  the scancipher variant (teal `#0891B2`), in all five icon sizes
  and in the bundle.
- README rewritten as a product page: what the tool answers, the
  four surfaces, the install channels, MCP wiring, and a measured
  size/speed/memory table. Three screenshots, all 1400x900, all
  from the real application.
- Two owner decisions carried by the phase: the license moved
  from MIT to Apache-2.0, and the crates.io placeholders were
  yanked with publication metadata prepared. Both are written in
  the specification (section 11 and section 43) and in
  `docs/release.md`.

## What was measured

Bundle reproducibility, which is the phase's own kind of proof:

```bash
git archive HEAD | tar -x -C /tmp/fresh
cd /tmp/fresh/crates/gui/ui && npm run build
sha256sum dist/app.js dist/app.css dist/index.html dist/icon.png
```

The first build in a tree whose `dist/` is stale is not the fixed
point: Tailwind v4 detects its sources by walking the directory,
so a committed `dist/` feeds the next build. Build twice; the
second and third passes agree. At the closure commit the four
files are:

- `app.js` `b2bad4ee9e601d77c1a5ced47ed271957c3a0fde32b203486f2fe8e619899851`
- `app.css` `3669e9b47d0ce3fecfe92fe6048ac5c702fe54b97bd0dd4954746a45f174b024`
- `index.html` `fd2ff6d46588091f79cc58e039af2c9f08b4c9271579e8830d5711da6b9103e5`
- `icon.png` `facd25a866b8f018b0b19b650cd9d4683089ddb5e82bd1820427e9a2a3dc2b09`

Guards: `cargo test -p scancipher-gui` gives twelve passing tests
across three suites (five architecture, four bundle coherence,
three export identity), the same guards phase 6 installed, none of
them relaxed by the restyle.

Scope of the diff, measured with `git diff --stat 6c6d8f7..HEAD`:
no Rust source is touched outside `crates/gui/tests/common/mod.rs`,
and that one is a bug fix rather than a style change - the bundle
coherence helper mixed char counts and byte offsets, so a non-ASCII
character between two references (an ellipsis in a button label)
made it read the wrong attribute value. `scripts/` gains only
`license-record.py`; `.github/` changes only to ship the `NOTICE`
file. The restyle is HTML, TypeScript and CSS in `crates/gui/ui`.

Behaviour, on the real application under Xvfb with a real Xdnd
drop of `corpus/labeled`:

- the report renders 32 findings, the chips count 5 critical, 11
  high, 7 medium, 1 low, 8 info;
- unchecking `high` yields 21 of 32 findings, and the toolbar meta
  says so;
- the actions view lists five migrations, sorted by priority then
  scope;
- an export through the save dialog writes the same bytes as the
  CLI on the same target, up to timestamp and report id;
- the screenshots in `docs/screenshots/` are those captures, taken
  from the window at 1400x900 after the drop.

Contrast, computed on the shipped tokens against the page
`#020618` and a panel `#0f172a`: `slate-400` `#94a3b8` measures
7.86:1 and 6.96:1. `slate-500` measured 4.24:1 and 3.75:1, below
the 4.5:1 AA floor for body text at 12px, which is why every
secondary label moved. `slate-300` measures 13.58:1 and
`cyan-300` 13.91:1.

## What the external review did not do

The adversarial round was launched twice against this phase and
never returned: both runs sat with no output, no question and no
approval request, and both were cancelled. Everything above was
therefore measured in session, by the author of the change, which
is a weaker guarantee than phases 4 to 7 had and is recorded as
such in the roadmap. A later round can still be run against the
closure commit; the verification file lists what it should attack.

## What the owner should check by hand

- The window on his own desktop, at his own size and font
  settings: the captures are 1400x900 under Xvfb, so window
  decorations and font hinting differ, and the real window is the
  only place where a scrollbar overlay can be judged.
- A drag of one of his real folders, not the labeled corpus:
  paths that are longer than the corpus's render in the location
  line, which uses `break-all`.
- The categories disclosure by keyboard: tab to the pill, open it
  with Enter, tab through the chips.
- The four views at the minimum window size (`minWidth` 900): the
  toolbar wraps to three rows there, and the table's rule column
  holds its 280px.
- The export view at a small height: its content is vertically
  centred, so a 600px window shows it with less air than the
  capture.

## Known limits, accepted at closure

- Colour carries the severity coding and the rule ids share the
  cyan of the accent; a colour-blind reader loses the first cue
  and keeps the badge text.
- Findings are listed in engine order, not sorted by severity. The
  sort key is the location, which is now a small line under the
  rule id, so the ordering rationale is invisible on screen.
- The report view does not name its target inside the table area;
  the target appears in the toolbar meta and in the footer counts.
- The hero's at-risk verdict and the actions page still describe
  different things in the same voice: the verdict is about
  classical asymmetric usage in the target, the actions are ranked
  by lifetime. This was left alone on the owner's instruction, the
  wording being the engine's and not the interface's.
