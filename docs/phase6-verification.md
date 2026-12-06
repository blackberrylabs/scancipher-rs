# Phase 6 verification: review record

The phase 6 exit criteria were verified by an external adversarial
reviewer (deepseek-v4-1-flash-1017, on the forfait Mistral Vibe),
two rounds, each measuring by itself rather than reading the code.
This note is the record; commit `0299ff2` is the implementation,
`a261233` settles the first review, the closure commit settles the
re-check's guard gaps.

## First review (over commit 0299ff2): PHASE 6 DOES NOT CLOSE

Every claim was reproduced: the 20 headless suites passed, the 7
gui tests passed, the CI split was real (`cargo tree` without the
gui crate showed zero webkit/tauri/gtk nodes), the committed
frontend bundle rebuilt byte-identical from source, and the export
identity held at the serialization layer (GUI and CLI JSON at
29,002 bytes each, one line differing: the timestamp; the CBOM
serial even identical).

One blocker, measured on the real application launched under Xvfb:
it executed no JavaScript at all. Two independent defects, either
one fatal: the shipped `index.html` referenced an `app.js` no
build step ever emitted (tsc emits `main.js`, the build's rewrite
silently matched nothing, `npm run build` exited 0 with a broken
bundle), and even correctly referenced, the module kept bare
specifiers (`@tauri-apps/api/core`) the webview cannot resolve -
`Failed to resolve module specifier`, the DOM inert, every view
dead. The window opened, the CSS applied, nothing responded. Exit
criterion 1 was not met, and nothing the phase delivered was
reachable from the application.

Three important findings: the architecture guards were bypassable
in six measured ways (a nested source directory, a forbidden token
after a string containing `//`, a smuggled command type in another
source file, a platform-section dependency, a spaced network call,
a network call living only in the shipped `dist`); nothing verified
the committed bundle's coherence (which is precisely why the
blocker shipped green); repository-controlled strings reached
innerHTML unescaped (contained by the CSP, but DOM corruption in
a security tool).

## Settlement (commit a261233)

- B1: esbuild bundles `src/main.ts` into a self-contained
  `dist/app.js` (bare specifiers inlined, zero left); tsc becomes
  type-check only; the icon reference is rewritten too; the
  bundle is rebuilt from source.
- I2: a bundle-coherence test fails the build when a reference of
  `dist/index.html` does not resolve inside `dist`, when a shipped
  script keeps a bare specifier, or when a shipped script makes a
  network call.
- I1: recursive source walk, string-aware lexer (comments,
  literals, raw strings, char literals vs lifetime ticks), command
  signatures checked in every source file with top-level generic
  splitting, dependency set from `cargo metadata`, word-boundary
  network matching, and the shipped `ui/dist` scanned like the
  sources; the bypass shapes are pinned by a self-test.
- I3: every repository-controlled interpolation goes through an
  escaping helper, attributes included.
- Minors: capabilities narrowed to `core:event:default`,
  `core:webview:default` and `dialog:allow-save`; the last report
  moved to a server-side application state so an export serializes
  what the engine produced, never a webview payload; the final
  progress event reports the walked total from the engine callback
  rather than `files_scanned + files_skipped`; the CI gui job
  installs the real dev package name.

## Re-check (over commit a261233): PHASE 6 CLOSES

The reviewer verified the exit criteria behaviorally, this time on
a live application:

- JavaScript executes: the four views switch on navigation, the
  content follows.
- A real OS folder drop works: an Xdnd drag driven across the
  window boundary onto the target view scans the dropped folder
  and renders the full report. On the labeled corpus the report
  is identical to the CLI's: 32 rows, the right per-severity
  counts, 10 category filters, the quantum block `AT-RISK` with
  the right counters.
- The filters filter: unchecking `high` drops 32 rows to 21 with
  zero high rows left; unchecking a category filters again;
  restoring restores.
- The actions view lists the five most urgent migrations
  (EDDSA-GENERIC, RSA-LIB, RSA-GEN, SHORTKEY-ASYM, WEAK-CURVE),
  each with its priority badge, detection count, migration target
  and recommendation.
- An export through the real GTK save dialog writes 29,002 bytes,
  equal to the CLI's output on the same absolute target after
  normalizing the timestamp and the report id.
- The six first-round bypasses all fail against the new guards,
  each re-run against the real test logic, not the report of it.
- A webview-supplied report cannot reach an export: the command
  has no report parameter, the shipped script sends only
  `{format, path}`, and tauri deserializes each declared argument
  by its own key.
- The rebuilt bundle is sha256-identical to the committed one,
  all four files.
- The regression suite is clean: 20 headless suites (119 tests),
  11 gui tests, fmt, clippy on both configurations, cargo-deny,
  the network-off builds, and the CI apt list verified against
  the packages actually installed on this host.

Two guard gaps were left to fix before phase 7 leans on them
(they did not gate the closure, the shipped bundle being
reproducible byte-for-byte and the exit criterion observed alive):
the bundle test read only double-quoted references, and the
network matcher lost to a comment inside the call or to a
constructor without parentheses. Both, with four minors (directory
exclusions by name, `include_bytes` missing from the forbidden
list, absolute references escaping by `Path::join` semantics,
single-quoted bare specifiers), are settled on the closure commit:
the bundle test now parses attributes however they are quoted and
checks references by canonical path, and a shared string-aware
frontend lexer drives the network matching (comments stripped,
constructors counted), its own blind spots pinned by a test.

## What the owner should check by hand

- Drag and drop a real folder in the running application on this
  machine (the automated verification drove Xdnd, which is the
  same GTK path, but the human eye is still worth the human eye).
- The progress event stream in the GUI on a large repository
  (cadence of the coalesced events and the final total).
- Windows and macOS builds (WebView2 bootstrapping, the macOS
  bundle) - not exercised on this host.
- A `cargo deny` advisory-database refresh on a networked CI
  runner: the local check passed against the pinned database.

The two documented limits of the interface, from the phase 5
pattern: the directory target is a scan root of its own, and the
SARIF save dialog keeps the `.json` extension (SARIF is JSON).
