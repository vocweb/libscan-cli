# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-05-25

### Added
- `BUILD.md` — step-by-step build / test / cross-compile guide so the
  repository is self-sufficient for open-source contributors who do
  not have access to the local `docs/` working notes.
- EOL urgency model: the EOL cell now shows an absolute ISO date when
  available, and runtimes are sorted by urgency
  (Expired → Warn → Supported → Unknown) ahead of the existing
  risk-score ordering. A summary breakdown line surfaces the four
  buckets at a glance.
- Two new "Cycle / Latest" columns in the text, PDF, and DOCX
  renderers. PDF truncates the Latest token at 12 characters to keep
  rows within the page width.
- Config key `report.eol_warn_months` (default 6, 0 disables the warn
  bucket) controls the lookahead window used to classify "Warn".
- JSON: four new fields in `summary` (`eolExpired`, `eolWarnSoon`,
  `eolSupported`, `eolUnknown`) plus a per-runtime `urgencyRank` field
  so dashboards / CI gates can drive their own sort without recomputing
  urgency against a different clock.
- i18n: five new locale keys (`eol.status.supported`,
  `eol.status.unknown_eol`, `table.col.cycleLatest`,
  `summary.eolBreakdown.full`, `summary.eolBreakdown.noWarn`) for en /
  ja / vi.
- `aggregator.Options.Now` injects a clock so the deterministic
  end-to-end EOL test (src/internal/e2e/eol_sort_test.go) is stable
  across machines and over real-time months.

### Changed
- **BREAKING (JSON consumers):** the `runtimes` list inside each
  `ecosystems[].results` array is now sorted by EOL urgency
  (Expired → Warn → Supported → Unknown), not by input / risk order as
  in v0.2.x. Consumers that relied on the previous order must re-sort
  on their side (the new per-result `urgencyRank` field is provided so
  they can recover the urgency ranking without recomputation; the
  pre-existing aggregator risk order cannot be reconstructed from the
  wire payload).
- The EOL cell in the text / PDF / DOCX renderers no longer emits the
  legacy `yes` / `no` literals; it now shows an ISO `YYYY-MM-DD` date
  when one is available, or one of the localized `EOL` / `supported` /
  `-` labels otherwise.
- `cmd/libscan` threads `cfg.Report.EOLWarnMonths` through to the text
  renderer so the breakdown line uses the "full" template (with the
  configured months figure) instead of degrading to the `noWarn` form.
- Table layout: three column pairs collapsed into stacked-line single
  columns to reduce horizontal sprawl while preserving all data.
  - `SEV` + `CVES` → `SEV / CVES` (severity on line 1, vuln count on line 2)
  - `EOL` + `Cycle / Latest` → `EOL / Cycle` (EOL status on line 1,
    runtime cycle on line 2; the per-cycle LatestPatch is dropped — the
    package-level `LATEST` column already carries the upgrade target)
  - `FIX` + `RISK` → `FIX / RISK` (fix version on line 1, risk class on line 2)
- Affects `text`, `docx`, and `pdf` renderers (12 → 9 visible columns).
  `json` renderer unchanged. New i18n keys: `table.col.sevCves`,
  `table.col.eolCycle`, `table.col.fixRisk` in `en`, `vi`, `ja`.
- `README.md` rewritten in English with feature overview, full CLI
  flag table, exit-code matrix, configuration sections, and public
  data-source list inlined (previously referenced `docs/specs/...`
  paths that are gitignored and therefore unavailable to external
  contributors).
- `.gitignore` now excludes the local `./libscan` and `./src/libscan`
  compiled binaries so accidental `go build` artifacts in the repo
  root cannot be committed.

### Removed
- `truncateCycleLatest` PDF helper (dead code with `LatestPatch`
  dropped from the rendered cell).

### Notes
- The JA translations for the five new keys (per OQ-003) are still in
  draft form pending native review.

## [0.2.0] - 2026-05-25

### Added
- `--lang` CLI flag and `[output] lang` INI key for report localization.
- Support for 3 languages: `en` (default), `ja` (Japanese), `vi` (Vietnamese).
- Embedded Noto Sans + Noto Sans CJK JP fonts in PDF renderer (~11MB
  contribution to the binary; CJK TrueType is the dominant share).
- JSON output now includes `metadata.lang` field (always emitted).
- Report orchestrator `report.Render(w, rep, cfg)` + factory registry
  so the CLI dispatches by format name without importing each renderer.

### Changed
- **PDF renderer refactored** from the stdlib custom writer to
  `github.com/go-pdf/fpdf` v0.9.0 (MIT) to support TrueType / Unicode.
  Output layout may differ slightly from v0.1.x (A4 landscape, mm units).
- DOCX `styles.xml` declares `Noto Sans CJK JP` for the `w:eastAsia`
  font slot when `lang=ja`; no font binary is embedded inside the
  `.docx` package.
- CLI now routes file rendering through `report.Render` so the
  configured `lang` reaches every renderer (text / json / docx / pdf).

### Fixed
- PDF renderer now correctly renders Vietnamese diacritics (previously
  stripped by WinAnsi encoding).
- DOCX font declaration enables correct CJK glyph rendering in viewers.

### Notes
- JSON payload (keys + enum strings such as `severity` and
  `verdict.decision`) remains English regardless of `--lang`; only the
  additive `metadata.lang` field reflects the chosen language, so
  existing downstream parsers do not need changes.
- Translation strings live in `src/internal/i18n/locales/{en,ja,vi}.json`.
  PRs that touch UI labels must update all three files.
- New dependency: `github.com/go-pdf/fpdf` v0.9.0 (transitively pulls
  `boombuler/barcode`, `phpdave11/gofpdi`, `ruudk/golang-pdf417`,
  `golang.org/x/image`, `pkg/errors`).

## [0.1.1] - 2026-05-24

### Added
- `CHANGELOG.md` to track release history going forward.

## [0.1.0] - 2026-05-24

Initial release.

### Added
- Scan pipeline: `config` → `scanner` → parsers → `aggregator` → renderers.
- Lock file parsers: Composer (`composer.lock`), npm (`package-lock.json`),
  pnpm (`pnpm-lock.yaml`), Yarn v1 + Berry (`yarn.lock`).
- CVE source: OSV.dev (`/v1/querybatch` + `/v1/vulns/{id}`) with concurrent
  detail fan-out and ID deduplication.
- Version sources: npm registry and Packagist for "latest stable" lookup.
- EOL source: endoflife.date for runtime / framework lifecycle status.
- Report renderers: text (with ANSI color), JSON, PDF, DOCX.
- CVSS v3.0 / v3.1 base-score calculator implemented per FIRST.org
  specification — vector strings (`CVSS:3.1/AV:N/AC:L/...`) are now scored
  directly instead of falling through to the GHSA textual fallback.
- `--version` flag wiring with `-ldflags -X` injection from Makefile and
  goreleaser.

### Changed
- Renderers (text / PDF / DOCX) display `-` in the SEV column when a
  package has zero vulnerabilities, instead of the misleading `UNKNOWN`
  label. JSON renderer keeps `MaxSeverity` as-is for machine consumers.

[Unreleased]: https://github.com/vocweb/libscan-cli/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/vocweb/libscan-cli/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/vocweb/libscan-cli/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/vocweb/libscan-cli/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/vocweb/libscan-cli/releases/tag/v0.1.0
