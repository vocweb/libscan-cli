# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/vocweb/libscan-cli/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/vocweb/libscan-cli/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/vocweb/libscan-cli/releases/tag/v0.1.0
