# Building libscan-cli

This document walks through building `libscan` from source on Linux,
macOS, and Windows. The project is a pure-Go binary with no CGO and
no system library dependencies, so the build is the same on every
platform — only the toolchain installation differs.

## 1. Prerequisites

| Tool                       | Version       | Required?           |
| -------------------------- | ------------- | ------------------- |
| [Go](https://go.dev/dl/)   | **1.23+**     | Yes                 |
| `git`                      | any modern    | Yes (clone, version stamping) |
| `make`                     | GNU make 3.81+| Recommended (wraps the `go` commands) |
| [goreleaser](https://goreleaser.com/install/) | latest stable | Only for `make cross` |

Check your Go version:

```bash
go version
# expected: go version go1.23.x <os>/<arch> or newer
```

If you do not have Go 1.23+, install it from <https://go.dev/dl/> or
via your platform package manager.

### Platform notes

- **Linux** — `apt install golang-1.23 make git` (or your distro's
  equivalent). Confirm `go` resolves to the 1.23+ binary.
- **macOS** — `brew install go make git`. Apple's bundled `make` is
  GNU 3.81, which is fine.
- **Windows** — install Go via the official MSI from go.dev. `make`
  is not part of the standard Windows toolchain; either use
  [Chocolatey](https://chocolatey.org/) (`choco install make`),
  WSL, Git Bash, or skip `make` and run the `go build` command
  directly (see step 3).

## 2. Clone the repository

```bash
git clone https://github.com/vocweb/libscan-cli.git
cd libscan-cli
```

The repository module path is `github.com/vocweb/libscan-cli`. The
command entry point is at `src/cmd/libscan`.

## 3. Build the binary

### 3a. Using `make` (recommended)

```bash
make build
```

This compiles a stripped, statically linked binary to
`./bin/libscan` with CGO disabled and version metadata embedded via
`-ldflags`. The version string comes from `git describe`, so a clean
release tag (`v0.1.1`) produces a clean version stamp; a dirty
working tree produces `<tag>-dirty`.

### 3b. Without `make`

If `make` is unavailable, run the underlying command directly:

```bash
# Linux / macOS / WSL
CGO_ENABLED=0 go build -trimpath -o bin/libscan ./src/cmd/libscan

# Windows (PowerShell)
$env:CGO_ENABLED = "0"
go build -trimpath -o bin\libscan.exe .\src\cmd\libscan
```

`CGO_ENABLED=0` is what guarantees a fully static binary — important
for distribution and minimal Docker images.

### 3c. Verify the build

```bash
./bin/libscan --version
./bin/libscan --help
```

`--version` prints the embedded version, commit hash, and build
timestamp. `--help` lists every CLI flag.

## 4. Run the test suite

```bash
make test
```

This is equivalent to:

```bash
CGO_ENABLED=0 go test -race -count=1 ./...
```

`-race` enables the data-race detector (recommended) and `-count=1`
disables Go's test result cache so every run actually executes the
tests. The full suite includes unit tests across `aggregator`,
`config`, the four renderers (`text`, `json`, `docx`, `pdf`), and the
analyzer / enrichment packages, plus end-to-end fixtures under
`src/internal/e2e`.

## 5. Lint and format

```bash
make lint   # go vet + gofmt drift check
make fmt    # gofmt -w .
make tidy   # go mod tidy
```

`make lint` is what CI runs — it fails if either `go vet` reports an
issue or any file is not `gofmt`-clean. Run `make fmt` to fix
formatting in place before committing.

## 6. Cross-compile release artifacts

To produce release-style archives for every supported OS / arch in
one go, use `goreleaser`:

```bash
# Install goreleaser once (https://goreleaser.com/install/), then:
make cross
```

This runs `goreleaser build --snapshot --clean`, dropping artifacts
under `./dist/`. Use `goreleaser release` (without `--snapshot`)
when cutting an actual tagged release — that path requires the
appropriate GitHub credentials and a clean working tree.

### Manual cross-compilation

For a single target without goreleaser:

```bash
# Linux amd64
GOOS=linux  GOARCH=amd64 CGO_ENABLED=0 \
    go build -trimpath -o dist/libscan-linux-amd64 ./src/cmd/libscan

# macOS arm64 (Apple Silicon)
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 \
    go build -trimpath -o dist/libscan-darwin-arm64 ./src/cmd/libscan

# Windows amd64
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
    go build -trimpath -o dist/libscan-windows-amd64.exe ./src/cmd/libscan
```

Go's standard `GOOS` / `GOARCH` matrix applies — see
<https://go.dev/doc/install/source#environment> for the full list of
supported pairs.

## 7. Clean up

```bash
make clean
# removes ./bin and ./dist
```

## 8. Troubleshooting

| Symptom                                                                 | Likely cause                                                                                |
| ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| `go: go.mod requires go >= 1.23`                                        | Your Go toolchain is too old. Install Go 1.23 or newer from <https://go.dev/dl/>.           |
| `skip build: ./src/cmd/libscan not yet present`                         | You are running `make build` outside the repository root, or the source tree is incomplete. |
| `gofmt issues in: …` from `make lint`                                   | Run `make fmt` to reformat, then re-run `make lint`.                                        |
| Static binary on Linux still pulls in `libc`                            | `CGO_ENABLED=0` was not set; re-export it or use `make build` which sets it for you.        |
| `goreleaser: command not found` for `make cross`                        | Install goreleaser per <https://goreleaser.com/install/>, or use the manual recipe in §6.   |

## 9. Where to go next

- `README.md` — feature overview, CLI flags, exit codes.
- `libscan.example.ini` — annotated configuration file.
- `CHANGELOG.md` — release notes by version.
