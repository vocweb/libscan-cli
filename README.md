# libscan-cli

A single-binary CLI that scans your project's lock files (composer, npm,
yarn, pnpm) and aggregates public sources (OSV.dev, Packagist, npm
registry, endoflife.date) to report vulnerabilities, EOL status, and
remediation guidance in text / json / docx / pdf formats.

## Quick start

```bash
# Build
make build

# Scan current directory (config from ./libscan.ini if present)
./bin/libscan

# Scan a specific path, write a PDF report
./bin/libscan --scan-path=/var/www/app --format=pdf
```

See [`libscan.example.ini`](./libscan.example.ini) for the full config
schema.

## Documentation

- Product spec: [`docs/specs/prd-libscan-cli.md`](./docs/specs/prd-libscan-cli.md)
- Architecture: [`docs/blueprints/arch-libscan-cli.md`](./docs/blueprints/arch-libscan-cli.md)
- Task slices: [`docs/tasks/libscan-cli/`](./docs/tasks/libscan-cli/)

## License

MIT — see [`LICENSE`](./LICENSE).
