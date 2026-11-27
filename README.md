# sbom-tool

A small, dependency-free Python tool that generates **CycloneDX 1.5** SBOMs from
`package-lock.json` (npm lockfile v1/v2/v3) and `requirements.txt` (including `-r` includes and `--hash` pins),
then checks components against [OSV.dev](https://osv.dev) for known vulnerabilities.

## Install

    python3 -m venv .venv && . .venv/bin/activate
    pip install -e .

## Use

    sbom-tool scan <dir|file> -n my-project -o sbom.cdx.json
    python -m sbom_tool.vulns sbom.cdx.json

The vulnerability check exits with code 1 if advisories are found, so it can gate a CI build.

## Features

- Full npm dependency graph, including nested `node_modules` resolution
- Package URLs (purls), hashes, licenses and dev/optional scope
- Unpinned pip requirements recorded with their original specifier
- GitHub Actions workflow that tests, builds the SBOM and uploads it as an artifact

## Limitations

- Unpinned requirements cannot be matched to specific vulnerabilities
- Only npm and pip are supported so far

## Tests

    python -m unittest discover -s tests -v
