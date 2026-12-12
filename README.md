# THREAT-BASE

Automated mirror of CVE and NVD JSON vulnerability records, synced directly from upstream repositories and packaged into monthly ZIP releases.

## Repository Layout

| Path | Description | Upstream Source |
| --- | --- | --- |
| `cvelistV5/<year>/<bucket>/CVE-*.json` | Official CVE Program and CNA JSON v5 records (flattened from `cves/`) | [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5) |
| `nvd-json-data-feeds/CVE-<year>/<bucket>/CVE-*.json` | NIST NVD JSON records mirrored by FKIE CAD | [fkie-cad/nvd-json-data-feeds](https://github.com/fkie-cad/nvd-json-data-feeds) |
| `.upstream-state` | Last-synced upstream commit SHAs used to skip no-op sync runs | — |

## Workflows

### 1. Sync ([`.github/workflows/sync.yml`](.github/workflows/sync.yml))
- **Schedule:** Every **Sunday and Wednesday** at `00:07` `Asia/Kolkata` (`cron: "7 0 * * 0,3"`), plus manual `workflow_dispatch` (with an optional `force` input).
- **Behavior:**
  1. Compares upstream `HEAD` commit SHAs against `.upstream-state` before checking out the full repository.
  2. When upstream changed (or `force: true`), clones both repositories shallowly in parallel, flattens `cvelistV5/cves/*` into `cvelistV5/`, strips upstream repo metadata, and verifies at least `95%` of previously tracked files are retained.
  3. Commits and pushes updated records and `.upstream-state` to `main`.

### 2. Releases ([`.github/workflows/releases.yml`](.github/workflows/releases.yml))
- **Schedule:** **1st of every month** at `01:07` `Asia/Kolkata` (`cron: "7 1 1 * *"`), plus manual `workflow_dispatch`.
- **Behavior:**
  1. Packages `cvelistV5` into `cvelistV5.zip` and `nvd-json-data-feeds` into `nvd-json-data-feeds.zip` in parallel and verifies both are below GitHub's 2 GiB release-asset limit.
  2. Publishes a GitHub Release tagged `auto-zip-<timestamp>` marked as latest, then deletes previous `auto-zip-*` releases and tags.

## Attribution & Terms

Upstream vulnerability records remain subject to the original publishers' licenses and terms of use. This repository uses NVD data via the FKIE CAD mirror and is not endorsed or certified by NIST/NVD.
