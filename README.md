# THREAT-BASE

Automated mirror of CVE, NVD, CISA KEV, and EPSS vulnerability datasets, plus monthly ZIP releases including the full OSV export.

## Repository Layout

| Path | Description | Upstream Source |
| --- | --- | --- |
| `cvelistV5/<year>/<bucket>/CVE-*.json` | Official CVE Program and CNA JSON v5 records (flattened from `cves/`) | [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5) |
| `nvd-json-data-feeds/CVE-<year>/<bucket>/CVE-*.json` | NIST NVD JSON records mirrored by FKIE CAD | [fkie-cad/nvd-json-data-feeds](https://github.com/fkie-cad/nvd-json-data-feeds) |
| `cisa-kev/known_exploited_vulnerabilities.json` | CISA Known Exploited Vulnerabilities (KEV) catalog | [cisagov/kev-data](https://github.com/cisagov/kev-data) |
| `epss/epss_scores-current.csv` | FIRST / Empirical Security current EPSS scores and percentiles | [FIRST EPSS](https://www.first.org/epss/) |
| `.upstream-state` | Last-synced upstream commit SHAs / feed ETag used to skip no-op sync runs | — |

## Workflows

### 1. Sync ([`.github/workflows/sync.yml`](.github/workflows/sync.yml))
- **Schedule:** Every **Sunday and Wednesday** at `00:07` `Asia/Kolkata` (`cron: "7 0 * * 0,3"`), plus manual `workflow_dispatch` (with an optional `force` input).
- **Behavior:**
  1. Compares upstream commit SHAs (`cvelistV5`, `nvd-json-data-feeds`, `cisa-kev`) and EPSS `ETag` against `.upstream-state` before checking out the full repository.
  2. Syncs only the changed datasets (`cvelistV5`, `nvd-json-data-feeds`, `cisa-kev`, and uncompressed `epss/epss_scores-current.csv`), verifying record/line counts against the previous snapshot.
  3. Commits and pushes updated data and `.upstream-state` to `main`.

### 2. Releases ([`.github/workflows/releases.yml`](.github/workflows/releases.yml))
- **Schedule:** **1st of every month** at `01:07` `Asia/Kolkata` (`cron: "7 1 1 * *"`), plus manual `workflow_dispatch`.
- **Behavior:**
  1. Packages `cvelistV5.zip`, `nvd-json-data-feeds.zip`, `cisa-kev.zip`, and `epss.zip` from `main`.
  2. Downloads the full [OSV export](https://storage.googleapis.com/osv-vulnerabilities/all.zip) (~3.1 GiB) and splits it below GitHub's 2 GiB per-asset limit into `osv-all.zip.part-*` along with `SHA256SUMS`.
  3. Publishes a GitHub Release tagged `auto-zip-<timestamp>` marked as latest and deletes older `auto-zip-*` releases and tags.
  - To reassemble OSV after downloading the release assets:
    ```sh
    sha256sum -c SHA256SUMS
    cat osv-all.zip.part-* > osv-all.zip
    ```

## Attribution & Terms

Upstream vulnerability records remain subject to the original publishers' licenses and terms of use. This repository uses NVD data via the FKIE CAD mirror and is not endorsed or certified by NIST/NVD.
