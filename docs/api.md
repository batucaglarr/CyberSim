# API reference

Base URL in production: `https://cybersim-production-c5f67404.up.railway.app`

Every endpoint is a `GET`, read-only, unauthenticated, and answered entirely from PostgreSQL. No visitor request reaches NVD, CISA, FIRST or MITRE.

Sector names are `energy`, `water`, `finance` and `telecom`, and are matched case-insensitively.

## Vulnerabilities

### `GET /api/cves`

The filtered, sorted, paged CVE list behind the CVEs page.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `sector` | string | all | One of the four sectors |
| `severity` | string | all | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `UNSCORED` |
| `kev` | bool | all | Only CVEs in the CISA KEV catalogue |
| `new` | bool | all | Only CVEs published inside the `hours` window |
| `q` | string | none | Free text over CVE id and description |
| `sort` | string | `priority` | `priority`, `cvss`, `epss` or `published` |
| `page` | int | `1` | 1-based |
| `page_size` | int | `50` | Maximum 500 |
| `hours` | int | `24` | Window that `new` counts against, 1 to 2160 |

Returns the rows, the total, and a count for every filter option given the other active filters, which is how each filter in the UI can show its own number. Called with no query parameters at all it returns the plain array instead, for backward compatibility.

### `GET /api/cves/{sector}`

Every CVE whose stored sector column matches, as a plain array. Simpler and older than `/api/cves?sector=`, which follows sector memberships instead and is what the dashboard uses.

## Scores and trends

### `GET /api/risk-scores`

The composite risk score per sector, plus its three parts (`cvss`, `weight`, `frequency`) on the same 0 to 10 scale. The parts are rounded so they add up to the total exactly. A sector with no CVEs in the window returns `null` for the score rather than a weight-only number.

The formula and the sector weights are in the [README](../README.md#score-formula).

### `GET /api/trend`

| Parameter | Type | Default |
|-----------|------|---------|
| `days` | int | `30` |

The real historical sector risk time series, read from the daily `sector_scores` snapshots. Not a recomputation of today's data.

### `GET /api/timeline`

| Parameter | Type | Default | Range |
|-----------|------|---------|-------|
| `days` | int | `90` | 1 to 365 |

Every CVE in the window as `{id, sector, sectors, cvss, severity, kev, published_at}`. Trimmed to what the 90-day strips need.

`sectors` is the resolved list of sector names, by the same rule the CVE list's sector filter uses: the memberships in `cve_sectors`, falling back to the stored column only for a CVE that has none. A CVE in several sectors appears once in the response and is drawn on each of their strips. Group and filter on this.

`sector` is the single stored column, kept for older readers. It is `null` for every CVE that only a CISA advisory classifies, so anything that groups on it silently loses those CVEs.

A sector's strip and that sector's list hold the same CVEs, with one difference by design: the strip is a window and the list is not. A CVE published before the window, or with no publication date at all, is in the list and not on the strip.

### `GET /api/changes`

| Parameter | Type | Default | Range |
|-----------|------|---------|-------|
| `hours` | int | `24` | 1 to 2160 |

New CVEs, how many are critical, how many newly entered KEV, and which sector scores moved since the previous daily snapshot. When there is no earlier snapshot to compare against, the response says so rather than implying nothing moved.

### `GET /api/stats`

Summary counts, the 7-day trend and the severity split. Per-sector counts follow sector memberships, so they agree with both the score and the CVE list's sector filter.

### `GET /api/summary`

The headline summary, the top threat sector and the trend direction. Only sectors that actually have data can be named as the top threat.

## Context

### `GET /api/mitre-techniques`

Every live MITRE ATT&CK for ICS technique, grouped into columns by tactic taken from the STIX `kill_chain_phases`. A technique belonging to several tactics appears in each column. Columns are ordered the way an intrusion unfolds, from initial access to impact. Revoked and deprecated techniques are dropped at sync time.

### `GET /api/threat-actors`

| Parameter | Type | Default |
|-----------|------|---------|
| `sector` | string | all |

Threat groups officially linked to a sector, each with its country, its affiliated sectors and the source for the claim. Every entry is backed by a MITRE ATT&CK group entry or a published CISA advisory, recorded in `backend/actors.py`.

### `GET /api/known-attacks`

| Parameter | Type | Default |
|-----------|------|---------|
| `sector` | string | all |

Documented historical incidents per sector. History only. These never feed into a risk score.

## Operations

### `GET /api/health`

Database connectivity, the time and status of the last sync, and the stored CVE count. This is the Railway health check.

```json
{
  "status": "ok",
  "db_connected": true,
  "last_sync_at": "2026-12-27T07:36:33.820863+00:00",
  "last_sync_status": "success",
  "cve_count": 809
}
```

### `GET /api/sync-status`

The latest `sync_log` row: status, counts fetched, inserted and updated, and any error.

### `GET /health`

A lightweight liveness check that does not touch the database.
