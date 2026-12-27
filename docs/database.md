# Database

PostgreSQL, hosted on Supabase. The schema is managed with Alembic; the migrations live in `backend/alembic/versions/` and the models in `backend/models.py`.

```bash
alembic upgrade head      # apply, from the project root
alembic current           # what is applied now
alembic history           # every revision
```

Railway runs `alembic upgrade head` on boot, before the API process starts. See [deployment.md](deployment.md).

## Tables

### `cves`

One row per CVE, keyed on the CVE id.

| Column | Notes |
|--------|-------|
| `cve_id` | Primary key |
| `description` | From NVD |
| `cvss_score`, `severity` | `NULL` when nothing has scored the CVE yet. Never defaulted to 0. |
| `cvss_source` | `nvd`, or `cisa` when NVD had no score and the advisory that named the CVE carried one |
| `sector` | The single sector the stored risk score is built on. See `cve_sectors` for the full picture. |
| `risk_score` | `cvss_score` weighted by the sector |
| `published_at`, `last_modified` | From NVD, used for incremental sync |
| `matched_keyword`, `cpe_vendor`, `cpe_product` | What classification had to work with |
| `kev`, `kev_date_added` | In the CISA KEV catalogue, so attackers are known to use it |
| `epss`, `epss_percentile` | FIRST EPSS. `NULL` means no estimate, and is never shown or stored as 0. |
| `enriched_at` | Last KEV and EPSS pass |

Indexed on sector, severity, CPE vendor, KEV, and descending on EPSS, published date and risk score, which are the sort orders the CVE list offers.

### `cve_sectors`

One row per (CVE, sector) pair, so a CVE can belong to several sectors. This is what the dashboard's sector filters and counts follow.

| Column | Notes |
|--------|-------|
| `cve_id`, `sector` | Composite primary key. `cve_id` cascades on delete. |
| `source` | `cisa`, `cpe` or `keyword`: which rule put the CVE in this sector |
| `evidence` | The exact text or value the rule matched on |
| `advisory_id`, `advisory_url` | Set when the source is `cisa` |

Sources are tried in order: CISA advisory, then CPE vendor and product, then description keyword. A later source is used only when the earlier one names none of the four sectors. Matching against an advisory is on exact CVE id; a vendor name is never used to guess which advisory applies.

### `sector_scores`

One snapshot row per sector per day. This is the real time series behind `/api/trend`, rather than a recomputation of today's data.

| Column | Notes |
|--------|-------|
| `snapshot_date`, `sector` | Unique together |
| `risk_score`, `cve_count`, `critical_count`, `avg_cvss` | The day's figures. `NULL` risk score where the sector had no CVEs. |

### `cisa_advisories`

CISA ICS advisories from the CSAF repository, kept as the evidence behind a sector attribution.

| Column | Notes |
|--------|-------|
| `advisory_id` | Primary key |
| `title`, `release_date`, `url` | As published |
| `sectors` | Only the four sectors tracked here; CISA's others are not stored |
| `raw_sectors` | CISA's verbatim text, so every mapping decision stays auditable |
| `cve_ids` | The CVEs the advisory names |
| `cve_scores` | `{cve_id: base_score}` as the advisory published it, used only when NVD has no score |
| `source_changed_at`, `fetched_at` | Drive the incremental import |

### `advisory_cve_lookups`

Every CVE id asked of NVD because an advisory named it, and what came back.

| Column | Notes |
|--------|-------|
| `cve_id` | Primary key |
| `outcome` | `imported`, `too_old`, `not_found` or `failed` |
| `published_at`, `checked_at` | When NVD published it, and when it was asked about |

This keeps the import cheap to repeat. A CVE published outside the 90-day window is recorded once as `too_old` instead of being requested again on every run.

### `mitre_techniques`

| Column | Notes |
|--------|-------|
| `technique_id` | Primary key |
| `name`, `description` | From the ATT&CK for ICS bundle |
| `tactics` | The real list. A technique can belong to several tactics. |
| `tactic` | Kept for older readers; prefer `tactics` |
| `sectors` | Which of the four sectors the technique is classified against |

Revoked and deprecated techniques are dropped at sync time, so they never reach this table.

### `sync_log`

One row per sync run.

| Column | Notes |
|--------|-------|
| `started_at`, `finished_at` | |
| `status` | `success`, `partial` or `failed` |
| `cves_fetched`, `cves_inserted`, `cves_updated` | |
| `error_message` | Set when a step failed |

Surfaced through `/api/sync-status` and `/api/health`.

## Connection notes

The app and Alembic share the same connect arguments, so migrations connect over TLS too. asyncpg's statement cache is disabled because Supabase's pooler does not hold prepared statements the way a direct connection does, which would otherwise raise "prepared statement already exists".

Pool sizing and TLS modes are covered in [configuration.md](configuration.md).
