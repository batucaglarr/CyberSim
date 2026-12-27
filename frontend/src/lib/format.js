/* Formatting rules shared by every page.
 *
 * The one rule that matters: a missing value is said, not guessed. No CVSS is
 * an en dash, no EPSS estimate is "No estimate", no CVEs in a sector is
 * "No recent CVEs" — never 0, which would read as a measurement.
 */

export const SECTORS = ['Energy', 'Telecom', 'Finance', 'Water'];
export const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Unscored'];

/** CVSS, to one decimal. An unscored CVE has no number to show. */
export function cvss(value) {
  return value === null || value === undefined ? '–' : value.toFixed(1);
}

/** EPSS as a chance over the next 30 days.
 *
 * Below 1% it says "under 1%" rather than rounding to 0%: a small probability
 * is not no probability. A CVE with no estimate says so. */
export function epss(value) {
  if (value === null || value === undefined) return 'No estimate';
  if (value < 0.01) return 'under 1%';
  return `${Math.round(value * 100)}%`;
}

/** A risk score, or "No recent CVEs" when there is nothing to score. */
export function score(value) {
  return value === null || value === undefined ? 'No recent CVEs' : value.toFixed(1);
}

export function part(value) {
  return value === null || value === undefined ? '–' : value.toFixed(1);
}

const DAY_MONTH = { day: 'numeric', month: 'short', timeZone: 'UTC' };

/** "26 Dec" — the format the tables and axes use. */
export function dayMonth(iso) {
  if (!iso) return '–';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '–';
  return d.toLocaleDateString('en-GB', DAY_MONTH);
}

/** "26 December 2026" — for prose. */
export function longDate(iso) {
  if (!iso) return '–';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '–';
  return d.toLocaleDateString('en-GB', {
    day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC',
  });
}

/** "11:56 UTC" — the sync time in the header. */
export function utcTime(iso) {
  if (!iso) return null;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return null;
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  return `${hh}:${mm} UTC`;
}

export function plural(n, one, many) {
  return `${n} ${n === 1 ? one : many}`;
}

/** Every sector a CVE belongs to.
 *
 * The resolved memberships when it has any, falling back to the single stored
 * column only when it has none. That is the rule the API's own sector filter
 * uses, so a list, a strip and an export built from this all agree.
 *
 * Both shapes the API returns are accepted: /api/cves carries an object per
 * membership with the evidence behind it, /api/timeline carries plain names.
 */
export function sectorNames(row) {
  const resolved = (row?.sectors ?? []).map(s =>
    typeof s === 'string' ? s : s.sector
  );
  if (resolved.length) return resolved;
  return row?.sector ? [row.sector] : [];
}

/** The same, as the single line a table cell or a CSV column shows. */
export function sectorLabel(row) {
  const names = sectorNames(row);
  return names.length ? names.join(', ') : 'Unclassified';
}

/** Sentence-case a sector for running text: "energy", "telecom". */
export function lower(sector) {
  return (sector || '').toLowerCase();
}

/** Severity label for display: CRITICAL → Critical. */
export function severityLabel(value) {
  if (!value) return 'Unscored';
  return value.charAt(0) + value.slice(1).toLowerCase();
}

/** Rows → CSV. Values are quoted and internal quotes doubled, so a
 *  description containing a comma or a quote cannot shift the columns. */
export function toCsv(columns, rows) {
  const cell = v => {
    if (v === null || v === undefined) return '';
    const s = String(v);
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const head = columns.map(c => cell(c.label)).join(',');
  const body = rows.map(r => columns.map(c => cell(c.get(r))).join(','));
  return [head, ...body].join('\r\n');
}

/** Hand the browser a file without contacting the server again. */
export function download(filename, text, type = 'text/csv;charset=utf-8') {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export const CSV_COLUMNS = [
  { label: 'CVE', get: r => r.id },
  { label: 'CVSS', get: r => r.cvss },
  { label: 'Severity', get: r => severityLabel(r.severity) },
  { label: 'Sector', get: r => sectorLabel(r) },
  { label: 'Used in attacks (CISA KEV)', get: r => (r.kev ? 'yes' : 'no') },
  { label: 'KEV date added', get: r => r.kev_date_added ?? '' },
  { label: 'EPSS', get: r => (r.epss === null ? '' : r.epss) },
  { label: 'Published', get: r => r.published ?? '' },
  { label: 'Description', get: r => r.description },
  { label: 'NVD link', get: r => r.nvd_url },
];
