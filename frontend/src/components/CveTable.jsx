import { cvss as fmtCvss, dayMonth, epss as fmtEpss } from '../lib/format';

/**
 * The CVE table.
 *
 * The CVSS chip is filled orange only when the CVE is in CISA KEV. That is the
 * single meaning orange carries anywhere in this interface, so a scan down the
 * column reads as "these are already being used".
 *
 * `columns` picks which of the optional columns to show, because the overview,
 * the CVE list and a sector page each want a different subset of the same rows.
 */
export default function CveTable({
  rows,
  columns = ['cvss', 'id', 'weakness', 'epss'],
  selectedId,
  onPick,
  sort,
  onSort,
  ruled = false,
  minWidth = 620,
  emptyMessage = 'No CVE matches these filters. Clear one to see more.',
}) {
  if (!rows.length) {
    return <p style={{ margin: '14px 0 0' }}>{emptyMessage}</p>;
  }

  const show = key => columns.includes(key);
  const sortable = (key, label) => {
    if (!onSort) return label;
    const active = sort === key;
    return (
      <button
        type="button"
        className="sort-btn"
        onClick={() => onSort(key)}
        aria-pressed={active}
      >
        {label}
      </button>
    );
  };

  return (
    <div className="scroll-x">
      <table
        className={ruled ? 't t--ruled' : 't'}
        style={{ minWidth }}
      >
        <thead>
          <tr>
            {show('cvss') && (
              <th scope="col" style={{ width: '11%' }}>
                {sortable('cvss', 'CVSS')}
              </th>
            )}
            {show('id') && <th scope="col" style={{ width: '21%' }}>CVE</th>}
            {show('weakness') && (
              <th scope="col" style={{ width: show('sector') ? '28%' : '36%' }}>
                Weakness
              </th>
            )}
            {show('epss') && (
              <th scope="col" style={{ width: '16%' }}>
                {sortable('epss', 'Exploit chance')}
              </th>
            )}
            {show('sector') && <th scope="col" style={{ width: '13%' }}>Sector</th>}
            {show('published') && (
              <th scope="col" style={{ width: '13%' }}>
                {sortable('published', 'Published')}
              </th>
            )}
          </tr>
        </thead>
        <tbody>
          {rows.map(row => (
            <tr key={row.id} aria-selected={row.id === selectedId || undefined}>
              {show('cvss') && (
                <td>
                  <span className={row.kev ? 'chip chip--kev' : 'chip'}>
                    {fmtCvss(row.cvss)}
                  </span>
                </td>
              )}
              {show('id') && (
                <th scope="row">
                  {onPick ? (
                    <button
                      type="button"
                      className="row-btn"
                      onClick={() => onPick(row)}
                      aria-pressed={row.id === selectedId}
                    >
                      {row.id}
                    </button>
                  ) : (
                    row.id
                  )}
                </th>
              )}
              {show('weakness') && <td>{weakness(row)}</td>}
              {show('epss') && <td>{fmtEpss(row.epss)}</td>}
              {/* Resolved memberships, not the single stored column: a CVE
                  a CISA advisory classified has no keyword or CPE match, and
                  would otherwise read "Unclassified" here while the detail
                  panel and the sector filter both place it in a sector. */}
              {show('sector') && (
                <td>
                  {row.sectors?.length
                    ? row.sectors.map(s => s.sector).join(', ')
                    : (row.sector ?? 'Unclassified')}
                </td>
              )}
              {show('published') && <td>{dayMonth(row.published)}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/* NVD descriptions are long prose; the column wants the gist. The first
 * sentence is used when there is one, trimmed so a row stays one or two lines. */
function weakness(row) {
  const text = (row.description || '').trim();
  if (!text) return '—';
  const firstSentence = text.split(/(?<=\.)\s/)[0];
  const candidate = firstSentence.length > 20 ? firstSentence : text;
  return candidate.length > 120 ? `${candidate.slice(0, 117).trimEnd()}…` : candidate;
}
