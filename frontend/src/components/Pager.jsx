/**
 * "1 to 14 of 594", with Previous and Next.
 *
 * The range is spelled out rather than shown as page numbers so it answers the
 * question people actually have: how much is there, and how much have I seen.
 */
export default function Pager({ page, pageSize, total, onPage }) {
  const first = page <= 1;
  const last = page * pageSize >= total;
  const from = total ? (page - 1) * pageSize + 1 : 0;
  const to = Math.min(total, page * pageSize);

  return (
    <div
      style={{
        display: 'flex',
        flexWrap: 'wrap',
        alignItems: 'center',
        justifyContent: 'space-between',
        gap: 12,
        paddingTop: 16,
      }}
    >
      <span style={{ color: 'var(--mute)' }} role="status">
        {total
          ? `${from} to ${to} of ${total}`
          : 'No CVE matches these filters. Clear one to see more.'}
      </span>
      <span style={{ display: 'flex', gap: 10 }}>
        <button
          type="button"
          className="btn"
          onClick={() => onPage(page - 1)}
          disabled={first}
        >
          Previous
        </button>
        <button
          type="button"
          className="btn"
          onClick={() => onPage(page + 1)}
          disabled={last}
        >
          Next
        </button>
      </span>
    </div>
  );
}
