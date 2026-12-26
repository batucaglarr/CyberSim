import { Fragment, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import CveTable from '../components/CveTable';
import Pager from '../components/Pager';
import { Loading } from '../components/Chrome';
import { useEndpoint } from '../useApi';
import { apiFetch, qs } from '../api';
import {
  CSV_COLUMNS,
  cvss as fmtCvss,
  dayMonth,
  download,
  epss as fmtEpss,
  longDate,
  plural,
  severityLabel,
  toCsv,
} from '../lib/format';

const PAGE_SIZE = 14;
const SHOWS = ['Everything', 'Used in attacks', 'New in 24 hours'];
const SECTOR_OPTIONS = ['All', 'Energy', 'Telecom', 'Finance', 'Water', 'Unclassified'];
const SEVERITY_OPTIONS = ['All', 'Critical', 'High', 'Medium', 'Low', 'Unscored'];

/* The "Show" buttons map onto the API's kev / new parameters. */
const SHOW_PARAMS = {
  Everything: {},
  'Used in attacks': { kev: true },
  'New in 24 hours': { new: true },
};
const SHOW_FROM_URL = { attacks: 'Used in attacks', new: 'New in 24 hours' };
const SHOW_TO_URL = { 'Used in attacks': 'attacks', 'New in 24 hours': 'new' };

/**
 * Every CVE, with the filters in the URL.
 *
 * Filtering, counting, sorting and paging all happen in the database: the
 * browser never holds the whole list, and every count beside a filter is the
 * number you would actually get if you pressed it.
 */
export default function Cves() {
  const [params, setParams] = useSearchParams();

  const sector = SECTOR_OPTIONS.find(s => s.toLowerCase() === (params.get('sector') || 'all').toLowerCase()) || 'All';
  const severity = SEVERITY_OPTIONS.find(s => s.toLowerCase() === (params.get('severity') || 'all').toLowerCase()) || 'All';
  const show = SHOW_FROM_URL[params.get('show')] || 'Everything';
  const q = params.get('q') || '';
  const sort = params.get('sort') || 'priority';
  const page = Math.max(1, Number(params.get('page') || 1));
  const [selectedId, setSelectedId] = useState(params.get('cve'));

  // Keep the text box responsive while the request for it is in flight.
  const [draft, setDraft] = useState(q);
  // Adjust the box during render when the URL's term changes under us (a
  // link, the back button), which is React's documented alternative to
  // syncing state in an effect.
  const [lastQ, setLastQ] = useState(q);
  if (lastQ !== q) {
    setLastQ(q);
    setDraft(q);
  }

  useEffect(() => {
    if (draft === q) return undefined;
    const id = setTimeout(() => update({ q: draft || undefined, page: undefined }), 300);
    return () => clearTimeout(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [draft]);

  function update(changes) {
    const next = new URLSearchParams(params);
    for (const [key, value] of Object.entries(changes)) {
      if (value === undefined || value === null || value === '') next.delete(key);
      else next.set(key, String(value));
    }
    setParams(next);
  }

  const query = useMemo(
    () =>
      qs({
        sector: sector === 'All' ? undefined : sector,
        severity: severity === 'All' ? undefined : severity,
        ...SHOW_PARAMS[show],
        q: q || undefined,
        sort,
        page,
        page_size: PAGE_SIZE,
      }),
    [sector, severity, show, q, sort, page]
  );

  const list = useEndpoint(`/api/cves${query}`);
  const rows = list.data?.items ?? [];
  const total = list.data?.total ?? 0;
  const counts = list.data?.counts;

  // The detail panel follows the table: with nothing picked it shows the row
  // the sort has put first, which is the one the page is arguing about.
  const selected = rows.find(r => r.id === selectedId) || rows[0] || null;

  const pick = row => {
    setSelectedId(row.id);
    update({ cve: row.id });
  };

  const exportCsv = () => {
    // Export what the filter describes, not just the page on screen.
    const name = `cybersim-cves${sector === 'All' ? '' : `-${sector.toLowerCase()}`}.csv`;
    fetchAll().then(all => download(name, toCsv(CSV_COLUMNS, all)));
  };

  async function fetchAll() {
    const all = [];
    for (let p = 1; ; p += 1) {
      const body = await apiFetch(
        `/api/cves${qs({
          sector: sector === 'All' ? undefined : sector,
          severity: severity === 'All' ? undefined : severity,
          ...SHOW_PARAMS[show],
          q: q || undefined,
          sort,
          page: p,
          page_size: 500,
        })}`
      );
      all.push(...body.items);
      if (all.length >= body.total || !body.items.length) break;
    }
    return all;
  }

  return (
    <>
      <section
        className="on-black"
        style={{
          padding: '32px var(--pad-x) 28px',
          display: 'flex',
          flexDirection: 'column',
          gap: 22,
        }}
      >
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            justifyContent: 'space-between',
            alignItems: 'flex-end',
            gap: '16px 40px',
          }}
        >
          <h1 className="display">
            {!list.data
              ? (list.offline ? 'Unavailable' : 'Loading…')
              : plural(total, 'vulnerability', 'vulnerabilities')}
          </h1>
          <label className="search-field">
            <span>Search by CVE number or weakness</span>
            <input
              type="search"
              value={draft}
              onChange={e => setDraft(e.target.value)}
            />
          </label>
        </div>

        <FilterRow
          label="Show"
          options={SHOWS}
          active={show}
          counts={counts?.show}
          onPick={value => update({ show: SHOW_TO_URL[value], page: undefined })}
        />
        <FilterRow
          label="Sector"
          options={SECTOR_OPTIONS}
          active={sector}
          counts={counts?.sector}
          onPick={value =>
            update({ sector: value === 'All' ? undefined : value.toLowerCase(), page: undefined })
          }
        />
        <FilterRow
          label="Severity"
          options={SEVERITY_OPTIONS}
          active={severity}
          counts={counts?.severity}
          onPick={value =>
            update({ severity: value === 'All' ? undefined : value.toLowerCase(), page: undefined })
          }
        />
      </section>

      <section
        style={{
          padding: '24px var(--pad-x) 40px',
          display: 'flex',
          flexWrap: 'wrap',
          gap: '32px 56px',
          alignItems: 'flex-start',
        }}
      >
        <div style={{ flex: '999 1 640px', minWidth: 0 }}>
          {!list.data ? (
            <Loading what="vulnerabilities" failed={list.offline} />
          ) : (
            <>
              <CveTable
                rows={rows}
                columns={['cvss', 'id', 'weakness', 'epss', 'sector', 'published']}
                selectedId={selected?.id}
                onPick={pick}
                sort={sort}
                onSort={key => update({ sort: key === 'priority' ? undefined : key, page: undefined })}
              />
              <Pager
                page={page}
                pageSize={PAGE_SIZE}
                total={total}
                onPage={p => update({ page: p === 1 ? undefined : p })}
              />
            </>
          )}
        </div>

        <aside style={{ flex: '1 1 280px', minWidth: 0, paddingTop: 14 }}>
          {selected ? (
            <Detail cve={selected} onExport={exportCsv} />
          ) : (
            <p style={{ margin: 0 }}>Pick a CVE to see its detail.</p>
          )}
        </aside>
      </section>
    </>
  );
}

function FilterRow({ label, options, active, counts, onPick }) {
  return (
    <div className="filter-row" style={{ marginTop: label === 'Show' ? 0 : -18 }}>
      <span className="filter-label">{label}</span>
      {options.map(option => (
        <button
          key={option}
          type="button"
          className="filter-btn"
          aria-pressed={option === active}
          onClick={() => onPick(option)}
        >
          {option} {counts ? counts[option] ?? 0 : ''}
        </button>
      ))}
    </div>
  );
}

function Detail({ cve, onExport }) {
  return (
    <>
      <div
        style={{
          display: 'inline-block',
          padding: '5px 12px',
          marginBottom: 14,
          fontWeight: 650,
          background: cve.kev ? 'var(--kev)' : 'var(--picked)',
        }}
      >
        {cve.kev ? 'Used in attacks' : 'No known use'}
      </div>

      <div
        style={{ fontSize: 60, lineHeight: 1, fontWeight: 600, letterSpacing: '-0.04em' }}
      >
        {fmtCvss(cve.cvss)}
      </div>
      {/* NVD is the usual source. A CVE published in the last few days often
          has no NVD score yet, and we show the one its CISA advisory gave
          instead — said plainly, rather than passed off as NVD's. */}
      <div style={{ color: 'var(--mute)', marginTop: 4 }}>
        {cve.cvss === null
          ? 'CVSS, how bad'
          : cve.cvss_source === 'cisa'
            ? 'CVSS, how bad — scored by CISA, not yet by NVD'
            : 'CVSS, how bad'}
      </div>

      <h2 className="section-title" style={{ margin: '10px 0 4px' }}>{cve.id}</h2>
      <p className="lede" style={{ margin: '0 0 18px' }}>{cve.description}</p>

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: '130px 1fr',
          gap: '8px 0',
          marginBottom: 22,
        }}
      >
        <span style={{ color: 'var(--mute)' }}>Exploit chance</span>
        <span>
          {cve.epss === null
            ? 'No estimate'
            : `${fmtEpss(cve.epss)} in the next 30 days`}
        </span>

        <span style={{ color: 'var(--mute)' }}>Severity</span>
        <span>{severityLabel(cve.severity)}</span>

        <span style={{ color: 'var(--mute)' }}>Sector</span>
        <span>
          {cve.sectors?.length
            ? cve.sectors.map(s => s.sector).join(', ')
            : (cve.sector ?? 'Unclassified')}
        </span>

        {/* Why it is in that sector, and the advisory behind it when CISA said
            so. Without this the sector is an assertion the reader cannot check. */}
        {cve.sectors?.map(s => (
          <Fragment key={s.sector}>
            <span style={{ color: 'var(--mute)' }}>Why {s.sector}</span>
            <span>
              {s.source === 'cisa' ? (
                <>
                  CISA lists this sector in{' '}
                  <a className="text-link" href={s.advisory_url}
                     rel="noreferrer noopener">{s.advisory_id}</a>
                </>
              ) : s.source === 'cpe' ? (
                <>Matched the vendor or product <code>{s.evidence}</code></>
              ) : (
                <>Matched the description term <code>{s.evidence}</code></>
              )}
            </span>
          </Fragment>
        ))}

        <span style={{ color: 'var(--mute)' }}>Published</span>
        <span>{longDate(cve.published)}</span>

        {cve.kev && (
          <>
            <span style={{ color: 'var(--mute)' }}>Added to KEV</span>
            <span>{dayMonth(cve.kev_date_added)}</span>
          </>
        )}
      </div>

      <div
        style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-start', gap: 6 }}
      >
        <a
          className="text-link"
          href={cve.nvd_url}
          rel="noreferrer noopener"
        >
          Read it on NVD
        </a>
        <button type="button" className="btn btn--solid" onClick={onExport}>
          Export this list as CSV
        </button>
      </div>
    </>
  );
}
