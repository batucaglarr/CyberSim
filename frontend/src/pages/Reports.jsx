import { Link } from 'react-router-dom';
import { Loading } from '../components/Chrome';
import { useEndpoint } from '../useApi';
import { apiFetch, qs } from '../api';
import {
  CSV_COLUMNS,
  SECTORS,
  dayMonth,
  download,
  longDate,
  plural,
  toCsv,
} from '../lib/format';

/* The severity split, darkest for the worst. */
const SPLIT = [
  { key: 'critical', label: 'Critical', colour: 'var(--crit-l)' },
  { key: 'high', label: 'High', colour: 'var(--high-l)' },
  { key: 'medium', label: 'Medium', colour: 'var(--med-l)' },
  { key: 'low', label: 'Low', colour: 'var(--low-l)' },
  { key: 'unscored', label: 'Unscored', colour: 'var(--unscored-l)' },
];

/**
 * The 90-day report: what is being exploited, how the severity splits, how the
 * sectors compare, and what was published this week — with the whole thing
 * exportable.
 */
export default function Reports() {
  const stats = useEndpoint('/api/stats');
  const risk = useEndpoint('/api/risk-scores');
  const timeline = useEndpoint('/api/timeline?days=90');

  const s = stats.data;
  // No data at all, whether still loading or because the request failed.
  const noData = !s;

  const highOrCritical = s ? s.critical + s.high : 0;
  const sharePct = s && s.total ? Math.round((highOrCritical / s.total) * 100) : 0;

  async function allCves() {
    const all = [];
    for (let page = 1; ; page += 1) {
      const body = await apiFetch(`/api/cves${qs({ page, page_size: 500, sort: 'priority' })}`);
      all.push(...body.items);
      if (all.length >= body.total || !body.items.length) break;
    }
    return all;
  }

  const exportCsv = async () =>
    download('cybersim-cves.csv', toCsv(CSV_COLUMNS, await allCves()));

  const exportJson = async () =>
    download(
      'cybersim-cves.json',
      JSON.stringify(await allCves(), null, 2),
      'application/json'
    );

  /* The report export is the figures on this page, not the raw rows: the same
   * numbers, in the order they are argued, so it can be pasted into a document
   * without re-deriving anything. */
  const exportReport = () => {
    const lines = [
      'CyberSim 90-day report',
      s ? `${longDate(timeline.data?.from)} to ${longDate(timeline.data?.to)}` : '',
      s ? `${s.total} vulnerabilities` : '',
      '',
      'Exploitation',
      s ? `  In CISA KEV: ${s.kev}` : '',
      s ? `  With a FIRST EPSS estimate: ${s.with_epss} of ${s.total}` : '',
      '',
      'Severity',
      ...SPLIT.map(row => (s ? `  ${row.label}: ${s[row.key]}` : '')),
      '',
      'By sector',
      ...SECTORS.map(name => {
        const r = risk.data?.[name];
        if (!r) return `  ${name}: no data`;
        return r.risk_score === null
          ? `  ${name}: no data (0 CVEs)`
          : `  ${name}: ${r.risk_score.toFixed(1)} from ${r.cve_count} CVEs` +
            ` (CVSS ${r.parts.cvss.toFixed(1)} + sector ${r.parts.weight.toFixed(1)}` +
            ` + frequency ${r.parts.frequency.toFixed(1)})`;
      }),
      `  Unclassified: not scored (${s?.unclassified ?? 0} CVEs)`,
      '',
      'Published in the last 7 days',
      ...(s?.trend ?? []).map(d => `  ${d.date}: ${d.count}`),
      '',
      'Sources: NVD, CISA KEV, FIRST EPSS, MITRE ATT&CK for ICS.',
    ];
    download('cybersim-report.txt', lines.join('\n'), 'text/plain;charset=utf-8');
  };

  return (
    <>
      <section
        className="on-black"
        style={{
          padding: '32px var(--pad-x) 30px',
          display: 'flex',
          flexWrap: 'wrap',
          justifyContent: 'space-between',
          alignItems: 'flex-end',
          gap: '20px 40px',
        }}
      >
        <div>
          <h1 className="display" style={{ marginBottom: 8 }}>90-day report</h1>
          <p style={{ margin: 0, color: 'var(--mute-dark)' }}>
            {timeline.data
              ? `${longDate(timeline.data.from)} to ${longDate(timeline.data.to)}, ${plural(
                  s?.total ?? 0, 'vulnerability', 'vulnerabilities'
                )}`
              : timeline.offline
                ? 'The window is unavailable.'
                : 'Loading the window…'}
          </p>
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
          <button type="button" className="btn btn--solid" onClick={exportReport}>
            Export report
          </button>
          <button type="button" className="btn" onClick={exportCsv}>
            CVEs as CSV
          </button>
          <button type="button" className="btn" onClick={exportJson}>
            CVEs as JSON
          </button>
        </div>
      </section>

      {noData ? (
        <section style={{ padding: '34px var(--pad-x) 40px' }}>
          <Loading what="the report" failed={stats.offline} />
        </section>
      ) : (
        <section
          style={{
            padding: '34px var(--pad-x) 40px',
            display: 'flex',
            flexDirection: 'column',
            gap: 44,
          }}
        >
          {/* ─── What is actually being exploited ──────────────── */}
          <KevBanner count={s?.kev ?? 0} />

          {/* ─── Severity split ────────────────────────────────── */}
          <div>
            <h2 className="section-title" style={{ marginBottom: 18 }}>
              {sharePct}% are high or critical
            </h2>
            <div style={{ display: 'flex', height: 72 }} aria-hidden="true">
              {SPLIT.map(row => (
                <div
                  key={row.key}
                  style={{ flex: `${s?.[row.key] ?? 0} 0 0`, background: row.colour }}
                />
              ))}
            </div>
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))',
                gap: 20,
                marginTop: 20,
              }}
            >
              {SPLIT.map(row => (
                <div key={row.key}>
                  <span
                    className="swatch"
                    style={{ background: row.colour, marginBottom: 8 }}
                  />
                  <div className="figure">{s?.[row.key] ?? 0}</div>
                  <div style={{ marginTop: 6 }}>{row.label}</div>
                </div>
              ))}
            </div>
          </div>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 460px), 1fr))',
              gap: '40px 64px',
            }}
          >
            {/* ─── By sector ───────────────────────────────────── */}
            <div>
              <h2 className="section-title" style={{ marginBottom: 12 }}>By sector</h2>
              <div className="scroll-x">
                <table className="t t--ruled" style={{ minWidth: 440 }}>
                  <thead>
                    <tr>
                      <th scope="col" style={{ width: '28%' }}>Sector</th>
                      <th scope="col" style={{ width: '22%' }}>Score</th>
                      <th scope="col" style={{ width: '18%' }}>CVEs</th>
                      <th scope="col" style={{ width: '32%' }}>Level</th>
                    </tr>
                  </thead>
                  <tbody>
                    {SECTORS.map(name => {
                      const r = risk.data?.[name];
                      const scored = r && r.risk_score !== null;
                      return (
                        <tr key={name}>
                          <th scope="row">
                            <Link to={`/sectors/${name.toLowerCase()}`}>{name}</Link>
                          </th>
                          <td>{scored ? r.risk_score.toFixed(1) : '–'}</td>
                          <td>{r?.cve_count ?? 0}</td>
                          <td>
                            {scored
                              ? r.severity.charAt(0) + r.severity.slice(1).toLowerCase()
                              : 'No recent CVEs'}
                          </td>
                        </tr>
                      );
                    })}
                    <tr>
                      <th scope="row">Unclassified</th>
                      <td>–</td>
                      <td>{s?.unclassified ?? 0}</td>
                      <td>Not scored</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>

            {/* ─── Last 7 days ─────────────────────────────────── */}
            <div>
              <h2 className="section-title" style={{ marginBottom: 12 }}>
                Published in the last 7 days
              </h2>
              <WeekBars trend={s?.trend ?? []} />
            </div>
          </div>
        </section>
      )}
    </>
  );
}

/**
 * The banner is the first thing on the page and it is orange only when there is
 * something in KEV. With nothing exploited it still appears, in grey, because
 * "none known" is the answer people came for — hiding the row would leave the
 * question open.
 */
function KevBanner({ count }) {
  const none = count === 0;
  return (
    <div
      style={{
        display: 'flex',
        flexWrap: 'wrap',
        alignItems: 'center',
        gap: '12px 24px',
        background: none ? 'var(--picked)' : 'var(--kev)',
        padding: '18px 24px',
      }}
    >
      <strong style={{ fontSize: 46, lineHeight: 1, letterSpacing: '-0.03em' }}>
        {count}
      </strong>
      <span style={{ fontSize: 20, flex: '1 1 300px' }}>
        {none
          ? 'None of these are known to be used in attacks.'
          : `${count === 1 ? 'vulnerability on this list is' : 'vulnerabilities on this list are'} being used in real attacks. Patch these first.`}
      </span>
      {!none && (
        <Link to="/cves?show=attacks" className="link-action" style={{ fontWeight: 650 }}>
          See them
        </Link>
      )}
    </div>
  );
}

/** One bar per day. A day with nothing published is a hairline, not a gap. */
function WeekBars({ trend }) {
  const peak = Math.max(1, ...trend.map(d => d.count));
  return (
    <div
      style={{
        display: 'grid',
        gridTemplateColumns: `repeat(${Math.max(1, trend.length)}, minmax(0, 1fr))`,
        gap: 12,
      }}
    >
      {trend.map(day => (
        <div
          key={day.date}
          style={{
            display: 'flex',
            flexDirection: 'column',
            justifyContent: 'flex-end',
            alignItems: 'center',
            gap: 6,
            height: 220,
          }}
        >
          <strong>{day.count}</strong>
          <div
            style={{
              width: '100%',
              height: day.count === 0 ? 1 : Math.round((day.count / peak) * 180),
              background: '#000',
            }}
          />
          <span style={{ color: 'var(--mute)', fontSize: 14 }}>
            {dayMonth(day.date)}
          </span>
        </div>
      ))}
    </div>
  );
}
