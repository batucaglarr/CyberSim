import { useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import CveTable from '../components/CveTable';
import Pager from '../components/Pager';
import ScoreBreakdown from '../components/ScoreBreakdown';
import SectorStrip from '../components/SectorStrip';
import { Loading } from '../components/Chrome';
import { useEndpoint } from '../useApi';
import { qs } from '../api';
import { SECTORS, dayMonth, sectorNames } from '../lib/format';

const PAGE_SIZE = 10;

/**
 * One sector in full: its 90-day strip, every CVE in it, why it scores what it
 * does, and the groups publicly reported to target it.
 *
 * The sector is a path segment, so /sectors/telecom is a real address you can
 * send to someone.
 */
export default function Sector() {
  const { sector: slug } = useParams();
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const page = Math.max(1, Number(params.get('page') || 1));
  const [selectedId, setSelectedId] = useState(null);

  const sector = SECTORS.find(s => s.toLowerCase() === (slug || '').toLowerCase());

  const risk = useEndpoint('/api/risk-scores');
  const actors = useEndpoint(`/api/threat-actors?sector=${encodeURIComponent(sector)}`);
  const attacks = useEndpoint(`/api/known-attacks?sector=${encodeURIComponent(sector)}`);
  const timeline = useEndpoint('/api/timeline?days=90');
  const list = useEndpoint(
    sector
      ? `/api/cves${qs({ sector, sort: 'priority', page, page_size: PAGE_SIZE })}`
      : '/api/cves?page_size=1'
  );

  if (!sector) {
    return (
      <section style={{ padding: '40px var(--pad-x)' }}>
        <h1 className="display">No such sector</h1>
        <p className="lede">
          CyberSim tracks {SECTORS.join(', ')}.{' '}
          <Link className="text-link" to="/sectors/energy">Go to energy</Link>
        </p>
      </section>
    );
  }

  // The strip has to ask the same question the list below it asks, which is
  // membership, not the stored column. Filtering on i.sector left this strip
  // empty for a sector whose CVEs all come from CISA advisories.
  const strip = (timeline.data?.items ?? []).filter(i =>
    sectorNames(i).includes(sector)
  );
  const kevCount = strip.filter(i => i.kev).length;
  const riskFor = risk.data?.[sector];
  const groups = (actors.data ?? []).filter(a => (a.sectors || []).includes(sector));
  const rows = list.data?.items ?? [];
  const total = list.data?.total ?? 0;

  return (
    <>
      <section className="on-black" style={{ padding: '30px var(--pad-x) 26px' }}>
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))',
            gap: '8px 40px',
          }}
        >
          {SECTORS.map(name => {
            const r = risk.data?.[name];
            return (
              <button
                key={name}
                type="button"
                className="unit"
                style={{ display: 'block' }}
                aria-pressed={name === sector}
                onClick={() => navigate(`/sectors/${name.toLowerCase()}`)}
              >
                <span
                  style={{
                    display: 'block',
                    fontSize: 'inherit',
                    lineHeight: 1.1,
                    fontWeight: 600,
                    letterSpacing: '-0.03em',
                  }}
                >
                  {name}
                </span>
                <span style={{ display: 'block', fontSize: 18 }}>
                  {r && r.risk_score !== null
                    ? `${r.risk_score.toFixed(1)} from ${r.cve_count} CVEs`
                    : 'No recent CVEs'}
                </span>
              </button>
            );
          })}
        </div>

        <div style={{ marginTop: 22 }}>
          <SectorStrip
            items={strip}
            from={timeline.data?.from}
            to={timeline.data?.to}
            width={1360}
            height={120}
            pixelHeight={120}
            baselineStroke="var(--rule-dark-2)"
            label={`Vulnerabilities in ${sector.toLowerCase()} over 90 days`}
          />
        </div>

        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            color: 'var(--mute-dark)',
            fontSize: 14,
            paddingTop: 6,
            flexWrap: 'wrap',
            gap: 8,
          }}
        >
          <span>{dayMonth(timeline.data?.from)}</span>
          <span style={{ color: '#fff' }}>
            <span
              style={{
                display: 'inline-block',
                width: 7,
                height: 13,
                background: 'var(--kev)',
                marginRight: 8,
              }}
            />
            {kevCount === 0
              ? 'None of these are known to be used in attacks'
              : `${kevCount} used in attacks`}
          </span>
          <span>{dayMonth(timeline.data?.to)}</span>
        </div>
      </section>

      <section
        style={{
          padding: '28px var(--pad-x) 40px',
          display: 'flex',
          flexWrap: 'wrap',
          gap: '36px 64px',
          alignItems: 'flex-start',
        }}
      >
        <div style={{ flex: '999 1 640px', minWidth: 0 }}>
          <h1 className="section-title" style={{ marginBottom: 8 }}>
            All vulnerabilities in {sector.toLowerCase()}
          </h1>
          {!list.data ? (
            <Loading what="vulnerabilities" failed={list.offline} />
          ) : (
            <>
              <CveTable
                rows={rows}
                columns={['cvss', 'id', 'weakness', 'epss', 'published']}
                selectedId={selectedId}
                onPick={row => setSelectedId(row.id)}
                emptyMessage="No CVE matched this sector."
              />
              {total > 0 && (
                <Pager
                  page={page}
                  pageSize={PAGE_SIZE}
                  total={total}
                  onPage={p => {
                    const next = new URLSearchParams(params);
                    if (p === 1) next.delete('page');
                    else next.set('page', String(p));
                    setParams(next);
                  }}
                />
              )}
            </>
          )}
        </div>

        <div
          style={{
            flex: '1 1 340px',
            minWidth: 0,
            display: 'flex',
            flexDirection: 'column',
            gap: 32,
          }}
        >
          <div>
            {!risk.data ? (
              <Loading what="the score" failed={risk.offline} />
            ) : (
              <ScoreBreakdownCompact sector={sector} risk={riskFor} />
            )}
          </div>

          <div>
            <h2 className="section-title" style={{ marginBottom: 6 }}>
              Groups known to target it
            </h2>
            {groups.length ? (
              groups.map(g => (
                <div
                  key={g.name}
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    borderTop: '1px solid var(--rule)',
                    padding: '11px 0',
                    gap: 16,
                  }}
                >
                  <span style={{ fontWeight: 600 }}>
                    {g.source ? (
                      <a className="text-link" href={g.source.url}
                         rel="noreferrer noopener">{g.name}</a>
                    ) : g.name}
                  </span>
                  <span style={{ color: 'var(--mute)' }}>{g.country}</span>
                </div>
              ))
            ) : (
              <p style={{ margin: 0 }}>
                No group in our reference data is reported to target this sector.
              </p>
            )}
          </div>

          <KnownAttacks data={attacks.data} failed={attacks.offline} />

          <Link className="text-link" to="/techniques">
            See attack techniques
          </Link>
        </div>
      </section>
    </>
  );
}

/**
 * Attacks on this sector that an official source has documented.
 *
 * This is history, and it is deliberately kept away from the score: the score
 * reads recent vulnerabilities, and nothing here feeds into it. Every entry
 * carries the advisory it came from so a reader can check it.
 */
function KnownAttacks({ data, failed }) {
  const items = data?.attacks ?? [];
  return (
    <div>
      <h2 className="section-title" style={{ marginBottom: 6 }}>
        Known attacks
      </h2>
      <p style={{ margin: '0 0 4px', color: 'var(--mute)' }}>
        Documented incidents. Not part of the score.
      </p>
      {!data ? (
        <p style={{ margin: '11px 0 0' }}>
          {failed ? 'Could not load known attacks.' : 'Loading known attacks…'}
        </p>
      ) : items.length === 0 ? (
        <p style={{ margin: '11px 0 0' }}>
          No officially documented attack on this sector is on record here.
        </p>
      ) : (
        items.map(a => (
          <div
            key={`${a.date}-${a.group}`}
            style={{ borderTop: '1px solid var(--rule)', padding: '11px 0' }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', gap: 16 }}>
              <span style={{ fontWeight: 600 }}>{a.group}</span>
              <span style={{ color: 'var(--mute)' }}>{a.date}</span>
            </div>
            <p style={{ margin: '4px 0 0' }}>{a.what}</p>
            <div style={{ marginTop: 4, display: 'flex', gap: 16, flexWrap: 'wrap' }}>
              {a.cve && (
                <a className="text-link"
                   href={`https://nvd.nist.gov/vuln/detail/${a.cve}`}
                   rel="noreferrer noopener">{a.cve}</a>
              )}
              <a className="text-link" href={a.source.url} rel="noreferrer noopener">
                {a.source.label}
              </a>
            </div>
          </div>
        ))
      )}
    </div>
  );
}


/** Same breakdown, laid out as rows to fit the narrower column. The heading
 *  here asks how rather than why, so ScoreBreakdown's own title is suppressed
 *  instead of both appearing. */
function ScoreBreakdownCompact({ sector, risk }) {
  return (
    <>
      <h2 className="section-title" style={{ marginBottom: 14 }}>
        How the score adds up
      </h2>
      <ScoreBreakdown sector={sector} risk={risk} layout="rows" hideTitle />
    </>
  );
}
