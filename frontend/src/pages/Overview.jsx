import { useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import CveTable from '../components/CveTable';
import DotMap from '../components/DotMap';
import ScoreBreakdown from '../components/ScoreBreakdown';
import SectorStrip, { StripAxis } from '../components/SectorStrip';
import { monthMarks } from '../lib/strip';
import { Loading } from '../components/Chrome';
import { useEndpoint } from '../useApi';
import { SECTORS, plural, score as fmtScore, sectorNames } from '../lib/format';

const LANES = [...SECTORS, 'Unclassified'];

/**
 * The overview answers four questions, in this order: what changed since
 * yesterday, where the risk sits, what the record looks like over 90 days, and
 * what to deal with first.
 *
 * Choosing a sector moves the map, the strips, the breakdown and the table
 * together, because they are four views of one answer. The choice is in the
 * URL (?sector=), so the back button steps through it.
 */
export default function Overview() {
  const [params, setParams] = useSearchParams();
  const selected = normalise(params.get('sector'));
  const [pickedCve, setPickedCve] = useState(null);

  const changes = useEndpoint('/api/changes?hours=24');
  const risk = useEndpoint('/api/risk-scores');
  const timeline = useEndpoint('/api/timeline?days=90');
  const actors = useEndpoint('/api/threat-actors');
  const top = useEndpoint(
    `/api/cves?sector=${selected}&sort=priority&page_size=4`
  );

  const pick = sector => {
    setPickedCve(null);
    const next = new URLSearchParams(params);
    next.set('sector', sector.toLowerCase());
    setParams(next, { replace: false });
  };

  const items = useMemo(() => timeline.data?.items ?? [], [timeline.data]);

  /* A CVE is drawn on every strip it belongs to. Grouping on the single
   * stored column put the ones only a CISA advisory classifies nowhere, which
   * left the Water strip empty beside a Water list with rows in it. */
  const byLane = useMemo(() => {
    const groups = Object.fromEntries(LANES.map(l => [l, []]));
    for (const item of items) {
      const names = sectorNames(item);
      if (!names.length) groups.Unclassified.push(item);
      for (const name of names) groups[name]?.push(item);
    }
    return groups;
  }, [items]);

  /* Worst first, so the eye lands on the sector that needs attention rather
   * than on whichever one happens to be alphabetically lucky. A sector with no
   * CVEs has no score to rank and sorts last, never as a zero. Ties keep the
   * fixed order, so the list does not reshuffle on a refresh. */
  const orderedSectors = useMemo(() => {
    const scoreOf = name => risk.data?.[name]?.risk_score ?? null;
    return [...SECTORS].sort((a, b) => {
      const x = scoreOf(a);
      const y = scoreOf(b);
      if (x === null && y === null) return SECTORS.indexOf(a) - SECTORS.indexOf(b);
      if (x === null) return 1;
      if (y === null) return -1;
      if (y !== x) return y - x;
      return SECTORS.indexOf(a) - SECTORS.indexOf(b);
    });
  }, [risk.data]);

  const lanes = useMemo(() => [...orderedSectors, 'Unclassified'], [orderedSectors]);

  const sectorActors = (actors.data ?? []).filter(a =>
    (a.sectors || []).includes(selected)
  );
  const riskFor = risk.data?.[selected];
  const counts = top.data?.counts;

  return (
    <>
      {/* ─── What changed, and where the risk sits ─────────────── */}
      <section
        className="on-black"
        style={{
          padding: '22px var(--pad-x) 28px',
          display: 'flex',
          flexWrap: 'wrap',
          gap: '24px 40px',
        }}
      >
        <p
          style={{
            margin: 0,
            flex: '1 0 100%',
            fontSize: 18,
            display: 'flex',
            flexWrap: 'wrap',
            gap: '2px 20px',
            alignItems: 'baseline',
          }}
        >
          <LastDay changes={changes.data} loading={changes.loading} />
          <Link to="/cves?show=new" className="link-action" style={{ color: '#fff' }}>
            See what is new
          </Link>
        </p>

        <div
          style={{
            flex: '1 1 300px',
            minWidth: 0,
            display: 'flex',
            flexDirection: 'column',
            justifyContent: 'space-between',
            gap: 28,
          }}
        >
          <div className="unit-list">
            {orderedSectors.map(name => (
              <button
                key={name}
                type="button"
                className="unit"
                aria-pressed={name === selected}
                onClick={() => pick(name)}
              >
                <span>{name}</span>
                {/* "No recent CVEs" is a sentence, not a figure: at 46px it
                    wraps over three lines and breaks the row. It drops to body
                    size here and stays on one line. */}
                {risk.data?.[name]?.risk_score == null ? (
                  <span style={{ fontSize: 16, whiteSpace: 'nowrap', alignSelf: 'center' }}>
                    No recent CVEs
                  </span>
                ) : (
                  <span>{fmtScore(risk.data[name].risk_score)}</span>
                )}
              </button>
            ))}
          </div>
          <p style={{ margin: 0, color: 'var(--mute-dark)', maxWidth: '30em' }}>
            <Blurb sector={selected} risk={riskFor} loading={risk.loading} />
          </p>
        </div>

        <div style={{ flex: '999 1 600px', minWidth: 0 }}>
          <DotMap actors={sectorActors} sector={selected} />
        </div>
      </section>

      {/* ─── The 90-day record, one strip per sector ───────────── */}
      <section
        className="on-black"
        style={{ marginTop: -1, padding: '12px var(--pad-x) 30px' }}
      >
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            justifyContent: 'space-between',
            alignItems: 'baseline',
            gap: '6px 32px',
            marginBottom: 14,
          }}
        >
          <h2 className="section-title">Every vulnerability from the last 90 days</h2>
          <SeverityKey items={items} />
        </div>

        {!timeline.data ? (
          <Loading what="the 90-day record" failed={timeline.offline} />
        ) : (
          <div className="scroll-x">
            <div style={{ minWidth: 760 }}>
              {lanes.map(lane => (
                <div className="lane" key={lane}>
                  <div
                    className={
                      lane === selected ? 'lane-name lane-name--on' : 'lane-name'
                    }
                  >
                    <div style={{ fontWeight: 600 }}>{lane}</div>
                    <div className="small">{laneNote(lane, byLane[lane], risk.data)}</div>
                  </div>
                  <SectorStrip
                    items={byLane[lane] ?? []}
                    from={timeline.data?.from}
                    to={timeline.data?.to}
                    pins
                    opacity={lane === selected ? 1 : 0.7}
                    onPick={item => {
                      setPickedCve(item.id);
                      if (lane !== selected && lane !== 'Unclassified') pick(lane);
                    }}
                    label={`${lane}: ${plural(
                      (byLane[lane] ?? []).length, 'vulnerability', 'vulnerabilities'
                    )} over 90 days`}
                  />
                </div>
              ))}
              <StripAxis
                from={timeline.data?.from}
                to={timeline.data?.to}
                marks={monthMarks(timeline.data?.from, timeline.data?.to)}
              />
            </div>
          </div>
        )}
      </section>

      {/* ─── Why the score, and what to deal with first ────────── */}
      <section
        style={{
          padding: '34px var(--pad-x) 40px',
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 480px), 1fr))',
          gap: '36px 64px',
        }}
      >
        <div>
          {!risk.data ? (
            <Loading what="the score" failed={risk.offline} />
          ) : (
            <ScoreBreakdown sector={selected} risk={riskFor} />
          )}
        </div>

        <div style={{ minWidth: 0 }}>
          <div
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              justifyContent: 'space-between',
              alignItems: 'baseline',
              gap: '4px 20px',
              marginBottom: 12,
            }}
          >
            <h2 className="section-title">
              Deal with these first in {selected.toLowerCase()}
            </h2>
            <Link to="/cves" className="link-action">
              See all {counts?.sector?.All ?? ''}
            </Link>
          </div>

          <CveTable
            rows={top.data?.items ?? []}
            columns={['cvss', 'id', 'weakness', 'epss']}
            ruled
            minWidth={460}
            selectedId={pickedCve}
            emptyMessage="Nothing to deal with here right now."
          />

          <p style={{ margin: '18px 0 0', color: 'var(--mute)', fontSize: 14 }}>
            Orange means attackers already use it, according to CISA. Exploit
            chance is the EPSS estimate for the next 30 days.
          </p>
        </div>
      </section>
    </>
  );
}

function normalise(value) {
  const match = SECTORS.find(s => s.toLowerCase() === (value || '').toLowerCase());
  return match || 'Energy';
}

/** The headline sentence. Every number in it comes from /api/changes. */
function LastDay({ changes, loading }) {
  if (!changes) return <span>{loading ? 'Loading the last 24 hours…' : 'The last 24 hours are unavailable.'}</span>;
  if (!changes) return <span><strong>Last 24 hours:</strong> not available.</span>;

  const { new_cves: fresh, new_critical: critical, sector_changes: moves } = changes;
  const counted =
    fresh === 0
      ? 'nothing new was published'
      : `${plural(fresh, 'new vulnerability', 'new vulnerabilities')}, ${critical} of them critical`;

  const movement = moves?.length
    ? ` ${moves
        .map(m =>
          m.from === null || m.to === null
            ? `${m.sector} now scores ${fmtScore(m.to)}.`
            : `${m.sector} ${m.change > 0 ? 'rose' : 'fell'} from ${m.from.toFixed(1)} to ${m.to.toFixed(1)}.`
        )
        .join(' ')}`
    : changes.detail
      ? ` ${changes.detail}`
      : ' No sector score moved.';

  return (
    <span>
      <strong>Last 24 hours:</strong> {counted}.{movement}
    </span>
  );
}

function Blurb({ sector, risk, loading }) {
  if (!risk) return loading ? 'Loading…' : 'Unavailable.';
  const count = risk?.cve_count ?? 0;
  if (!count) {
    return `Nothing published in the last 90 days matched ${sector.toLowerCase()} systems.`;
  }
  return `${count} vulnerabilities published in the last 90 days affect ${sector.toLowerCase()} systems.`;
}

/** The severity key, counted from the same rows the strips draw. */
function SeverityKey({ items }) {
  const kev = items.filter(i => i.kev).length;
  const count = key => items.filter(i => i.severity === key).length;

  return (
    <div className="key">
      {/* The row is shown even at zero: "none known" is the reassuring case
          and hiding it would leave the question unanswered. */}
      <span style={{ color: '#fff', fontWeight: 600 }}>
        <span className="tick tick--kev" style={{ height: 18 }} />
        {kev === 0
          ? 'None of these are known to be used in attacks'
          : `${kev} used in attacks`}
      </span>
      <span>
        <span className="tick" style={{ height: 16, background: 'var(--crit-d)' }} />
        {count('CRITICAL')} critical
      </span>
      <span>
        <span className="tick" style={{ height: 13, background: 'var(--high-d)' }} />
        {count('HIGH')} high
      </span>
      <span>
        <span className="tick" style={{ height: 9, background: 'var(--med-d)' }} />
        {count('MEDIUM')} medium
      </span>
      <span>
        <span className="tick" style={{ height: 5, background: 'var(--low-d)' }} />
        {count('LOW')} low
      </span>
    </div>
  );
}

function laneNote(lane, laneItems, risk) {
  const n = (laneItems ?? []).length;
  if (lane === 'Unclassified') {
    return `${n} CVEs, not scored`;
  }
  if (!n) return 'No recent CVEs';
  const sectorRisk = risk?.[lane];
  if (sectorRisk && sectorRisk.cve_count) return `${sectorRisk.cve_count} CVEs`;
  return `${n} CVEs`;
}
