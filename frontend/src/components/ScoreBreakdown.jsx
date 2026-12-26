import { part as fmtPart } from '../lib/format';

/* The three parts of a risk score, in the order they are stacked in the bar.
 * The API guarantees they add up to the total, so the bar's filled width is
 * the score out of 10 and the hatched remainder is what it is not. */
const PARTS = [
  { key: 'cvss', colour: 'var(--part-1)', long: 'CVSS severity, half of the score', short: 'CVSS severity' },
  { key: 'weight', colour: 'var(--part-2)', long: 'How critical the sector is', short: 'How critical the sector is' },
  { key: 'frequency', colour: 'var(--part-3)', long: 'How often it is hit', short: 'How often it is hit' },
];

/** The stacked bar alone. */
export function ScoreBar({ parts, height = 92 }) {
  return (
    <>
      <div className="bar" style={{ height }}>
        {PARTS.map(p => (
          <span
            key={p.key}
            style={{ width: `${(parts[p.key] ?? 0) * 10}%`, background: p.colour }}
          />
        ))}
      </div>
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          color: 'var(--mute)',
          fontSize: 14,
          margin: '6px 0 0',
        }}
      >
        <span>0</span>
        <span>10</span>
      </div>
    </>
  );
}

/**
 * Why a sector scores what it does.
 *
 * A sector with no CVEs has no score at all, so it gets a sentence instead of
 * a bar — showing a 0 would be a measurement nobody took.
 */
export default function ScoreBreakdown({
  sector,
  risk,
  layout = 'columns',
  hideTitle = false,
}) {
  const hasScore = risk && risk.risk_score !== null && risk.risk_score !== undefined;
  const name = (sector || '').toLowerCase();

  if (!hasScore) {
    return (
      <>
        {!hideTitle && (
          <h2 className="section-title" style={{ marginBottom: 20 }}>
            Why {name} has no score
          </h2>
        )}
        <p className="lede" style={{ margin: 0, maxWidth: '30em' }}>
          No CVE matched this sector in the last 90 days. A score appears as soon
          as one does.
        </p>
      </>
    );
  }

  const parts = risk.parts || {};

  return (
    <>
      {!hideTitle && (
        <h2 className="section-title" style={{ marginBottom: 6 }}>
          Why {name} scores {risk.risk_score.toFixed(1)}
        </h2>
      )}
      {!hideTitle && (
        /* The score is a reading of recent vulnerabilities only. Documented
           attacks are shown separately and never feed into it. */
        <p style={{ margin: '0 0 18px', color: 'var(--mute)' }}>
          Based on recent vulnerabilities
        </p>
      )}
      <ScoreBar parts={parts} height={layout === 'columns' ? 92 : 48} />

      {layout === 'columns' ? (
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(120px, 1fr))',
            gap: 20,
            marginTop: 22,
          }}
        >
          {PARTS.map(p => (
            <div key={p.key}>
              <span className="swatch" style={{ background: p.colour, marginBottom: 8 }} />
              <div className="figure">{fmtPart(parts[p.key])}</div>
              <div style={{ marginTop: 6 }}>{p.long}</div>
            </div>
          ))}
        </div>
      ) : (
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: '16px 1fr auto',
            gap: '10px 12px',
            alignItems: 'center',
            marginTop: 16,
          }}
        >
          {PARTS.map(p => (
            <PartRow key={p.key} colour={p.colour} label={p.short} value={parts[p.key]} />
          ))}
        </div>
      )}
    </>
  );
}

function PartRow({ colour, label, value }) {
  return (
    <>
      <span style={{ height: 16, background: colour }} />
      <span>{label}</span>
      <strong>{fmtPart(value)}</strong>
    </>
  );
}
