import { cvss as fmtCvss } from '../lib/format';

/* One vertical tick per CVE, placed by publication date across the window and
 * drawn as tall as its CVSS. Severity is carried by brightness and by height,
 * not by hue. Unscored CVEs have no height to draw, so they are left out — a
 * zero-height tick would claim a severity of zero. */
const SEVERITY_BANDS = [
  { key: 'LOW', stroke: 'var(--low-d)', width: 2 },
  { key: 'MEDIUM', stroke: 'var(--med-d)', width: 2 },
  { key: 'HIGH', stroke: 'var(--high-d)', width: 2 },
  { key: 'CRITICAL', stroke: 'var(--crit-d)', width: 3 },
];

/** Where a CVE sits across the window, 0 to 1. */
function position(item, from, to) {
  const t = new Date(item.published_at).getTime();
  if (Number.isNaN(t) || to <= from) return null;
  return Math.min(1, Math.max(0, (t - from) / (to - from)));
}

/**
 * A 90-day strip of one sector's vulnerabilities.
 *
 * `pins` draws the known-exploited CVEs as buttons on top of the strip so they
 * can be picked; without it they are drawn as a thick orange tick, which is
 * what the sector page wants.
 */
export default function SectorStrip({
  items,
  from,
  to,
  width = 1158,
  height = 110,
  pixelHeight = 80,
  baselineStroke = 'var(--rule-dark)',
  pins = false,
  onPick,
  opacity = 1,
  label,
}) {
  const start = new Date(from).getTime();
  const end = new Date(to).getTime();
  const baseline = height - 1;
  // Tallest CVSS (10.0) reaches the top of the box with a little headroom.
  const unit = (baseline - 4) / 10;

  const plotted = items
    .map(item => ({ item, at: position(item, start, end) }))
    .filter(p => p.at !== null && p.item.cvss !== null && p.item.cvss !== undefined);

  const pathFor = key =>
    plotted
      .filter(p => p.item.severity === key && !(pins && p.item.kev))
      .map(p =>
        `M${Math.round(p.at * width)} ${baseline}V${Math.round(baseline - p.item.cvss * unit)}`
      )
      .join('');

  const kevPath = plotted
    .filter(p => p.item.kev)
    .map(p =>
      `M${Math.round(p.at * width)} ${baseline}V${Math.round(baseline - p.item.cvss * unit)}`
    )
    .join('');

  return (
    <div className="lane-plot" style={{ height: pixelHeight }}>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        preserveAspectRatio="none"
        style={{ width: '100%', height: '100%', display: 'block' }}
        opacity={opacity}
        {...(label ? { role: 'img', 'aria-label': label } : { 'aria-hidden': 'true' })}
      >
        {SEVERITY_BANDS.map(band => (
          <path
            key={band.key}
            d={pathFor(band.key)}
            stroke={band.stroke}
            strokeWidth={band.width}
            fill="none"
          />
        ))}
        {!pins && kevPath && (
          <path d={kevPath} stroke="var(--kev)" strokeWidth="7" fill="none" />
        )}
        <path d={`M0 ${baseline + 0.5}H${width}`} stroke={baselineStroke} fill="none" />
      </svg>

      {pins &&
        plotted
          .filter(p => p.item.kev)
          .map(p => (
            <button
              key={p.item.id}
              type="button"
              className="pin"
              style={{ left: `${(p.at * 100).toFixed(2)}%` }}
              onClick={() => onPick?.(p.item)}
              aria-label={`${p.item.id}, CVSS ${fmtCvss(p.item.cvss)}, used in attacks`}
            >
              <span style={{ height: `${Math.min(100, p.item.cvss * 9.6)}%` }} />
            </button>
          ))}
    </div>
  );
}

/** The date scale under a strip. */
export function StripAxis({ from, to, marks = [], columns = true }) {
  const start = new Date(from);
  const end = new Date(to);
  const fmt = d =>
    d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' });
  return (
    <div
      className={columns ? 'lane' : undefined}
      style={{ color: 'var(--mute-dark)', fontSize: 14 }}
    >
      {columns && <span />}
      <div style={{ position: 'relative', height: 28 }}>
        <span style={{ position: 'absolute', left: 0, top: 8 }}>{fmt(start)}</span>
        {marks.map(m => (
          <span
            key={m.label}
            style={{ position: 'absolute', left: `${m.at}%`, top: 8 }}
          >
            {m.label}
          </span>
        ))}
        <span style={{ position: 'absolute', right: 0, top: 8 }}>{fmt(end)}</span>
      </div>
    </div>
  );
}
