import DonutSVG from './DonutSVG';

const SECTOR_COLORS = { Energy: '#ff8800', Water: '#00aacc', Finance: '#cc4444', Telecom: '#ccaa00' };

function sevColor(sev) {
  return { CRITICAL: '#cc4444', HIGH: '#ff8800', MEDIUM: '#ccaa00', LOW: '#00cc66' }[sev] || '#666';
}

export default function PanelA({ stats, loading }) {
  if (loading) return (
    <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <div className="panel-title">Critical CVE Alerts</div>
      {[1,2,3,4,5].map(i => (
        <div key={i} className="skeleton" style={{ height: 18, marginBottom: 4 }} />
      ))}
    </div>
  );

  const total = stats?.total ?? 0;
  const crit = stats?.critical ?? 0;
  const high = stats?.high ?? 0;
  const med = stats?.medium ?? 0;
  const low = stats?.low ?? 0;

  const sectors = stats?.sector_counts ?? {};
  const unscored = stats?.unscored ?? 0;
  const unclassified = stats?.unclassified ?? 0;

  const threatLevel =
    crit > 5 ? { label: 'CRITICAL', color: '#cc4444' } :
    crit > 0 ? { label: 'HIGH',     color: '#ff8800' } :
    high > 5 ? { label: 'ELEVATED', color: '#ccaa00' } :
               { label: 'NOMINAL',  color: '#00cc66' };

  const donutSegs = [
    { label: 'Critical', value: crit,  color: '#cc4444' },
    { label: 'High',     value: high,  color: '#ff8800' },
    { label: 'Medium',   value: med,   color: '#ccaa00' },
    { label: 'Low',      value: low,   color: '#00cc66' },
  ];

  return (
    <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <div className="panel-title">Critical CVE Alerts</div>

      <div className="big-num" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
        {total}
        {crit > 0 && (
          <span className="blink" style={{
            width: 8, height: 8, borderRadius: '50%',
            background: '#cc4444', display: 'inline-block', flexShrink: 0,
          }} />
        )}
      </div>
      <div style={{ color: '#666', fontSize: 10, marginBottom: 2 }}>CVEs in last 90 days</div>
      <div style={{
        fontSize: 9,
        fontWeight: 700,
        letterSpacing: '0.12em',
        color: threatLevel.color,
        marginBottom: 4,
      }}>
        THREAT LEVEL: {threatLevel.label}
      </div>

      {/* Donut */}
      <div className="donut-wrap">
        <DonutSVG segments={donutSegs} size={72} stroke={14} />
        <div className="donut-legend">
          {donutSegs.map(s => (
            <div key={s.label} className="donut-legend-item">
              <div className="donut-legend-dot" style={{ background: s.color }} />
              <span style={{ color: s.color }}>{s.label}</span>
              <span style={{ color: '#999', marginLeft: 'auto', paddingLeft: 8 }}>{s.value}</span>
            </div>
          ))}
        </div>
      </div>

      {/* Unscored — excluded from the severity breakdown above, shown honestly */}
      {unscored > 0 && (
        <div style={{ fontSize: 9, color: '#555', marginTop: -2 }}>
          {unscored} unscored (no CVSS from any source) — excluded from counts
        </div>
      )}

      {/* Sector breakdown */}
      <div style={{ borderTop: '1px solid #2a2a2a', paddingTop: 6, marginTop: 4 }}>
        <div style={{ fontSize: 9, color: '#444', marginBottom: 4, letterSpacing: '0.1em' }}>SECTORS</div>
        {Object.entries(sectors).map(([sector, count]) => (
          <div key={sector} className="sector-row">
            <div className="sector-label">{sector}</div>
            <div className="sector-bar-wrap">
              <div className="sector-bar-fill" style={{
                width: `${total ? Math.round((count / total) * 100) : 0}%`,
                background: SECTOR_COLORS[sector] || '#666',
              }} />
            </div>
            <div className="sector-count">{count}</div>
          </div>
        ))}
        {unclassified > 0 && (
          <div className="sector-row" style={{ opacity: 0.6 }}>
            <div className="sector-label" style={{ color: '#555' }}>Unclassified</div>
            <div className="sector-bar-wrap">
              <div className="sector-bar-fill" style={{
                width: `${total ? Math.round((unclassified / total) * 100) : 0}%`,
                background: '#444',
              }} />
            </div>
            <div className="sector-count">{unclassified}</div>
          </div>
        )}
      </div>
    </div>
  );
}
