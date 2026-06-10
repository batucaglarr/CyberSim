import { useState, useEffect } from 'react';
import DonutSVG from './DonutSVG';

export default function PanelF({ stats, loading }) {
  const total = stats?.total ?? 0;
  const crit  = stats?.critical ?? 0;
  const high  = stats?.high ?? 0;
  const med   = stats?.medium ?? 0;
  const low   = stats?.low ?? 0;
  const lastUpdated = stats?.last_updated ?? null;

  // Count-up animation for critical CVE number
  const [displayCrit, setDisplayCrit] = useState(0);
  useEffect(() => {
    if (crit === 0) { setDisplayCrit(0); return; }
    const steps = Math.ceil(800 / 50);
    const increment = crit / steps;
    let current = 0;
    const id = setInterval(() => {
      current += increment;
      if (current >= crit) {
        setDisplayCrit(crit);
        clearInterval(id);
      } else {
        setDisplayCrit(Math.round(current));
      }
    }, 50);
    return () => clearInterval(id);
  }, [crit]);

  const systemStatus =
    crit > 5 ? { text: 'SYSTEM: CRITICAL ALERT', color: '#cc4444' } :
    crit > 0 ? { text: 'SYSTEM: ELEVATED RISK',  color: '#ff8800' } :
               { text: 'SYSTEM: NOMINAL',         color: '#00cc66' };

  const sevSegs = [
    { label: 'Critical', value: crit, color: '#cc4444' },
    { label: 'High',     value: high, color: '#ff8800' },
    { label: 'Medium',   value: med,  color: '#ccaa00' },
    { label: 'Low',      value: low,  color: '#00cc66' },
  ];

  // Exploit probability — approximate from critical+high ratio
  const exploitRatio = total ? Math.round(((crit + high) / total) * 100) : 0;
  const exploitSegs = [
    { label: 'Likely',   value: exploitRatio,       color: '#cc4444' },
    { label: 'Unlikely', value: 100 - exploitRatio, color: '#2a2a2a' },
  ];

  const nvdOnline = total > 0;
  const updated = lastUpdated
    ? new Date(lastUpdated).toUTCString().slice(0, 25)
    : 'Never';

  if (loading) return (
    <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <div className="panel-title">Analysis</div>
      {[1,2,3].map(i => <div key={i} className="skeleton" style={{ flex: 1 }} />)}
    </div>
  );

  return (
    <div className="panel" style={{
      display: 'flex', flexDirection: 'column', gap: 1,
      background: '#111', padding: 0,
    }}>
      {/* Top: severity breakdown */}
      <div style={{ flex: 1, background: '#1c1c1c', padding: 8, display: 'flex', flexDirection: 'column' }}>
        <div className="panel-title">Severity Breakdown</div>
        <div style={{ color: '#fff', fontSize: 24, fontWeight: 700, lineHeight: 1, fontFamily: 'monospace' }}>{displayCrit}</div>
        <div style={{ color: '#666', fontSize: 9, marginBottom: 6 }}>CRITICAL CVEs</div>
        <div className="donut-wrap">
          <DonutSVG segments={sevSegs} size={56} stroke={12} />
          <div className="donut-legend">
            {sevSegs.map(s => (
              <div key={s.label} className="donut-legend-item">
                <div className="donut-legend-dot" style={{ background: s.color }} />
                <span style={{ color: s.color, fontSize: 9 }}>{s.label}</span>
                <span style={{ color: '#888', marginLeft: 'auto', paddingLeft: 6, fontSize: 9 }}>{s.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Middle: exploit probability */}
      <div style={{ flex: 1, background: '#1c1c1c', padding: 8, display: 'flex', flexDirection: 'column' }}>
        <div className="panel-title">Exploit Probability</div>
        <div className="donut-wrap">
          <DonutSVG segments={exploitSegs} size={56} stroke={12} />
          <div>
            <div style={{ fontSize: 24, fontWeight: 700, color: '#cc4444', lineHeight: 1 }}>
              {exploitRatio}%
            </div>
            <div style={{ fontSize: 9, color: '#666' }}>CRITICAL+HIGH</div>
            <div style={{ fontSize: 9, color: '#444', marginTop: 4 }}>
              {crit + high} of {total} CVEs
            </div>
          </div>
        </div>
      </div>

      {/* Bottom: data quality / status */}
      <div style={{ flex: 1, background: '#1c1c1c', padding: 8, display: 'flex', flexDirection: 'column' }}>
        <div className="panel-title">Data Sources</div>
        <div className="status-row">
          <div className="status-dot" style={{ background: nvdOnline ? '#00cc66' : '#cc4444' }} />
          <span>NVD API</span>
          <span style={{ marginLeft: 'auto', color: nvdOnline ? '#00cc66' : '#cc4444', fontSize: 9 }}>
            {nvdOnline ? 'ONLINE' : 'OFFLINE'}
          </span>
        </div>
        <div className="status-row">
          <div className="status-dot" style={{ background: '#00cc66' }} />
          <span>MITRE ATT&amp;CK</span>
          <span style={{ marginLeft: 'auto', color: '#00cc66', fontSize: 9 }}>ONLINE</span>
        </div>
        <div className="status-row">
          <div className="status-dot" style={{ background: '#ff8800' }} />
          <span>Cache TTL</span>
          <span style={{ marginLeft: 'auto', color: '#ff8800', fontSize: 9 }}>60 min</span>
        </div>
        <div style={{ marginTop: 6, fontSize: 9, color: '#444' }}>
          Last sync: <span style={{ color: '#666' }}>{updated}</span>
        </div>
        <div style={{ marginTop: 2, fontSize: 9, color: '#444' }}>
          Total indexed: <span style={{ color: '#aaa' }}>{total}</span>
        </div>
        <div style={{
          marginTop: 8,
          padding: '4px 6px',
          borderTop: `1px solid ${systemStatus.color}44`,
          fontSize: 9,
          fontWeight: 700,
          letterSpacing: '0.1em',
          color: systemStatus.color,
          textAlign: 'center',
        }}>
          {systemStatus.text}
        </div>
      </div>
    </div>
  );
}
