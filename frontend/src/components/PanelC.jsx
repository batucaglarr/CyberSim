function sevColor(score) {
  if (score >= 9) return '#cc4444';
  if (score >= 7) return '#ff8800';
  if (score >= 4) return '#ccaa00';
  return '#00cc66';
}

function sevLabel(score) {
  if (score >= 9) return 'CRIT';
  if (score >= 7) return 'HIGH';
  if (score >= 4) return 'MED';
  return 'LOW';
}

export default function PanelC({ cves, loading }) {
  if (loading) return (
    <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <div className="panel-title">CVE Notifications</div>
      {[1,2,3,4,5,6,7,8].map(i => (
        <div key={i} className="skeleton" style={{ height: 32, marginBottom: 2 }} />
      ))}
    </div>
  );

  const sorted = [...(cves ?? [])].sort((a, b) => b.cvss - a.cvss).slice(0, 15);

  return (
    <div className="panel" style={{ display: 'flex', flexDirection: 'column' }}>
      <div className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
        CVE Notifications
        <span style={{ display: 'flex', alignItems: 'center', gap: 3, marginLeft: 4 }}>
          <span className="blink" style={{
            width: 6, height: 6, borderRadius: '50%',
            background: '#00cc66', display: 'inline-block',
          }} />
          <span style={{ color: '#00cc66', fontSize: 8, fontWeight: 700, letterSpacing: '0.1em' }}>LIVE</span>
        </span>
      </div>
      <div className="notif-list">
        {sorted.length === 0 && (
          <div style={{ color: '#444', fontSize: 10, padding: '8px 0' }}>No CVEs loaded</div>
        )}
        {sorted.map(c => (
          <div key={c.id} className="notif-item" style={{ borderLeft: `2px solid ${sevColor(c.cvss)}` }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span className="notif-id">{c.id}</span>
              <span style={{
                color: sevColor(c.cvss),
                fontSize: 9,
                fontWeight: 700,
                letterSpacing: '0.08em',
                background: `${sevColor(c.cvss)}1a`,
                padding: '1px 4px',
              }}>
                {sevLabel(c.cvss)} {c.cvss.toFixed(1)}
              </span>
            </div>
            <span className="notif-desc">{c.description || 'No description available'}</span>
            <span style={{ color: '#444', fontSize: 9 }}>{c.sector} · {c.published?.slice(0, 10)}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
