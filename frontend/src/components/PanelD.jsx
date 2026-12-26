const SECTOR_COLORS = { Energy: '#ff8800', Water: '#00aacc', Finance: '#cc4444', Telecom: '#ccaa00' };
const SECTOR_ICONS  = { Energy: '⚡', Water: '💧', Finance: '💰', Telecom: '📡' };

export default function PanelD({ risk, mitre, loading }) {
  if (loading) return (
    <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <div className="panel-title">Sectors &amp; MITRE</div>
      {[1,2,3,4,5].map(i => (
        <div key={i} className="skeleton" style={{ height: 18, marginBottom: 4 }} />
      ))}
    </div>
  );

  const riskData = risk ?? {};
  // Zero-data sectors (null risk_score) are excluded from the scale.
  const maxScore = Math.max(...Object.values(riskData).map(r => r?.risk_score ?? 0), 1);

  const allMitre = Object.entries(mitre ?? {}).flatMap(([sector, items]) =>
    (items ?? []).slice(0, 3).map(t => ({ ...t, sector }))
  ).slice(0, 10);

  const totalMitreTechniques = Object.values(mitre ?? {}).reduce((s, items) => s + (items?.length ?? 0), 0);

  return (
    <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <div className="panel-title">Sectors &amp; MITRE ATT&amp;CK</div>

      <div className="big-num" style={{ fontSize: 28 }}>4</div>
      <div style={{ color: '#666', fontSize: 10, marginBottom: 6 }}>sectors monitored</div>

      {/* Sector risk index */}
      <div style={{ fontSize: 9, color: '#444', letterSpacing: '0.1em', marginBottom: 2 }}>RISK INDEX</div>
      {Object.entries(riskData).map(([sector, d]) => {
        const noData = d?.risk_score == null;
        const score = d?.risk_score ?? 0;
        const col = SECTOR_COLORS[sector] || '#666';
        return (
          <div key={sector} className="sector-row">
            <div className="sector-label">
              {SECTOR_ICONS[sector] && (
                <span style={{ marginRight: 4 }}>{SECTOR_ICONS[sector]}</span>
              )}
              {sector}
            </div>
            <div className="sector-bar-wrap">
              <div className="sector-bar-fill" style={{
                width: noData ? '0%' : `${Math.round((score / maxScore) * 100)}%`,
                background: col,
              }} />
            </div>
            {noData ? (
              <div className="sector-count" style={{ color: '#555', fontSize: 9 }}>NO DATA</div>
            ) : (
              <div className="sector-count" style={{ color: col }}>{score.toFixed(1)}</div>
            )}
          </div>
        );
      })}

      {/* MITRE techniques */}
      <div style={{ fontSize: 9, color: '#444', letterSpacing: '0.1em', marginTop: 8, marginBottom: 2, display: 'flex', alignItems: 'center', gap: 6 }}>
        <span style={{ color: '#aaa', fontWeight: 700 }}>{totalMitreTechniques}</span>
        {' '}MITRE ATT&amp;CK / ICS
      </div>
      <div style={{ overflowY: 'auto', flex: 1 }}>
        {allMitre.length === 0 && (
          <div style={{ color: '#444', fontSize: 10 }}>No techniques mapped.</div>
        )}
        {allMitre.map((t, i) => (
          <div key={i} className="mitre-item" style={{ borderLeft: `2px solid ${SECTOR_COLORS[t.sector] || '#666'}` }}>
            <span className="mitre-id">{t.id || '—'}</span>
            <span className="mitre-name">{t.name}</span>
            <span style={{ color: SECTOR_COLORS[t.sector] || '#666', fontSize: 9, marginLeft: 'auto', flexShrink: 0 }}>
              {t.sector}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}
