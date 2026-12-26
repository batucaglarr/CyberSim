import { useState, useMemo } from 'react';
import { useApiData } from '../ApiContext';
import DonutSVG from '../components/DonutSVG';

const SECTORS = ['Energy', 'Finance', 'Water', 'Telecom'];
const SECTOR_COLOR  = { Energy: '#ff8800', Finance: '#cc4444', Water: '#00aacc', Telecom: '#ccaa00' };
const SEV_COLOR     = { CRITICAL: '#cc4444', HIGH: '#ff8800', MEDIUM: '#ccaa00', LOW: '#00cc66' };

function riskLabel(score) {
  if (score >= 8) return 'CRITICAL';
  if (score >= 6) return 'HIGH';
  if (score >= 4) return 'MEDIUM';
  return 'LOW';
}

function StatCard({ label, value, sub, color }) {
  return (
    <div style={{
      background: '#141414', border: '1px solid #2a2a2a',
      padding: '10px 14px', flex: 1, minWidth: 100,
    }}>
      <div style={{ fontSize: 9, color: '#444', letterSpacing: '0.12em', textTransform: 'uppercase', marginBottom: 4 }}>{label}</div>
      <div style={{ fontSize: 28, fontWeight: 700, color: color || '#fff', lineHeight: 1 }}>{value}</div>
      {sub && <div style={{ fontSize: 9, color: '#555', marginTop: 3 }}>{sub}</div>}
    </div>
  );
}

export default function SectorsPage() {
  const { cves, risk, mitre } = useApiData();
  const [selected, setSelected] = useState('Energy');

  const riskData   = risk.data ?? {};
  const mitreData  = mitre.data ?? {};
  const allCves    = cves.data ?? [];

  const sectorCves = useMemo(
    () => allCves.filter(c => c.sector === selected).sort((a, b) => b.cvss - a.cvss),
    [allCves, selected]
  );

  const sectorRisk     = riskData[selected] ?? {};
  const sectorMitre    = mitreData[selected] ?? [];
  const noData         = sectorRisk.risk_score == null;   // zero-data sector
  const avgCvss        = sectorRisk.avg_cvss ?? 0;
  const riskScore      = sectorRisk.risk_score ?? 0;
  const col            = SECTOR_COLOR[selected];

  const sevBreakdown = useMemo(() => {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    sectorCves.forEach(c => { counts[c.severity] = (counts[c.severity] || 0) + 1; });
    return counts;
  }, [sectorCves]);

  // critical_count: prefer backend field, fall back to computed
  const criticalCount = sectorRisk.critical_count ?? sevBreakdown.CRITICAL;

  const donutSegs = [
    { label: 'Critical', value: sevBreakdown.CRITICAL, color: '#cc4444' },
    { label: 'High',     value: sevBreakdown.HIGH,     color: '#ff8800' },
    { label: 'Medium',   value: sevBreakdown.MEDIUM,   color: '#ccaa00' },
    { label: 'Low',      value: sevBreakdown.LOW,       color: '#00cc66' },
  ];

  // Top threat CVE (highest CVSS for the selected sector)
  const topCve = sectorCves[0] ?? null;

  function sevRowClass(severity) {
    if (severity === 'CRITICAL') return 'table-row sev-row-critical';
    if (severity === 'HIGH') return 'table-row sev-row-high';
    return 'table-row';
  }

  return (
    <div className="page">
      <div className="page-header">
        <h1 className="page-title">Sectors</h1>
        <span style={{ color: '#666', fontSize: 11 }}>Critical infrastructure threat analysis by sector</span>
      </div>

      {/* Sector tabs */}
      <div style={{ display: 'flex', gap: 1, marginBottom: 12, background: '#111' }}>
        {SECTORS.map(s => {
          const active = s === selected;
          const c = SECTOR_COLOR[s];
          const sRisk = riskData[s];
          return (
            <button
              key={s}
              onClick={() => setSelected(s)}
              style={{
                flex: 1, padding: '10px 0', cursor: 'pointer', border: 'none',
                background: active ? '#1c1c1c' : '#141414',
                borderTop: `2px solid ${active ? c : 'transparent'}`,
                color: active ? c : '#555',
                display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 2,
              }}
            >
              <span style={{ fontWeight: 700, fontSize: 12, letterSpacing: '0.06em' }}>{s.toUpperCase()}</span>
              <span style={{ fontSize: 9, color: active ? '#888' : '#333' }}>
                Score {sRisk?.risk_score?.toFixed(1) ?? '—'} · {sRisk?.cve_count ?? 0} CVEs
              </span>
            </button>
          );
        })}
      </div>

      {(cves.loading || risk.loading) ? (
        <div className="page-loading">Loading sector data…</div>
      ) : (
        <>
          {/* Stat cards row */}
          <div style={{ display: 'flex', gap: 1, background: '#111', marginBottom: 1 }}>
            <StatCard label="Risk Score"  value={noData ? 'NO DATA' : riskScore.toFixed(1)} sub={noData ? 'no CVEs in window' : riskLabel(riskScore)} color={noData ? '#555' : col} />
            <StatCard label="CVEs Found"  value={sectorCves.length}    sub="last 90 days" />
            <StatCard label="Avg CVSS"    value={noData ? '—' : avgCvss.toFixed(1)}   sub="base score" color={noData ? '#555' : (avgCvss >= 7 ? '#cc4444' : '#ff8800')} />
            <StatCard label="Critical"    value={criticalCount}        sub="severity" color="#cc4444" />
            <StatCard label="MITRE TTPs"  value={sectorMitre.length}   sub="techniques mapped" color={col} />
          </div>

          {/* Two-column: CVE table + MITRE techniques */}
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 300px', gap: 1, background: '#111', marginTop: 1 }}>

            {/* CVE list */}
            <div style={{ background: '#1c1c1c', padding: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
                <span style={{ fontSize: 9, color: '#444', letterSpacing: '0.12em', textTransform: 'uppercase' }}>
                  {selected} CVEs — sorted by CVSS
                </span>
                <span style={{ marginLeft: 'auto' }}>
                  <DonutSVG segments={donutSegs} size={40} stroke={8} />
                </span>
              </div>

              {/* Top Threat CVE alert card */}
              {topCve ? (
                <div className="alert-card">
                  <div style={{ fontSize: 9, color: '#cc4444', fontWeight: 700, letterSpacing: '0.1em', textTransform: 'uppercase', marginBottom: 4 }}>
                    Top Threat CVE
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 }}>
                    <span style={{ color: '#00aacc', fontWeight: 700, fontFamily: 'monospace', fontSize: 11 }}>{topCve.id}</span>
                    <span style={{ color: SEV_COLOR[topCve.severity] || '#aaa', fontWeight: 700, fontSize: 13 }}>{topCve.cvss.toFixed(1)}</span>
                    <span className="sev-badge" style={{ background: `${SEV_COLOR[topCve.severity]}22`, color: SEV_COLOR[topCve.severity] || '#aaa' }}>
                      {topCve.severity}
                    </span>
                    <span style={{ color: '#555', fontFamily: 'monospace', fontSize: 10, marginLeft: 'auto' }}>
                      {topCve.published?.slice(0, 10)}
                    </span>
                  </div>
                  <div style={{ color: '#aaa', fontSize: 10, lineHeight: 1.6 }}>{topCve.description}</div>
                </div>
              ) : (
                <div className="alert-card" style={{ color: '#555', fontSize: 10 }}>
                  No CVEs for this sector.
                </div>
              )}

              <div className="table-wrap" style={{ maxHeight: 'calc(100vh - 400px)' }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th style={{ width: 150 }}>CVE ID</th>
                      <th style={{ width: 60 }}>CVSS</th>
                      <th style={{ width: 90 }}>Severity</th>
                      <th style={{ width: 100 }}>Published</th>
                      <th>Description</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sectorCves.length === 0 && (
                      <tr><td colSpan={5} style={{ textAlign: 'center', color: '#444', padding: 20 }}>
                        No CVEs found for {selected}.
                      </td></tr>
                    )}
                    {sectorCves.map(c => (
                      <tr key={c.id} className={sevRowClass(c.severity)}>
                        <td><span style={{ color: '#00aacc', fontWeight: 700, fontFamily: 'monospace', fontSize: 10 }}>{c.id}</span></td>
                        <td style={{ color: SEV_COLOR[c.severity], fontWeight: 700 }}>{c.cvss.toFixed(1)}</td>
                        <td>
                          <span className="sev-badge" style={{ background: `${SEV_COLOR[c.severity]}22`, color: SEV_COLOR[c.severity] }}>
                            {c.severity}
                          </span>
                        </td>
                        <td style={{ color: '#555', fontFamily: 'monospace', fontSize: 10 }}>{c.published?.slice(0, 10)}</td>
                        <td style={{ color: '#888' }}>
                          <div style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {c.description}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {/* MITRE techniques panel */}
            <div style={{ background: '#1c1c1c', padding: 10 }}>
              <div style={{
                fontSize: 9, color: '#444', letterSpacing: '0.12em',
                textTransform: 'uppercase', marginBottom: 8,
                borderBottom: `1px solid ${col}44`, paddingBottom: 6,
              }}>
                MITRE ATT&amp;CK / ICS Techniques
              </div>
              <div style={{ overflowY: 'auto', maxHeight: 'calc(100vh - 320px)' }}>
                {sectorMitre.length === 0 ? (
                  <div style={{ color: '#444', fontSize: 10, padding: 12 }}>No techniques mapped yet.</div>
                ) : sectorMitre.map((t, i) => (
                  <div key={i} style={{
                    padding: '6px 0',
                    borderBottom: '1px solid #222',
                    display: 'flex', flexDirection: 'column', gap: 2,
                  }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <span style={{ color: '#00aacc', fontFamily: 'monospace', fontSize: 9, minWidth: 60 }}>
                        {t.id || '—'}
                      </span>
                      <span style={{
                        background: `${col}22`, color: col,
                        fontSize: 8, padding: '1px 4px', letterSpacing: '0.06em',
                      }}>TTP</span>
                    </div>
                    <div style={{ color: '#bbb', fontSize: 11 }}>{t.name}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
