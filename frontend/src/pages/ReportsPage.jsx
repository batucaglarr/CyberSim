import { useState, useMemo } from 'react';
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer,
  RadarChart, Radar, PolarGrid, PolarAngleAxis, PolarRadiusAxis, Cell,
} from 'recharts';
import { useApiData } from '../ApiContext';
import DonutSVG from '../components/DonutSVG';

const SEV_COLOR    = { CRITICAL: '#cc4444', HIGH: '#ff8800', MEDIUM: '#ccaa00', LOW: '#00cc66' };
const SECTOR_COLOR = { Energy: '#ff8800', Finance: '#cc4444', Water: '#00aacc', Telecom: '#ccaa00' };

// ── Export helpers ──────────────────────────────────────────────
function downloadCSV(cves) {
  const headers = ['CVE ID', 'CVSS', 'Severity', 'Sector', 'Published', 'Description'];
  const rows = cves.map(c => [
    c.id,
    c.cvss,
    c.severity,
    c.sector,
    c.published?.slice(0, 10) ?? '',
    `"${(c.description ?? '').replace(/"/g, '""')}"`,
  ]);
  const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\r\n');
  triggerDownload(csv, 'cybersim-cves.csv', 'text/csv');
}

function downloadJSON(payload, filename) {
  triggerDownload(JSON.stringify(payload, null, 2), filename, 'application/json');
}

function triggerDownload(content, filename, mime) {
  const blob = new Blob([content], { type: mime });
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// ── Sub-components ───────────────────────────────────────────────
function KpiCard({ label, value, sub, color, wide }) {
  return (
    <div style={{
      background: '#1c1c1c', border: '1px solid #2a2a2a',
      padding: '12px 16px', flex: wide ? 2 : 1, minWidth: 110,
    }}>
      <div style={{ fontSize: 9, color: '#444', letterSpacing: '0.12em', textTransform: 'uppercase', marginBottom: 6 }}>{label}</div>
      <div style={{ fontSize: 32, fontWeight: 700, color: color || '#fff', lineHeight: 1 }}>{value}</div>
      {sub && <div style={{ fontSize: 10, color: '#555', marginTop: 4 }}>{sub}</div>}
    </div>
  );
}

function ExportBtn({ label, onClick, accent }) {
  return (
    <button onClick={onClick} style={{
      background: accent ? '#00aacc22' : '#1c1c1c',
      border: `1px solid ${accent ? '#00aacc' : '#333'}`,
      color: accent ? '#00aacc' : '#888',
      padding: '6px 14px', cursor: 'pointer',
      fontSize: 11, letterSpacing: '0.06em',
      display: 'flex', alignItems: 'center', gap: 6,
    }}>
      <span>{accent ? '⬇' : '⬇'}</span> {label}
    </button>
  );
}

// ── Main page ────────────────────────────────────────────────────
export default function ReportsPage() {
  const { stats, cves, risk, mitre } = useApiData();

  const s    = stats.data ?? {};
  const list = cves.data  ?? [];
  const r    = risk.data  ?? {};
  const m    = mitre.data ?? {};

  const anyLoading = stats.loading || cves.loading || risk.loading || mitre.loading;

  const totalMitre = useMemo(
    () => Object.values(m).reduce((acc, arr) => acc + (arr?.length ?? 0), 0),
    [m]
  );

  const critRate = s.total ? Math.round((s.critical / s.total) * 100) : 0;

  const donutSegs = [
    { label: 'Critical', value: s.critical ?? 0, color: '#cc4444' },
    { label: 'High',     value: s.high     ?? 0, color: '#ff8800' },
    { label: 'Medium',   value: s.medium   ?? 0, color: '#ccaa00' },
    { label: 'Low',      value: s.low      ?? 0, color: '#00cc66' },
  ];

  const sectorChartData = useMemo(() =>
    Object.entries(s.sector_counts ?? {}).map(([sector, count]) => ({ sector, count }))
  , [s]);

  const riskChartData = useMemo(() =>
    Object.entries(r).map(([sector, d]) => ({
      sector,
      score: d?.risk_score ?? 0,
      fill: SECTOR_COLOR[sector] || '#666',
    }))
  , [r]);

  // Radar chart data
  const radarData = useMemo(() =>
    Object.entries(r).map(([sector, d]) => ({
      sector,
      score: d?.risk_score ?? 0,
    }))
  , [r]);

  const trendData = useMemo(() =>
    (s.trend ?? []).map(t => ({ date: t.date.slice(5), count: t.count }))
  , [s]);

  const reportPayload = useMemo(() => ({
    generated: new Date().toISOString(),
    summary: {
      total_cves: s.total,
      critical: s.critical,
      high: s.high,
      medium: s.medium,
      low: s.low,
      sectors_monitored: 4,
      mitre_techniques: totalMitre,
    },
    risk_scores: r,
    sector_counts: s.sector_counts,
    trend: s.trend,
  }), [s, r, totalMitre]);

  const loading = stats.loading || cves.loading || risk.loading;

  function handleRefresh() {
    stats.refresh?.();
    cves.refresh?.();
    risk.refresh?.();
    mitre.refresh?.();
  }

  return (
    <div className="page">
      {/* Header */}
      <div className="page-header" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="page-title">Threat Intelligence Report</h1>
          <div style={{ color: '#555', fontSize: 10, marginTop: 2 }}>
            Auto-generated · {new Date().toUTCString().slice(0, 25)}
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          {/* Refresh button */}
          <button
            onClick={handleRefresh}
            style={{
              background: '#1c1c1c',
              border: '1px solid #2a2a2a',
              color: '#888',
              padding: '6px 14px',
              cursor: 'pointer',
              fontSize: 11,
              letterSpacing: '0.06em',
              display: 'flex',
              alignItems: 'center',
              gap: 6,
            }}
          >
            <span style={anyLoading ? {
              display: 'inline-block',
              animation: 'spin 0.8s linear infinite',
            } : {}}>↻</span>
            Refresh
          </button>
          <ExportBtn label="Export CVEs CSV"      onClick={() => downloadCSV(list)} accent />
          <ExportBtn label="Export CVEs JSON"     onClick={() => downloadJSON(list, 'cybersim-cves.json')} />
          <ExportBtn label="Export Risk Report"   onClick={() => downloadJSON(reportPayload, 'cybersim-report.json')} />
        </div>
      </div>

      {/* Inline spin keyframes */}
      <style>{`@keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }`}</style>

      {loading ? (
        <div className="page-loading" style={{ marginTop: 40 }}>Generating report…</div>
      ) : (
        <>
          {/* KPI row */}
          <div style={{ display: 'flex', gap: 1, background: '#111', marginBottom: 1, marginTop: 12 }}>
            <KpiCard label="Total CVEs"         value={s.total ?? 0}      sub="last 90 days" />
            <KpiCard label="Critical"           value={s.critical ?? 0}   sub={`${critRate}% of total`} color="#cc4444" />
            <KpiCard label="High"               value={s.high ?? 0}       color="#ff8800" />
            <KpiCard label="Medium"             value={s.medium ?? 0}     color="#ccaa00" />
            <KpiCard label="Low"                value={s.low ?? 0}        color="#00cc66" />
            <KpiCard label="MITRE Techniques"   value={totalMitre}        sub="ICS TTPs mapped" />
          </div>

          {/* Charts row — 4 panels */}
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr 220px', gap: 1, background: '#111', marginBottom: 1 }}>

            {/* CVE trend */}
            <div style={{ background: '#1c1c1c', padding: 12 }}>
              <div className="section-label">7-Day CVE Trend</div>
              <div style={{ height: 180 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={trendData} margin={{ top: 4, right: 4, bottom: 0, left: -20 }}>
                    <XAxis dataKey="date" tick={{ fontSize: 9, fill: '#555' }} axisLine={{ stroke: '#2a2a2a' }} tickLine={false} />
                    <YAxis tick={{ fontSize: 9, fill: '#555' }} axisLine={false} tickLine={false} allowDecimals={false} />
                    <Tooltip contentStyle={{ background: '#1c1c1c', border: '1px solid #2a2a2a', fontSize: 10 }} labelStyle={{ color: '#aaa' }} itemStyle={{ color: '#00aacc' }} />
                    <Bar dataKey="count" fill="#00aacc" fillOpacity={0.75} maxBarSize={28} radius={0} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* CVEs by sector */}
            <div style={{ background: '#1c1c1c', padding: 12 }}>
              <div className="section-label">CVEs by Sector</div>
              <div style={{ height: 180 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={sectorChartData} layout="vertical" margin={{ top: 4, right: 20, bottom: 0, left: 10 }}>
                    <XAxis type="number" tick={{ fontSize: 9, fill: '#555' }} axisLine={false} tickLine={false} />
                    <YAxis type="category" dataKey="sector" tick={{ fontSize: 10, fill: '#888' }} axisLine={false} tickLine={false} width={60} />
                    <Tooltip contentStyle={{ background: '#1c1c1c', border: '1px solid #2a2a2a', fontSize: 10 }} labelStyle={{ color: '#aaa' }} itemStyle={{ color: '#00aacc' }} />
                    <Bar dataKey="count" maxBarSize={18} radius={0}>
                      {sectorChartData.map((d, i) => (
                        <Cell key={i} fill={SECTOR_COLOR[d.sector] || '#666'} fillOpacity={0.75} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Radar chart — sector risk scores */}
            <div style={{ background: '#1c1c1c', padding: 12 }}>
              <div className="section-label">Sector Risk Radar</div>
              <div style={{ height: 180 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <RadarChart data={radarData} margin={{ top: 10, right: 20, bottom: 10, left: 20 }}>
                    <PolarGrid stroke="#2a2a2a" />
                    <PolarAngleAxis dataKey="sector" tick={{ fontSize: 9, fill: '#666' }} />
                    <PolarRadiusAxis domain={[0, 10]} tick={{ fontSize: 8, fill: '#444' }} axisLine={false} />
                    <Radar dataKey="score" stroke="#00aacc" fill="#00aacc" fillOpacity={0.2} />
                  </RadarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Severity donut */}
            <div style={{ background: '#1c1c1c', padding: 12, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: 12 }}>
              <div className="section-label" style={{ alignSelf: 'flex-start' }}>Severity Split</div>
              <DonutSVG segments={donutSegs} size={90} stroke={18} />
              <div style={{ display: 'flex', flexDirection: 'column', gap: 4, width: '100%' }}>
                {donutSegs.map(seg => (
                  <div key={seg.label} style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 10 }}>
                    <div style={{ width: 6, height: 6, borderRadius: '50%', background: seg.color, flexShrink: 0 }} />
                    <span style={{ color: seg.color }}>{seg.label}</span>
                    <span style={{ marginLeft: 'auto', color: '#666' }}>{seg.value}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Risk Score table */}
          <div style={{ background: '#1c1c1c', padding: 12, marginBottom: 1 }}>
            <div className="section-label" style={{ marginBottom: 8 }}>Sector Risk Index</div>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Sector</th>
                  <th>Risk Score</th>
                  <th>Severity</th>
                  <th>CVE Count</th>
                  <th>Avg CVSS</th>
                  <th style={{ width: '40%' }}>Risk Bar</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(r).map(([sector, d]) => {
                  const col = SECTOR_COLOR[sector] || '#666';
                  const noData = d.risk_score == null;   // zero-data sector
                  return (
                    <tr key={sector} className="table-row">
                      <td><span style={{ color: col, fontWeight: 700 }}>{sector}</span></td>
                      <td style={{ color: noData ? '#555' : col, fontWeight: 700, fontSize: noData ? 11 : 14 }}>
                        {noData ? 'NO DATA' : d.risk_score.toFixed(1)}
                      </td>
                      <td>
                        {noData ? (
                          <span style={{ color: '#555', fontSize: 10 }}>—</span>
                        ) : (
                          <span className="sev-badge" style={{ background: `${SEV_COLOR[d.severity]}22`, color: SEV_COLOR[d.severity] || '#aaa' }}>
                            {d.severity}
                          </span>
                        )}
                      </td>
                      <td style={{ color: '#aaa' }}>{d.cve_count}</td>
                      <td style={{ color: '#aaa' }}>{noData ? '—' : d.avg_cvss?.toFixed(2)}</td>
                      <td>
                        <div style={{ background: '#222', height: 6, width: '100%' }}>
                          <div style={{
                            height: 6, width: noData ? '0%' : `${Math.min((d.risk_score / 10) * 100, 100)}%`,
                            background: col, transition: 'width 0.5s',
                          }} />
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Full CVE table preview */}
          <div style={{ background: '#1c1c1c', padding: 12 }}>
            <div style={{ display: 'flex', alignItems: 'center', marginBottom: 8 }}>
              <div className="section-label">All CVEs</div>
              <div style={{ marginLeft: 'auto', display: 'flex', gap: 8 }}>
                <ExportBtn label="Export CSV"  onClick={() => downloadCSV(list)} accent />
                <ExportBtn label="Export JSON" onClick={() => downloadJSON(list, 'cybersim-cves.json')} />
              </div>
            </div>
            <div className="table-wrap" style={{ maxHeight: 300 }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th style={{ width: 150 }}>CVE ID</th>
                    <th style={{ width: 60 }}>CVSS</th>
                    <th style={{ width: 90 }}>Severity</th>
                    <th style={{ width: 90 }}>Sector</th>
                    <th style={{ width: 100 }}>Published</th>
                    <th>Description</th>
                  </tr>
                </thead>
                <tbody>
                  {[...list].sort((a, b) => b.cvss - a.cvss).map((c, i) => (
                    <tr
                      key={c.id}
                      className="table-row"
                      style={{ background: i % 2 === 0 ? '#1c1c1c' : '#1a1a1a' }}
                    >
                      <td><span style={{ color: '#00aacc', fontWeight: 700, fontFamily: 'monospace', fontSize: 10 }}>{c.id}</span></td>
                      <td style={{ color: SEV_COLOR[c.severity], fontWeight: 700 }}>{c.cvss.toFixed(1)}</td>
                      <td><span className="sev-badge" style={{ background: `${SEV_COLOR[c.severity]}22`, color: SEV_COLOR[c.severity] }}>{c.severity}</span></td>
                      <td><span className="sector-badge" style={{ background: `${SECTOR_COLOR[c.sector]}22`, color: SECTOR_COLOR[c.sector] }}>{c.sector}</span></td>
                      <td style={{ color: '#555', fontFamily: 'monospace', fontSize: 10 }}>{c.published?.slice(0, 10)}</td>
                      <td style={{ color: '#777' }}>
                        <div style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{c.description}</div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div style={{ fontSize: 9, color: '#444', marginTop: 6, textAlign: 'right' }}>
              {list.length} records total · Use export buttons to download full dataset
            </div>
          </div>
        </>
      )}
    </div>
  );
}
