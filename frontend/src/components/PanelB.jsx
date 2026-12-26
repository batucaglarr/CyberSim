import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell,
} from 'recharts';

const SEV_COLOR = { CRITICAL: '#cc4444', HIGH: '#ff8800', MEDIUM: '#ccaa00', LOW: '#00cc66' };

function sevColor(score) {
  if (score >= 9) return '#cc4444';
  if (score >= 7) return '#ff8800';
  if (score >= 4) return '#ccaa00';
  return '#00cc66';
}

function riskColor(score) {
  if (score >= 8) return '#cc4444';
  if (score >= 6) return '#ff8800';
  if (score >= 4) return '#ccaa00';
  return '#00cc66';
}

const SECTOR_ORDER = ['Energy', 'Finance', 'Water', 'Telecom'];

export default function PanelB({ stats, risk, loading }) {
  if (loading) return (
    <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <div className="panel-title">CVE Trend + Risk Scores</div>
      <div className="skeleton" style={{ flex: 1 }} />
    </div>
  );

  const trend = stats?.trend ?? [];
  const trendData = trend.map(t => ({
    date: t.date.slice(5),
    count: t.count,
  }));

  // Trend direction: compare last 2 days vs first 2 days
  const first2 = trendData.slice(0, 2).reduce((s, d) => s + d.count, 0);
  const last2  = trendData.slice(-2).reduce((s, d) => s + d.count, 0);
  const trendLabel =
    last2 > first2 ? { text: '▲ INCREASING', color: '#cc4444' } :
    last2 === first2 ? { text: '— STABLE',    color: '#ccaa00' } :
                       { text: '▼ DECREASING', color: '#00cc66' };

  const riskData = risk ?? {};

  return (
    <div className="panel" style={{ display: 'flex', gap: 1, background: '#111' }}>
      {/* Left: trend bar chart */}
      <div style={{ flex: 1, background: '#1c1c1c', padding: 8, display: 'flex', flexDirection: 'column' }}>
        <div className="panel-title">7-Day CVE Trend</div>
        <div style={{ flex: 1, minHeight: 0 }}>
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={trendData} margin={{ top: 4, right: 4, bottom: 0, left: -20 }}>
              <XAxis
                dataKey="date"
                tick={{ fontSize: 9, fill: '#555' }}
                axisLine={{ stroke: '#2a2a2a' }}
                tickLine={false}
              />
              <YAxis
                tick={{ fontSize: 9, fill: '#555' }}
                axisLine={false}
                tickLine={false}
                allowDecimals={false}
              />
              <Tooltip
                contentStyle={{ background: '#1c1c1c', border: '1px solid #2a2a2a', fontSize: 10 }}
                labelStyle={{ color: '#aaa' }}
                itemStyle={{ color: '#00aacc' }}
              />
              <Bar dataKey="count" radius={0} maxBarSize={24}>
                {trendData.map((entry, i) => {
                  const c = entry.count;
                  const fill = c >= 5 ? '#cc4444' : c >= 3 ? '#ff8800' : c >= 1 ? '#ccaa00' : '#333';
                  return <Cell key={i} fill={fill} fillOpacity={0.9} />;
                })}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
        <div style={{
          fontSize: 9,
          fontWeight: 700,
          letterSpacing: '0.1em',
          color: trendLabel.color,
          marginTop: 4,
          textAlign: 'center',
        }}>
          {trendLabel.text}
        </div>
      </div>

      {/* Right: sector score boxes */}
      <div style={{ flex: 1, background: '#1c1c1c', padding: 8, display: 'flex', flexDirection: 'column' }}>
        <div className="panel-title">Sector Risk Scores</div>
        <div className="sector-boxes" style={{ flex: 1 }}>
          {SECTOR_ORDER.map(sector => {
            const d = riskData[sector] ?? {};
            // Zero-data sector: backend returns null risk_score — show NO DATA
            // rather than a fabricated 0.0.
            const noData = d.risk_score == null;
            const score = d.risk_score ?? 0;
            const col = noData ? '#555' : riskColor(score);
            return (
              <div key={sector} className="sector-box">
                <div className="sector-box-name" style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                  {sector}
                  {!noData && score >= 7 && (
                    <span className="blink" style={{
                      width: 6, height: 6, borderRadius: '50%',
                      background: '#ff8800', display: 'inline-block', flexShrink: 0,
                    }} />
                  )}
                </div>
                {noData ? (
                  <>
                    <div className="sector-box-score" style={{ color: col, fontSize: 13 }}>NO DATA</div>
                    <div className="sector-box-sev" style={{ color: col }}>—</div>
                    <div className="mini-bar-wrap">
                      <div className="mini-bar-fill" style={{ width: '0%' }} />
                    </div>
                    <div className="sector-box-count">0 CVEs</div>
                  </>
                ) : (
                  <>
                    <div className="sector-box-score" style={{ color: col }}>{score.toFixed(1)}</div>
                    <div className="sector-box-sev" style={{ color: col }}>{d.severity ?? '—'}</div>
                    <div className="mini-bar-wrap">
                      <div className="mini-bar-fill" style={{ width: `${Math.min(score * 10, 100)}%`, background: col }} />
                    </div>
                    <div className="sector-box-count">{d.cve_count ?? 0} CVEs</div>
                  </>
                )}
              </div>
            );
          })}
        </div>

        <div className="formula-box">
          score = (cvss × 0.5) + (weight × 0.3) + (freq × 0.2){'\n'}
          weights: Energy=1.0 Finance=0.9 Water=0.85 Telecom=0.7
        </div>
      </div>
    </div>
  );
}
