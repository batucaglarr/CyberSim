import { useState, useMemo } from 'react';
import { useApiData } from '../ApiContext';

const SECTOR_COLOR = { Energy: '#ff8800', Finance: '#cc4444', Water: '#00aacc', Telecom: '#ccaa00' };
const ALL_SECTORS  = ['All', 'Energy', 'Finance', 'Water', 'Telecom'];
const DISPLAY_SECTORS = ['Energy', 'Finance', 'Water', 'Telecom'];

function getTactic(id) {
  const n = parseInt((id || '').replace('T', ''), 10);
  if (n >= 800 && n <= 809) return 'Impact';
  if (n >= 810 && n <= 819) return 'Collection';
  if (n >= 820 && n <= 829) return 'Evasion';
  if (n >= 830 && n <= 839) return 'Inhibit Response';
  if (n >= 840 && n <= 849) return 'Discovery';
  if (n >= 850 && n <= 859) return 'Persistence';
  if (n >= 860 && n <= 869) return 'Initial Access';
  if (n >= 870 && n <= 879) return 'Execution';
  if (n >= 880) return 'Impact';
  return '';
}

export default function MitrePage() {
  const { mitre } = useApiData();
  const [filterSector, setFilterSector] = useState('All');
  const [search, setSearch] = useState('');
  const [collapsed, setCollapsed] = useState({});

  // Flatten to [{id, name, sector}] then deduplicate by id
  const allTechniques = useMemo(() => {
    const raw = mitre.data ?? {};
    const seen = new Set();
    const out  = [];
    for (const [sector, items] of Object.entries(raw)) {
      for (const t of items ?? []) {
        const key = t.id || t.name;
        if (!seen.has(key)) {
          seen.add(key);
          out.push({ ...t, sector });
        }
      }
    }
    return out;
  }, [mitre.data]);

  // Count per sector for summary badges (all techniques, not filtered)
  const sectorCounts = useMemo(() => {
    const raw = mitre.data ?? {};
    const counts = {};
    for (const [sector, items] of Object.entries(raw)) {
      counts[sector] = (items ?? []).length;
    }
    return counts;
  }, [mitre.data]);

  const filtered = useMemo(() => {
    let list = allTechniques;
    if (filterSector !== 'All') list = list.filter(t => t.sector === filterSector);
    if (search.trim()) {
      const q = search.toLowerCase();
      list = list.filter(t =>
        t.name.toLowerCase().includes(q) || (t.id || '').toLowerCase().includes(q)
      );
    }
    return list;
  }, [allTechniques, filterSector, search]);

  // Group by sector for display
  const grouped = useMemo(() => {
    const sectors = filterSector === 'All'
      ? ['Energy', 'Finance', 'Water', 'Telecom']
      : [filterSector];
    return sectors.map(s => ({
      sector: s,
      items: filtered.filter(t => t.sector === s),
    })).filter(g => g.items.length > 0);
  }, [filtered, filterSector]);

  function toggleCollapse(sector) {
    setCollapsed(prev => ({ ...prev, [sector]: !prev[sector] }));
  }

  function expandAll() {
    const next = {};
    DISPLAY_SECTORS.forEach(s => { next[s] = false; });
    setCollapsed(next);
  }

  function collapseAll() {
    const next = {};
    DISPLAY_SECTORS.forEach(s => { next[s] = true; });
    setCollapsed(next);
  }

  const allCollapsed = DISPLAY_SECTORS.every(s => collapsed[s]);

  const totalShown = filtered.length;

  return (
    <div className="page">
      <div className="page-header">
        <h1 className="page-title">MITRE ATT&amp;CK for ICS</h1>
        <span style={{ color: '#666', fontSize: 11 }}>
          <strong style={{ color: '#aaa' }}>{totalShown}</strong> techniques across{' '}
          <strong style={{ color: '#aaa' }}>{grouped.length}</strong> sector{grouped.length !== 1 ? 's' : ''}
        </span>
      </div>

      {/* Info banner */}
      <div style={{
        background: '#0d1a1f', border: '1px solid #1a3a4a',
        padding: '8px 12px', marginBottom: 12, fontSize: 10, color: '#4a8fa8',
        lineHeight: 1.6,
      }}>
        MITRE ATT&amp;CK® for Industrial Control Systems (ICS) maps adversary tactics and
        techniques targeting critical infrastructure. Sourced from{' '}
        <span style={{ color: '#00aacc' }}>github.com/mitre/cti</span>.
      </div>

      {/* Summary badges row */}
      <div style={{ display: 'flex', gap: 6, marginBottom: 10, flexWrap: 'wrap' }}>
        {DISPLAY_SECTORS.map(s => {
          const col = SECTOR_COLOR[s];
          const count = sectorCounts[s] ?? 0;
          return (
            <span key={s} style={{
              background: `${col}18`,
              color: col,
              border: `1px solid ${col}44`,
              padding: '3px 10px',
              fontSize: 10,
              fontWeight: 700,
              letterSpacing: '0.04em',
            }}>
              {s}: {count}
            </span>
          );
        })}
      </div>

      {/* Filters */}
      <div className="filter-bar" style={{ marginBottom: 12 }}>
        <input
          className="filter-input"
          placeholder="Search technique ID or name…"
          value={search}
          onChange={e => setSearch(e.target.value)}
        />
        <select className="filter-select" value={filterSector} onChange={e => setFilterSector(e.target.value)}>
          {ALL_SECTORS.map(s => <option key={s}>{s}</option>)}
        </select>
        <button className="btn-reset" onClick={() => { setSearch(''); setFilterSector('All'); }}>Reset</button>
        <button
          className="btn-reset"
          onClick={allCollapsed ? expandAll : collapseAll}
          style={{ borderColor: '#00aacc44', color: '#00aacc' }}
        >
          {allCollapsed ? 'Expand All' : 'Collapse All'}
        </button>
      </div>

      {mitre.loading ? (
        <div className="page-loading">Loading MITRE ATT&amp;CK data…</div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {grouped.length === 0 && (
            <div style={{ color: '#444', padding: 24, textAlign: 'center' }}>No techniques match.</div>
          )}
          {grouped.map(g => {
            const col = SECTOR_COLOR[g.sector];
            const open = !collapsed[g.sector];
            return (
              <div key={g.sector} style={{ border: `1px solid ${col}33`, background: '#1c1c1c' }}>
                {/* Section header */}
                <div
                  onClick={() => toggleCollapse(g.sector)}
                  style={{
                    display: 'flex', alignItems: 'center', gap: 10, padding: '8px 12px',
                    cursor: 'pointer', borderBottom: open ? `1px solid ${col}33` : 'none',
                    userSelect: 'none',
                  }}
                >
                  <span style={{ color: col, fontWeight: 700, fontSize: 13, letterSpacing: '0.06em' }}>
                    {g.sector.toUpperCase()}
                  </span>
                  <span style={{
                    background: `${col}22`, color: col,
                    fontSize: 9, padding: '1px 6px', fontWeight: 700, letterSpacing: '0.08em',
                  }}>
                    {g.items.length} TECHNIQUES
                  </span>
                  <span style={{ marginLeft: 'auto', color: '#444', fontSize: 11 }}>{open ? '▲' : '▼'}</span>
                </div>

                {open && (
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th style={{ width: 90 }}>Technique ID</th>
                          <th style={{ width: '100%' }}>Technique Name</th>
                          <th style={{ width: 90 }}>Sector</th>
                        </tr>
                      </thead>
                      <tbody>
                        {g.items.map((t, i) => {
                          const tactic = getTactic(t.id);
                          return (
                            <tr key={i} className="table-row">
                              <td>
                                <span style={{
                                  fontFamily: 'monospace', fontSize: 10,
                                  color: t.id ? '#00aacc' : '#444',
                                }}>
                                  {t.id || '—'}
                                </span>
                              </td>
                              <td style={{ color: '#ccc' }}>
                                {t.name}
                                {tactic && (
                                  <span className="tactic-badge">{tactic}</span>
                                )}
                              </td>
                              <td>
                                <span className="sector-badge" style={{
                                  background: `${col}22`, color: col,
                                }}>
                                  {t.sector}
                                </span>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
