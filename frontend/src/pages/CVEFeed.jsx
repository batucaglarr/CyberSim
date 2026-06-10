import { useState, useMemo } from 'react';
import { useApiData } from '../ApiContext';

const SECTORS   = ['All', 'Energy', 'Finance', 'Water', 'Telecom'];
const SEVERITIES = ['All', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const PAGE_SIZE  = 50;

const SEV_COLOR = { CRITICAL: '#cc4444', HIGH: '#ff8800', MEDIUM: '#ccaa00', LOW: '#00cc66' };
const SECTOR_COLOR = { Energy: '#ff8800', Finance: '#cc4444', Water: '#00aacc', Telecom: '#ccaa00' };

const SEV_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

function SortArrow({ field, current, dir }) {
  if (field !== current) return <span style={{ color: '#333', marginLeft: 3 }}>⇅</span>;
  return <span style={{ color: '#00aacc', marginLeft: 3 }}>{dir === 'asc' ? '↑' : '↓'}</span>;
}

function exportFilteredCSV(list) {
  const headers = ['CVE ID', 'CVSS', 'Severity', 'Sector', 'Published', 'Description'];
  const rows = list.map(c => [
    c.id,
    c.cvss,
    c.severity,
    c.sector,
    c.published?.slice(0, 10) ?? '',
    `"${(c.description ?? '').replace(/"/g, '""')}"`,
  ]);
  const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\r\n');
  const blob = new Blob([csv], { type: 'text/csv' });
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href = url;
  a.download = 'cybersim-filtered-cves.csv';
  a.click();
  URL.revokeObjectURL(url);
}

export default function CVEFeed() {
  const { cves } = useApiData();

  const [sortField, setSortField]       = useState('cvss');
  const [sortDir,   setSortDir]         = useState('desc');
  const [filterSector,   setFilterSec]  = useState('All');
  const [filterSeverity, setFilterSev]  = useState('All');
  const [searchText,     setSearch]     = useState('');
  const [page,           setPage]       = useState(1);
  const [expandedId,     setExpandedId] = useState(null);

  function toggleSort(field) {
    if (sortField === field) setSortDir(d => d === 'asc' ? 'desc' : 'asc');
    else { setSortField(field); setSortDir('desc'); }
    setPage(1);
  }

  const filtered = useMemo(() => {
    let list = cves.data ?? [];
    if (filterSector   !== 'All') list = list.filter(c => c.sector === filterSector);
    if (filterSeverity !== 'All') list = list.filter(c => c.severity === filterSeverity);
    if (searchText.trim()) {
      const q = searchText.toLowerCase();
      list = list.filter(c =>
        c.id.toLowerCase().includes(q) || c.description.toLowerCase().includes(q)
      );
    }
    return [...list].sort((a, b) => {
      let av = a[sortField], bv = b[sortField];
      if (sortField === 'severity') { av = SEV_RANK[av] ?? 0; bv = SEV_RANK[bv] ?? 0; }
      else if (typeof av === 'string') { av = av.toLowerCase(); bv = bv.toLowerCase(); }
      if (av < bv) return sortDir === 'asc' ? -1 : 1;
      if (av > bv) return sortDir === 'asc' ?  1 : -1;
      return 0;
    });
  }, [cves.data, filterSector, filterSeverity, searchText, sortField, sortDir]);

  // Severity distribution counts from filtered list
  const sevCounts = useMemo(() => {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    filtered.forEach(c => { if (counts[c.severity] !== undefined) counts[c.severity]++; });
    return counts;
  }, [filtered]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const visible    = filtered.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  function onFilterChange(setter) {
    return e => { setter(e.target.value); setPage(1); };
  }

  function toggleExpand(id) {
    setExpandedId(prev => prev === id ? null : id);
  }

  const th = (label, field, width) => (
    <th
      onClick={() => toggleSort(field)}
      style={{ width, cursor: 'pointer', userSelect: 'none', whiteSpace: 'nowrap' }}
    >
      {label}<SortArrow field={field} current={sortField} dir={sortDir} />
    </th>
  );

  const total = filtered.length;

  return (
    <div className="page">
      <div className="page-header">
        <h1 className="page-title">CVE Feed</h1>
        <span style={{ color: '#666', fontSize: 11 }}>
          Showing <strong style={{ color: '#aaa' }}>{filtered.length}</strong> of{' '}
          <strong style={{ color: '#aaa' }}>{(cves.data ?? []).length}</strong> CVEs
        </span>
      </div>

      {/* Filter bar */}
      <div className="filter-bar">
        <input
          className="filter-input"
          placeholder="Search CVE ID or description…"
          value={searchText}
          onChange={e => { setSearch(e.target.value); setPage(1); }}
        />
        <select className="filter-select" value={filterSector} onChange={onFilterChange(setFilterSec)}>
          {SECTORS.map(s => <option key={s}>{s}</option>)}
        </select>
        <select className="filter-select" value={filterSeverity} onChange={onFilterChange(setFilterSev)}>
          {SEVERITIES.map(s => <option key={s}>{s}</option>)}
        </select>
        <button className="btn-reset" onClick={() => { setSearch(''); setFilterSec('All'); setFilterSev('All'); setPage(1); }}>
          Reset
        </button>
        <button
          className="btn-reset"
          onClick={() => exportFilteredCSV(filtered)}
          style={{ borderColor: '#00aacc44', color: '#00aacc' }}
        >
          ⬇ Export Filtered CSV
        </button>
      </div>

      {/* Severity distribution bar */}
      {total > 0 && (
        <div style={{ display: 'flex', height: 20, marginBottom: 10, border: '1px solid #2a2a2a', overflow: 'hidden' }}>
          {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(sev => {
            const count = sevCounts[sev];
            const pct = (count / total) * 100;
            return (
              <div
                key={sev}
                style={{
                  width: `${pct}%`,
                  background: SEV_COLOR[sev],
                  opacity: 0.75,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  overflow: 'hidden',
                  transition: 'width 0.3s',
                }}
              >
                {pct > 6 && (
                  <span style={{ fontSize: 9, fontWeight: 700, color: '#fff', whiteSpace: 'nowrap' }}>
                    {count}
                  </span>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Table */}
      <div className="table-wrap">
        {cves.loading ? (
          <div className="page-loading">Loading CVE data…</div>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                {th('CVE ID',      'id',        160)}
                {th('CVSS',        'cvss',       70)}
                {th('Severity',    'severity',   90)}
                {th('Sector',      'sector',     90)}
                {th('Published',   'published', 100)}
                <th style={{ width: '100%' }}>Description</th>
              </tr>
            </thead>
            <tbody>
              {visible.length === 0 && (
                <tr><td colSpan={6} style={{ textAlign: 'center', color: '#444', padding: 24 }}>
                  No CVEs match the current filters.
                </td></tr>
              )}
              {visible.map(c => (
                <>
                  <tr
                    key={c.id}
                    className="table-row"
                    onClick={() => toggleExpand(c.id)}
                    style={{ cursor: 'pointer' }}
                  >
                    <td><span style={{ color: '#00aacc', fontWeight: 700, fontFamily: 'monospace', fontSize: 10 }}>{c.id}</span></td>
                    <td style={{ color: SEV_COLOR[c.severity] || '#aaa', fontWeight: 700 }}>{c.cvss.toFixed(1)}</td>
                    <td>
                      <span className="sev-badge" style={{ background: `${SEV_COLOR[c.severity]}22`, color: SEV_COLOR[c.severity] || '#aaa' }}>
                        {c.severity}
                      </span>
                    </td>
                    <td>
                      <span className="sector-badge" style={{ background: `${SECTOR_COLOR[c.sector]}22`, color: SECTOR_COLOR[c.sector] || '#aaa' }}>
                        {c.sector}
                      </span>
                    </td>
                    <td style={{ color: '#666', fontFamily: 'monospace', fontSize: 10 }}>{c.published?.slice(0, 10)}</td>
                    <td style={{ color: '#999', maxWidth: 0 }}>
                      <div style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {c.description}
                      </div>
                    </td>
                  </tr>
                  {expandedId === c.id && (
                    <tr key={`${c.id}-expanded`}>
                      <td colSpan={6} style={{ padding: 0 }}>
                        <div style={{
                          background: '#1a1a2a',
                          border: '1px solid #00aacc33',
                          borderLeft: '3px solid #00aacc',
                          padding: '10px 14px',
                          color: '#bbb',
                          fontSize: 11,
                          lineHeight: 1.7,
                        }}>
                          <span style={{ color: '#00aacc', fontWeight: 700, fontFamily: 'monospace', fontSize: 10, marginRight: 8 }}>{c.id}</span>
                          {c.description}
                        </div>
                      </td>
                    </tr>
                  )}
                </>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Pagination */}
      {totalPages > 1 && (
        <div className="pagination">
          <button className="page-btn" onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page === 1}>← Prev</button>
          {Array.from({ length: totalPages }, (_, i) => i + 1).map(n => (
            <button
              key={n}
              className={`page-btn${n === page ? ' page-btn-active' : ''}`}
              onClick={() => setPage(n)}
            >{n}</button>
          ))}
          <button className="page-btn" onClick={() => setPage(p => Math.min(totalPages, p + 1))} disabled={page === totalPages}>Next →</button>
        </div>
      )}
    </div>
  );
}
