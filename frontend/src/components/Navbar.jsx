import { useState, useEffect } from 'react';
import { NavLink } from 'react-router-dom';

const NAV_LINKS = [
  { label: 'Dashboard',    to: '/' },
  { label: 'CVE Feed',     to: '/cve-feed' },
  { label: 'MITRE ATT&CK', to: '/mitre' },
  { label: 'Sectors',      to: '/sectors' },
  { label: 'Reports',      to: '/reports' },
];

function pad2(n) { return String(n).padStart(2, '0'); }

export default function Navbar({ apiError }) {
  const apiOnline = !apiError;
  const [clock, setClock] = useState('');

  useEffect(() => {
    const tick = () => {
      const now = new Date();
      const hh = pad2(now.getUTCHours());
      const mm = pad2(now.getUTCMinutes());
      const ss = pad2(now.getUTCSeconds());
      setClock(`${hh}:${mm}:${ss} UTC`);
    };
    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, []);

  return (
    <div style={{
      height: 32,
      background: '#141414',
      borderBottom: '1px solid #2a2a2a',
      display: 'flex',
      alignItems: 'center',
      padding: '0 12px',
      gap: 24,
      flexShrink: 0,
    }}>
      {/* Logo */}
      <NavLink to="/" style={{ textDecoration: 'none', flexShrink: 0 }}>
        <span style={{ color: '#00aacc', fontWeight: 700, fontSize: 13, letterSpacing: '0.08em' }}>
          ⚡ CYBERSIM
        </span>
      </NavLink>

      {/* Nav links */}
      <nav style={{ display: 'flex', gap: 16, flex: 1, justifyContent: 'center' }}>
        {NAV_LINKS.map(({ label, to }) => (
          <NavLink
            key={to}
            to={to}
            end={to === '/'}
            style={({ isActive }) => ({
              color: isActive ? '#00aacc' : '#555',
              textDecoration: 'none',
              fontSize: 11,
              letterSpacing: '0.06em',
              padding: '6px 0',
              borderBottom: isActive ? '2px solid #00aacc' : '2px solid transparent',
              transition: 'color 0.15s, border-bottom-color 0.15s',
            })}
          >
            {label}
          </NavLink>
        ))}
      </nav>

      {/* Right side: API status dot + clock */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>
        {!apiOnline && (
          <span style={{ color: '#ff8800', fontSize: 9, letterSpacing: '0.08em' }}>
            NVD UNAVAILABLE
          </span>
        )}
        {apiOnline ? (
          <span className="blink" style={{
            width: 7, height: 7, borderRadius: '50%',
            background: '#00cc66', display: 'inline-block',
          }} />
        ) : (
          <span style={{
            width: 7, height: 7, borderRadius: '50%',
            background: '#cc4444', display: 'inline-block',
          }} />
        )}
        <span style={{
          color: apiOnline ? '#00cc66' : '#cc4444',
          fontSize: 9,
          fontWeight: 700,
          letterSpacing: '0.1em',
        }}>
          {apiOnline ? 'LIVE' : 'OFFLINE'}
        </span>
        <span style={{
          color: '#666',
          fontSize: 10,
          fontFamily: 'monospace',
          letterSpacing: '0.05em',
        }}>
          {clock}
        </span>
      </div>
    </div>
  );
}
