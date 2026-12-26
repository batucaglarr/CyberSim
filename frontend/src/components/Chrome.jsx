import { NavLink } from 'react-router-dom';
import { utcTime } from '../lib/format';

const PAGES = [
  { to: '/', label: 'Overview', end: true },
  { to: '/cves', label: 'CVEs' },
  { to: '/sectors', label: 'Sectors' },
  { to: '/techniques', label: 'Techniques' },
  { to: '/reports', label: 'Reports' },
];

export function Header({ syncedAt }) {
  const synced = utcTime(syncedAt);
  return (
    <header className="site-head">
      <strong className="brand">CyberSim</strong>
      <nav className="site-nav" aria-label="Sections">
        {PAGES.map(p => (
          <NavLink key={p.to} to={p.to} end={p.end}>
            {p.label}
          </NavLink>
        ))}
      </nav>
      {/* Says when the data was last pulled, so a stale screen is obvious. */}
      <span className="synced">{synced ? `Synced ${synced}` : 'Not synced yet'}</span>
    </header>
  );
}

/**
 * Shown when our own API cannot be reached.
 *
 * It names CyberSim, not NVD: the dashboard only ever reads from its own
 * database, so an outage here is ours. Blaming NVD would send someone to check
 * a service that is probably fine.
 */
export function OfflineBanner() {
  return (
    <p className="offline" role="status">
      CyberSim cannot reach its server. Showing the last loaded data.
    </p>
  );
}

export function Footer() {
  return (
    <footer className="site-foot">
      <span>
        Vulnerabilities and CVSS from{' '}
        <a href="https://nvd.nist.gov/" rel="noreferrer noopener">NVD</a>.
      </span>
      <span>
        Exploitation from{' '}
        <a
          href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
          rel="noreferrer noopener"
        >
          CISA KEV
        </a>.
      </span>
      <span>
        Exploit chance from{' '}
        <a href="https://www.first.org/epss/" rel="noreferrer noopener">FIRST EPSS</a>.
      </span>
      <span>
        Techniques from{' '}
        <a href="https://attack.mitre.org/matrices/ics/" rel="noreferrer noopener">
          MITRE ATT&amp;CK for ICS
        </a>.
      </span>
    </footer>
  );
}

/** A plain message where a panel would be, while the first load is in flight. */
export function Loading({ what = 'data', failed = false }) {
  /* A request that failed is not still loading. Saying so here, rather than
     rendering the section with nothing in it, keeps empty figures off the
     screen: a zero the server never sent reads as a real count. */
  return (
    <p style={{ margin: 0, color: 'inherit' }}>
      {failed ? `Could not load ${what}.` : `Loading ${what}…`}
    </p>
  );
}
