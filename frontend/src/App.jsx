import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import './index.css';
import { Footer, Header, OfflineBanner } from './components/Chrome';
import { useEndpoint, useOffline } from './useApi';
import Overview from './pages/Overview';
import Cves from './pages/Cves';
import Sector from './pages/Sector';
import Techniques from './pages/Techniques';
import Reports from './pages/Reports';

/**
 * Five real routes, each with its own URL. The browser's back button and a
 * refresh both work because nothing here is a scroll anchor or a tab state —
 * the sector you are looking at and the filters you set live in the URL, so a
 * link to what you are seeing is just the address bar.
 */
function Shell() {
  // One shared poll for the sync time and the reachability of our own server.
  const health = useEndpoint('/api/health');
  // True as soon as any request fails, not just the health poll.
  const offline = useOffline();

  return (
    <div className="page">
      <Header syncedAt={health.data?.last_sync_at} />
      {offline && <OfflineBanner />}
      <main>
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/cves" element={<Cves />} />
          <Route path="/sectors" element={<Navigate to="/sectors/energy" replace />} />
          <Route path="/sectors/:sector" element={<Sector />} />
          <Route path="/techniques" element={<Techniques />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="*" element={<NotFound />} />
        </Routes>
      </main>
      <Footer />
    </div>
  );
}

function NotFound() {
  return (
    <section style={{ padding: '40px var(--pad-x)' }}>
      <h1 className="display">Nothing here</h1>
      <p className="lede">
        That address does not match a page. <a className="text-link" href="/">Back to the overview</a>
      </p>
    </section>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <Shell />
    </BrowserRouter>
  );
}
