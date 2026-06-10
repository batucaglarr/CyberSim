import { BrowserRouter, Routes, Route } from 'react-router-dom';
import './index.css';
import { ApiProvider, useApiData } from './ApiContext';
import Navbar from './components/Navbar';
import Dashboard   from './pages/Dashboard';
import CVEFeed     from './pages/CVEFeed';
import MitrePage   from './pages/MitrePage';
import SectorsPage from './pages/SectorsPage';
import ReportsPage from './pages/ReportsPage';

function Shell() {
  const { stats } = useApiData();
  const apiError  = stats.error;

  return (
    <div style={{ height: '100vh', display: 'flex', flexDirection: 'column', overflow: 'hidden', minHeight: 0 }}>
      <Navbar apiError={apiError} />

      {apiError && (
        <div className="api-banner">
          NVD API unavailable — showing cached data (auto-retry in 60s)
        </div>
      )}

      {/* Routes render into a flex column; Dashboard uses flex:1 to fill,
          scrollable pages use .page class with overflow-y:auto */}
      <Routes>
        <Route path="/"         element={<Dashboard />} />
        <Route path="/cve-feed" element={<CVEFeed />} />
        <Route path="/mitre"    element={<MitrePage />} />
        <Route path="/sectors"  element={<SectorsPage />} />
        <Route path="/reports"  element={<ReportsPage />} />
      </Routes>
    </div>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <ApiProvider>
        <Shell />
      </ApiProvider>
    </BrowserRouter>
  );
}
