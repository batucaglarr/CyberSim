import PanelA from '../components/PanelA';
import PanelB from '../components/PanelB';
import PanelC from '../components/PanelC';
import PanelD from '../components/PanelD';
import PanelE from '../components/PanelE';
import PanelF from '../components/PanelF';
import { useApiData } from '../ApiContext';

export default function Dashboard() {
  const { stats, cves, risk, mitre } = useApiData();

  return (
    <div style={{
      flex: 1,
      display: 'grid',
      gridTemplateColumns: '190px 1fr 190px',
      gridTemplateRows: '1fr 1fr',
      gap: '1px',
      background: '#111',
      overflow: 'hidden',
      minHeight: 0,
    }}>
      <PanelA stats={stats.data}  loading={stats.loading} />
      <PanelB stats={stats.data}  risk={risk.data}  loading={stats.loading || risk.loading} />
      <PanelC cves={cves.data}    loading={cves.loading} />
      <PanelD risk={risk.data}    mitre={mitre.data} loading={risk.loading || mitre.loading} />
      <PanelE />
      <PanelF stats={stats.data}  loading={stats.loading} />
    </div>
  );
}
