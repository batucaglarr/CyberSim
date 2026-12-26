import { useEffect, useRef, useState } from 'react';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';
import worldGeo from '../assets/world.geo.json';

const SEV_COLOR    = { critical: '#cc4444', high: '#ff8800', medium: '#ccaa00', low: '#00cc66' };
const SECTOR_COLOR = { Energy: '#ff8800', Finance: '#cc4444', Water: '#00aacc', Telecom: '#ccaa00' };
const SECTORS      = ['All', 'Energy', 'Water', 'Finance', 'Telecom'];

const APT_ACTORS = [
  {
    name: 'APT28 (Fancy Bear)', country: 'Russia',
    lat: 55.75, lng: 37.62, severity: 'critical',
    sectors: ['Energy', 'Finance', 'Telecom'],
    cves: ['CVE-2023-23397', 'CVE-2022-30190'],
    targets: [[51.5, 10.0], [38.9, -77.0], [48.8, 2.3]],
  },
  {
    name: 'APT41 (Winnti)', country: 'China',
    lat: 39.90, lng: 116.40, severity: 'critical',
    sectors: ['Finance', 'Telecom'],
    cves: ['CVE-2021-44228', 'CVE-2021-26855'],
    targets: [[38.9, -77.0], [35.7, 139.7], [37.5, 127.0]],
  },
  {
    name: 'APT33 (Elfin)', country: 'Iran',
    lat: 35.69, lng: 51.39, severity: 'high',
    sectors: ['Energy', 'Water'],
    cves: ['CVE-2023-36884', 'CVE-2022-47966'],
    targets: [[25.0, 45.0], [51.5, 10.0], [38.9, -77.0]],
  },
  {
    name: 'Lazarus Group', country: 'N. Korea',
    lat: 39.02, lng: 125.75, severity: 'high',
    sectors: ['Finance', 'Telecom'],
    cves: ['CVE-2022-0609', 'CVE-2021-3156'],
    targets: [[38.9, -77.0], [51.5, -0.1], [35.7, 139.7]],
  },
  {
    name: 'Sandworm', country: 'Russia',
    lat: 48.37, lng: 31.16, severity: 'critical',
    sectors: ['Energy', 'Water'],
    cves: ['CVE-2022-43939', 'CVE-2023-27997'],
    targets: [[52.5, 13.4], [51.5, 10.0], [50.4, 30.5]],
  },
  {
    name: 'Volt Typhoon', country: 'China',
    lat: 31.22, lng: 121.46, severity: 'high',
    sectors: ['Energy', 'Water', 'Telecom'],
    cves: ['CVE-2023-20198', 'CVE-2022-26134'],
    targets: [[38.9, -77.0], [21.3, -157.8], [51.5, 10.0]],
  },
  {
    name: 'Kimsuky', country: 'N. Korea',
    lat: 38.5, lng: 128.0, severity: 'high',
    sectors: ['Energy', 'Finance'],
    cves: ['CVE-2022-41082', 'CVE-2021-26858'],
    targets: [[37.5, 127.0], [38.9, -77.0], [51.5, -0.1]],
  },
  {
    name: 'Turla', country: 'Russia',
    lat: 53.9, lng: 27.5, severity: 'critical',
    sectors: ['Telecom', 'Finance'],
    cves: ['CVE-2023-23397', 'CVE-2020-0688'],
    targets: [[51.5, -0.1], [48.8, 2.3], [52.5, 13.4]],
  },
];

// Critical infrastructure target regions
const TARGET_REGIONS = [
  { name: 'US East Coast',    lat: 38.9,  lng: -77.0,   sector: 'Finance'  },
  { name: 'Western Europe',   lat: 51.5,  lng: 10.0,    sector: 'Energy'   },
  { name: 'London',           lat: 51.5,  lng: -0.1,    sector: 'Finance'  },
  { name: 'Paris',            lat: 48.8,  lng: 2.3,     sector: 'Finance'  },
  { name: 'Berlin',           lat: 52.5,  lng: 13.4,    sector: 'Energy'   },
  { name: 'Middle East Grid', lat: 25.0,  lng: 45.0,    sector: 'Energy'   },
  { name: 'Tokyo',            lat: 35.7,  lng: 139.7,   sector: 'Finance'  },
  { name: 'Seoul',            lat: 37.5,  lng: 127.0,   sector: 'Finance'  },
  { name: 'Hawaii Telecom',   lat: 21.3,  lng: -157.8,  sector: 'Telecom'  },
  { name: 'Ukraine Grid',     lat: 50.4,  lng: 30.5,    sector: 'Energy'   },
];

// Build live ticker events from actors → targets
const TICKER_EVENTS = APT_ACTORS.flatMap(apt =>
  apt.targets.map((t, i) => {
    const region = TARGET_REGIONS.find(r =>
      Math.abs(r.lat - t[0]) < 6 && Math.abs(r.lng - t[1]) < 16
    );
    return {
      actor: apt.name.split(' ')[0],
      target: region?.name ?? 'Unknown Region',
      sector: apt.sectors[i % apt.sectors.length],
      severity: apt.severity,
    };
  })
);

// Lift midpoint for a visual arc curve
function arcMid(lat1, lng1, lat2, lng2) {
  const dist = Math.sqrt((lat2 - lat1) ** 2 + (lng2 - lng1) ** 2);
  return [(lat1 + lat2) / 2 + dist * 0.22, (lng1 + lng2) / 2];
}

function pulseIcon(color, sz = 22) {
  return L.divIcon({
    className: '',
    html: `<div style="position:relative;width:${sz}px;height:${sz}px;">
      <div style="position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);
        width:${sz * 0.4}px;height:${sz * 0.4}px;border-radius:50%;
        background:${color};box-shadow:0 0 8px ${color};"></div>
      <div style="position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);
        width:${sz}px;height:${sz}px;border-radius:50%;
        border:1.5px solid ${color};opacity:0.55;
        animation:pulse-ring 2s ease-out infinite;"></div>
    </div>`,
    iconSize: [sz, sz],
    iconAnchor: [sz / 2, sz / 2],
  });
}

function targetIcon(color) {
  return L.divIcon({
    className: '',
    html: `<div style="position:relative;width:14px;height:14px;">
      <div style="width:14px;height:14px;border-radius:50%;border:1.5px solid ${color};opacity:0.45;"></div>
      <div style="position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);
        width:4px;height:4px;border-radius:50%;background:${color};opacity:0.6;"></div>
    </div>`,
    iconSize: [14, 14],
    iconAnchor: [7, 7],
  });
}

export default function PanelE() {
  const mapRef      = useRef(null);
  const instanceRef = useRef(null);
  const markersRef  = useRef([]);   // [{marker, sectors, type}]
  const arcsRef     = useRef([]);   // [{arc, sectors}]
  const [activeSector, setActiveSector] = useState('All');
  const [tickerIdx, setTickerIdx]       = useState(0);

  // Cycle ticker every 3s
  useEffect(() => {
    const id = setInterval(() => setTickerIdx(i => (i + 1) % TICKER_EVENTS.length), 3000);
    return () => clearInterval(id);
  }, []);

  // Build map once
  useEffect(() => {
    if (!mapRef.current || instanceRef.current) return;

    const map = L.map(mapRef.current, {
      center: [22, 15], zoom: 2,
      zoomControl: false, attributionControl: false,
      minZoom: 1, maxZoom: 6,
    });

    // Self-contained vector basemap: a bundled simplified world-countries
    // GeoJSON styled to match the dashboard — dark fill, thin muted borders, no
    // labels. No external tiles, no API key, no rate limit. interactive:false so
    // country polygons never steal clicks/hover from the threat markers above.
    L.geoJSON(worldGeo, {
      interactive: false,
      style: {
        fillColor: '#161b22',
        fillOpacity: 1,
        color: '#2a303b',
        weight: 0.6,
        opacity: 1,
      },
    }).addTo(map);

    // Target region markers
    TARGET_REGIONS.forEach(r => {
      const col = SECTOR_COLOR[r.sector] || '#666';
      const m = L.marker([r.lat, r.lng], { icon: targetIcon(col) }).addTo(map);
      m.bindTooltip(r.name, {
        permanent: false, direction: 'top',
        className: 'apt-tt',
      });
      markersRef.current.push({ marker: m, sectors: [r.sector], type: 'target' });
    });

    // APT actor markers + arcs
    APT_ACTORS.forEach(apt => {
      const col = SEV_COLOR[apt.severity] || '#999';
      const m = L.marker([apt.lat, apt.lng], { icon: pulseIcon(col) }).addTo(map);

      const sectorsHtml = apt.sectors
        .map(s => `<span style="color:${SECTOR_COLOR[s] || '#888'};font-size:9px;">${s}</span>`)
        .join('<span style="color:#333;margin:0 2px">·</span>');

      m.bindPopup(`
        <div style="background:#1c1c1c;color:#ccc;font-family:'Segoe UI',sans-serif;font-size:11px;min-width:195px;padding:2px;">
          <div style="display:flex;align-items:center;gap:7px;margin-bottom:5px;">
            <div style="width:9px;height:9px;border-radius:50%;background:${col};box-shadow:0 0 5px ${col};flex-shrink:0;"></div>
            <span style="color:${col};font-weight:700;font-size:12px;">${apt.name}</span>
          </div>
          <div style="color:#444;font-size:8px;letter-spacing:0.12em;margin-bottom:4px;">${apt.country.toUpperCase()}</div>
          <div style="margin-bottom:6px;">${sectorsHtml}</div>
          <div style="border-top:1px solid #2a2a2a;padding-top:5px;">
            <div style="color:#333;font-size:8px;letter-spacing:0.1em;margin-bottom:3px;">LINKED CVEs</div>
            ${apt.cves.map(c => `<div style="color:#00aacc;font-family:monospace;font-size:9px;">${c}</div>`).join('')}
          </div>
        </div>`, { className: 'apt-popup', maxWidth: 230 });

      markersRef.current.push({ marker: m, sectors: apt.sectors, type: 'actor' });

      // Arcs to targets
      apt.targets.forEach(([tlat, tlng]) => {
        const [mlat, mlng] = arcMid(apt.lat, apt.lng, tlat, tlng);
        const arc = L.polyline(
          [[apt.lat, apt.lng], [mlat, mlng], [tlat, tlng]],
          { color: col, weight: 1, opacity: 0.38, dashArray: '5 7', className: 'attack-arc' }
        ).addTo(map);
        arcsRef.current.push({ arc, sectors: apt.sectors });
      });
    });

    // Legend
    const legend = L.control({ position: 'bottomleft' });
    legend.onAdd = () => {
      const div = L.DomUtil.create('div');
      div.innerHTML = `
        <div style="background:#141414ee;border:1px solid #252525;padding:7px 10px;
          font-family:'Segoe UI',sans-serif;font-size:9px;color:#666;line-height:1.9;">
          <div style="color:#333;letter-spacing:0.12em;margin-bottom:4px;">THREAT LEVEL</div>
          ${Object.entries(SEV_COLOR).map(([s, c]) =>
            `<div style="display:flex;align-items:center;gap:5px;">
              <div style="width:7px;height:7px;border-radius:50%;background:${c};box-shadow:0 0 4px ${c};"></div>
              <span style="color:${c};text-transform:capitalize;">${s}</span>
            </div>`).join('')}
          <div style="border-top:1px solid #222;margin-top:5px;padding-top:5px;color:#333;">
            <div style="display:flex;align-items:center;gap:5px;">
              <div style="width:12px;border-top:1px dashed #444;"></div>
              <span>Attack vector</span>
            </div>
            <div style="display:flex;align-items:center;gap:5px;margin-top:3px;">
              <div style="width:8px;height:8px;border-radius:50%;border:1.5px solid #555;opacity:0.5;"></div>
              <span>Target region</span>
            </div>
          </div>
        </div>`;
      return div;
    };
    legend.addTo(map);

    instanceRef.current = map;
    return () => {
      map.remove();
      instanceRef.current = null;
      markersRef.current = [];
      arcsRef.current = [];
    };
  }, []);

  // Apply sector filter — fade non-matching markers and arcs
  useEffect(() => {
    markersRef.current.forEach(({ marker, sectors }) => {
      const vis = activeSector === 'All' || sectors.includes(activeSector);
      marker.setOpacity(vis ? 1 : 0.07);
    });
    arcsRef.current.forEach(({ arc, sectors }) => {
      const vis = activeSector === 'All' || sectors.includes(activeSector);
      arc.setStyle({ opacity: vis ? 0.38 : 0.03 });
    });
  }, [activeSector]);

  const ev = TICKER_EVENTS[tickerIdx] ?? TICKER_EVENTS[0];
  const evCol = SEV_COLOR[ev?.severity] || '#666';

  return (
    <div className="panel" style={{ padding: 0, display: 'flex', flexDirection: 'column' }}>
      <style>{`
        .leaflet-container{background:#0b0e14!important;}
        .leaflet-popup-content-wrapper{background:#1c1c1c!important;border:1px solid #2a2a2a!important;border-radius:0!important;box-shadow:none!important;padding:0!important;}
        .leaflet-popup-tip{background:#1c1c1c!important;}
        .leaflet-popup-content{margin:8px!important;}
        .apt-tt{background:#111!important;border:1px solid #2a2a2a!important;border-radius:0!important;color:#666!important;font-size:9px!important;padding:2px 6px!important;box-shadow:none!important;}
        @keyframes pulse-ring{0%{transform:translate(-50%,-50%) scale(0.5);opacity:0.8}100%{transform:translate(-50%,-50%) scale(2.2);opacity:0}}
        @keyframes dash-flow{to{stroke-dashoffset:-24}}
        .attack-arc{animation:dash-flow 1.5s linear infinite;}
      `}</style>

      {/* Sector filter — normal flow, above map so Leaflet can't block it */}
      <div style={{
        display: 'flex', gap: 3, padding: '5px 8px',
        background: '#0a0a0a', borderBottom: '1px solid #181818',
        flexShrink: 0, flexWrap: 'wrap',
      }}>
        {SECTORS.map(s => {
          const active = activeSector === s;
          const col = SECTOR_COLOR[s] || '#aaa';
          return (
            <button key={s} onClick={() => setActiveSector(s)} style={{
              background: active ? `${col}28` : 'transparent',
              border: `1px solid ${active ? col : '#2a2a2a'}`,
              color: active ? col : '#444',
              padding: '2px 9px', fontSize: 9, cursor: 'pointer',
              fontWeight: active ? 700 : 400, letterSpacing: '0.07em',
            }}>{s}</button>
          );
        })}
        <span style={{ marginLeft: 'auto', fontSize: 9, color: '#2a2a2a', alignSelf: 'center' }}>
          {APT_ACTORS.filter(a => activeSector === 'All' || a.sectors.includes(activeSector)).length} actors
        </span>
      </div>

      {/* Map */}
      <div ref={mapRef} className="map-wrap" style={{ flex: 1, minHeight: 0 }} />

      {/* Live attack ticker */}
      <div style={{
        background: '#0a0a0a', borderTop: '1px solid #181818',
        padding: '3px 10px', display: 'flex', alignItems: 'center', gap: 8,
        fontSize: 9, flexShrink: 0, height: 22,
      }}>
        <span style={{ color: '#cc4444', fontSize: 8, fontWeight: 700, animation: 'blink 1.2s infinite' }}>●</span>
        <span style={{ color: '#333', letterSpacing: '0.12em', flexShrink: 0 }}>LIVE</span>
        <span style={{ color: evCol, fontWeight: 700, flexShrink: 0 }}>{ev?.actor}</span>
        <span style={{ color: '#2a2a2a' }}>──▶</span>
        <span style={{ color: '#555', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{ev?.target}</span>
        <span style={{
          marginLeft: 'auto', flexShrink: 0,
          background: `${evCol}22`, color: evCol,
          padding: '1px 5px', fontSize: 8, fontWeight: 700,
        }}>{ev?.sector}</span>
      </div>
    </div>
  );
}
