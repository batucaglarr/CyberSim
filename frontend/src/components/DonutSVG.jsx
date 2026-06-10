export default function DonutSVG({ segments, size = 64, stroke = 14 }) {
  const r = (size - stroke) / 2;
  const circ = 2 * Math.PI * r;
  const rawTotal = segments.reduce((s, x) => s + x.value, 0);

  // All values are zero — render a single gray ring
  if (rawTotal === 0) {
    return (
      <svg width={size} height={size} style={{ transform: 'rotate(-90deg)', flexShrink: 0 }}>
        <circle cx={size/2} cy={size/2} r={r} fill="none" stroke="#333" strokeWidth={stroke} />
      </svg>
    );
  }

  const total = rawTotal;
  let offset = 0;
  const arcs = segments.map(seg => {
    const dash = (seg.value / total) * circ;
    const gap = circ - dash;
    const arc = { ...seg, dash, gap, offset };
    offset += dash;
    return arc;
  });

  return (
    <svg width={size} height={size} style={{ transform: 'rotate(-90deg)', flexShrink: 0 }}>
      <circle cx={size/2} cy={size/2} r={r} fill="none" stroke="#222" strokeWidth={stroke} />
      {arcs.map((a, i) => (
        <circle
          key={i}
          cx={size/2} cy={size/2} r={r}
          fill="none"
          stroke={a.color}
          strokeWidth={stroke}
          strokeDasharray={`${a.dash} ${a.gap}`}
          strokeDashoffset={-a.offset}
        />
      ))}
    </svg>
  );
}
