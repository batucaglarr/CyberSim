import { COUNTRY_DOTS, LAND, MAP_VIEWBOX } from '../data/mapDots';

/* Where each leader line starts, and where its label sits.
 *
 * `x, y` is a point on the country itself; `tx, ty` is the first baseline of
 * its label, and `anchor` is the SVG text-anchor, so a label to the left of
 * its country reads away from the coastline.
 *
 * Every label is placed clear of the lit dots, and clear of the bounding box
 * of every lit country, so a name never reads as sitting on a country. The
 * Russia label used to start at (640, 20): one line fitted above the dots and
 * the second landed in the middle of them, white on white, which is the one
 * place the knockout cannot rescue. It moves to the empty corner east of
 * Siberia, with its leader line starting further east to keep the line short.
 * Korea's label moves off the right edge, where "Lazarus Group" ran past the
 * 1000-unit viewBox and was clipped.
 *
 * Worst case is two groups per country, each name up to 13 characters, which
 * is a 130x45 box at this size. Check any new position against that box. */
const ORIGINS = {
  RU: { x: 795, y: 50, tx: 866, ty: 34, anchor: 'start' },
  CN: { x: 772, y: 143, tx: 750, ty: 232, anchor: 'middle' },
  IR: { x: 631, y: 126, tx: 600, ty: 200, anchor: 'end' },
  KP: { x: 815, y: 115, tx: 830, ty: 142, anchor: 'start' },
};

const LABEL_LINE_HEIGHT = 21;

/* A label can land on the country it names, and a lit country is drawn white,
 * so white-on-white would be unreadable exactly where it matters most. The
 * name is knocked out of whatever is behind it with a black outline painted
 * under the glyphs — a cartographic knockout, not a glow: no blur, no colour,
 * and nothing is drawn when the text is over empty background. */
const KNOCKOUT = {
  stroke: '#000',
  strokeWidth: 4,
  strokeLinejoin: 'round',
  paintOrder: 'stroke',
};

/**
 * The dotted world map, with the origin countries of groups known to target
 * the selected sector lit white.
 *
 * This is attribution from public reporting, not traffic we observed, and the
 * caption under it says so. There are no attack lines and no ticker: nothing
 * here moves, because nothing here is live.
 *
 * Groups from the same country are stacked under one leader line rather than
 * each getting its own, which keeps the labels legible when a country has
 * several groups — the real data has up to three per country per sector, where
 * separate lines would overlap.
 */
export default function DotMap({ actors = [], sector }) {
  const byCountry = new Map();
  for (const actor of actors) {
    const code = actor.country_code;
    if (!ORIGINS[code]) continue;
    if (!byCountry.has(code)) byCountry.set(code, []);
    byCountry.get(code).push(actor);
  }

  const label = sector
    ? `Dot map of the world. The origin countries of groups known to target ${sector.toLowerCase()} are lit.`
    : 'Dot map of the world with the origin countries of known groups.';

  return (
    <div>
      <svg
        viewBox={MAP_VIEWBOX}
        role="img"
        aria-label={label}
        style={{ width: '100%', height: 'auto', display: 'block' }}
        fill="none"
        strokeLinecap="round"
        strokeWidth="3.4"
      >
        <path d={LAND} stroke="var(--rule-dark)" />
        {Object.entries(COUNTRY_DOTS).map(([code, d]) => (
          <path
            key={code}
            d={d}
            stroke={byCountry.has(code) ? '#ffffff' : 'var(--rule-dark)'}
          />
        ))}
        {[...byCountry.entries()].map(([code, groups]) => {
          const o = ORIGINS[code];
          // The leader line stops just short of the first label line.
          const endX = o.anchor === 'end' ? o.tx + 5 : o.anchor === 'start' ? o.tx - 5 : o.tx;
          const endY = o.anchor === 'middle' ? o.ty - 17 : o.ty - 5;
          return (
            <g key={code}>
              <path d={`M${o.x} ${o.y}L${endX} ${endY}`} stroke="#fff" strokeWidth="1.2" />
              {groups.map((actor, i) => (
                <text
                  key={actor.name}
                  x={o.tx}
                  y={o.ty + i * LABEL_LINE_HEIGHT}
                  textAnchor={o.anchor}
                  fill="#fff"
                  fontSize="17"
                  fontWeight="600"
                  fontFamily="Hanken Grotesk, Arial"
                  {...KNOCKOUT}
                >
                  {actor.name}
                </text>
              ))}
            </g>
          );
        })}
      </svg>
      <p style={{ margin: '10px 0 0', color: 'var(--mute-dark)', fontSize: 14 }}>
        Groups known to target this sector. Lit countries are their attributed
        origins. Reference data, not live traffic.
      </p>
    </div>
  );
}
