import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Loading } from '../components/Chrome';
import { useEndpoint } from '../useApi';
import { plural } from '../lib/format';

/**
 * MITRE ATT&CK for ICS, one column per tactic.
 *
 * Columns run in the order an intrusion unfolds — getting in on the left,
 * physical impact on the right — which is the order the API returns them in.
 * A technique that belongs to several tactics appears in each of their columns,
 * because it genuinely is a step in each of them.
 *
 * Searching dims what does not match instead of removing it, so the shape of
 * the matrix — which tactics are crowded and which are thin — stays readable
 * while you search.
 */
export default function Techniques() {
  const [params, setParams] = useSearchParams();
  const q = params.get('q') || '';
  const picked = params.get('t');
  const [draft, setDraft] = useState(q);

  // Adjust the box during render when the URL's term changes under us (a
  // link, the back button), which is React's documented alternative to
  // syncing state in an effect.
  const [lastQ, setLastQ] = useState(q);
  if (lastQ !== q) {
    setLastQ(q);
    setDraft(q);
  }

  useEffect(() => {
    if (draft === q) return undefined;
    const id = setTimeout(() => {
      const next = new URLSearchParams(params);
      if (draft) next.set('q', draft);
      else next.delete('q');
      setParams(next);
    }, 250);
    return () => clearTimeout(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [draft]);

  const { data, offline } = useEndpoint('/api/mitre-techniques');
  const columns = data?.tactics ?? [];
  const term = q.trim().toLowerCase();

  const all = columns.flatMap(c => c.techniques);
  const selected = all.find(t => t.id === picked) || null;

  const choose = id => {
    const next = new URLSearchParams(params);
    next.set('t', id);
    setParams(next);
  };

  return (
    <>
      <section
        className="on-black"
        style={{
          padding: '32px var(--pad-x) 30px',
          display: 'flex',
          flexWrap: 'wrap',
          justifyContent: 'space-between',
          alignItems: 'flex-end',
          gap: '16px 40px',
        }}
      >
        <div>
          <h1 className="display" style={{ marginBottom: 8 }}>
            {!data
              ? (offline ? 'Techniques unavailable' : 'Loading…')
              : `${data.total} ways to attack a control system`}
          </h1>
          <p style={{ margin: 0, color: 'var(--mute-dark)', maxWidth: '40em' }}>
            MITRE ATT&amp;CK for ICS, in the order an attack unfolds: getting in
            on the left, physical impact on the right.
          </p>
        </div>
        <label className="search-field" style={{ flex: '0 1 360px' }}>
          <span>Search by number or name</span>
          <input
            type="search"
            value={draft}
            onChange={e => setDraft(e.target.value)}
          />
        </label>
      </section>

      <section style={{ padding: '26px var(--pad-x) 40px' }}>
        {!data ? (
          <Loading what="techniques" failed={offline} />
        ) : (
          <>
            <div className="scroll-x">
              <div
                className="tactic-grid"
                style={{ minWidth: Math.max(1240, columns.length * 155) }}
              >
                {columns.map(column => (
                  <div className="tactic-col" key={column.id}>
                    <h2>{column.name}</h2>
                    {column.techniques.map(t => {
                      const on = t.id === picked;
                      const hit = !term ||
                        `${t.id} ${t.name}`.toLowerCase().includes(term);
                      return (
                        <button
                          key={`${column.id}-${t.id}`}
                          type="button"
                          className={
                            on
                              ? 'technique'
                              : hit
                                ? 'technique'
                                : 'technique technique--dim'
                          }
                          aria-pressed={on}
                          onClick={() => choose(t.id)}
                        >
                          <span className="tid">{t.id}</span>
                          <span className="tname">{t.name}</span>
                        </button>
                      );
                    })}
                  </div>
                ))}
              </div>
            </div>

            <p className="lede" style={{ margin: '24px 0 0' }}>
              <strong>
                {selected
                  ? `${selected.id} ${selected.name}`
                  : 'Pick a technique to see its link'}
              </strong>
              {selected && (
                <>
                  {selected.tactics.length > 1 && (
                    <span style={{ color: 'var(--mute)', marginLeft: 12 }}>
                      {plural(selected.tactics.length, 'tactic', 'tactics')}
                    </span>
                  )}
                  <a
                    href={selected.url}
                    rel="noreferrer noopener"
                    style={{
                      textDecoration: 'underline',
                      textUnderlineOffset: 4,
                      marginLeft: 12,
                    }}
                  >
                    Read it on MITRE
                  </a>
                </>
              )}
            </p>
          </>
        )}
      </section>
    </>
  );
}
