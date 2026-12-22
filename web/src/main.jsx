import { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';

const day = (t) => (t ? new Date(t).toLocaleDateString(undefined, { dateStyle: 'medium' }) : '—');
const when = (t) => (t ? new Date(t).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—');
const band = (s) => (s >= 70 ? 'high' : s >= 40 ? 'medium' : s > 0 ? 'low' : 'none');
const SEV = { 'known bad': 'critical', suspicious: 'high', 'weak signal': 'low', unknown: 'none', allowlisted: 'allowlisted', invalid: 'invalid' };
const defang = (kind, v) => (['ip', 'cidr', 'domain', 'url', 'email'].includes(kind) ? v.replace(/^http/, 'hxxp').replaceAll('.', '[.]') : v);
const get = (u) => fetch(u).then((r) => { if (!r.ok) throw new Error(); return r.json(); });

function Check() {
  const [text, setText] = useState('');
  const [res, setRes] = useState(null);
  const run = () => fetch('/api/check', { method: 'POST', headers: { 'X-ThreatIntel': '1', 'Content-Type': 'application/json' },
    body: JSON.stringify({ values: text.split(/[\s,]+/).filter(Boolean) }) }).then((r) => r.json()).then(setRes);
  return (
    <section className="card check">
      <h2>Check values</h2>
      <textarea value={text} onChange={(e) => setText(e.target.value)} placeholder="Paste addresses, domains, links or hashes (defanged is fine)" aria-label="Values to check" />
      <button onClick={run} disabled={!text.trim()}>Check</button>
      {res && <ul className="results">{res.map((r, i) => (
        <li key={i}><span className={`sev ${SEV[r.verdict]}`}>{r.verdict}</span> <code>{r.defanged || r.value}</code> <span className="muted">score {r.score}</span>
          {r.reasons.length > 0 && <ul className="why">{r.reasons.map((w) => <li key={w}>{w}</li>)}</ul>}</li>))}</ul>}
    </section>
  );
}

function Detail({ id, onPick }) {
  const [d, setD] = useState(null);
  useEffect(() => { setD(null); get(`/api/indicators/${id}`).then(setD).catch(() => {}); }, [id]);
  if (!d) return <section className="card"><p className="muted">Loading…</p></section>;
  return (
    <section className="card">
      <h2><code>{d.defanged}</code></h2>
      <div className="kv">
        <span className="muted">Kind</span><span>{d.kind}</span>
        <span className="muted">Score</span><span className={`score ${d.band}`}>{d.score} ({d.band})</span>
        <span className="muted">Status</span><span>{d.status}{d.note ? ` · ${d.note}` : ''}</span>
        <span className="muted">First / last</span><span>{day(d.first_seen)} → {day(d.last_seen)}</span>
        {d.tags.length > 0 && <><span className="muted">Tags</span><span className="chips">{d.tags.map((t) => <span key={t}>{t}</span>)}</span></>}
        {d.assets.length > 0 && <><span className="muted">Seen on</span><span>{d.assets.join(', ')}</span></>}
        {(d.context.signs || []).length > 0 && <><span className="muted">Signs</span><span>{d.context.signs.join('; ')}</span></>}
      </div>
      <h2 style={{ marginTop: 12 }}>Related</h2>
      {d.related.length ? <table><tbody>{d.related.map((r) => (
        <tr key={`${r.id}${r.relation}${r.direction}`} className="pick" onClick={() => onPick(r.id)}>
          <td className="muted">{r.direction === 'out' ? r.relation : `← ${r.relation}`}</td><td><code>{defang(r.kind, r.value)}</code></td><td className={`score ${band(r.score)}`}>{r.score}</td></tr>))}</tbody></table>
        : <p className="muted">Nothing related yet.</p>}
      <h2 style={{ marginTop: 12 }}>Sightings ({d.sightingsList.length})</h2>
      <div className="scroll"><table><thead><tr><th>When</th><th>Source</th><th>Conf.</th><th>Where</th></tr></thead>
        <tbody>{d.sightingsList.map((s, i) => <tr key={i}><td>{when(s.at)}</td><td>{s.source}{s.report ? <div className="muted">{s.report}</div> : null}</td><td>{s.confidence}</td><td>{s.asset || s.note || ''}</td></tr>)}</tbody></table></div>
    </section>
  );
}

function App() {
  const [s, setS] = useState(null);
  const [rows, setRows] = useState([]);
  const [error, setError] = useState('');
  const [q, setQ] = useState('');
  const [kind, setKind] = useState('');
  const [bandF, setBand] = useState('');
  const [pick, setPick] = useState(null);
  const load = () => Promise.all([get('/api/status'), get(`/api/indicators?q=${encodeURIComponent(q)}&kind=${kind}&band=${bandF}`)])
    .then(([st, list]) => { setS(st); setRows(list); setError(''); }).catch(() => setError('The dashboard needs the local server: python -m threatintel serve'));
  useEffect(() => { load(); const t = setInterval(load, 10000); return () => clearInterval(t); }, [q, kind, bandF]);
  if (error) return <main className="wrap"><h1>🕵️ ThreatIntel</h1><p className="err">{error}</p></main>;
  if (!s) return <main className="wrap"><p>Loading…</p></main>;
  return (
    <main className="wrap">
      <header><h1>🕵️ ThreatIntel</h1><p className="muted">{s.total} indicators from {s.sources.length} sources · {s.allowlisted} allowlist entries</p></header>
      <div className="tiles">
        <div><b>{s.byBand.high}</b><span>known bad (70+)</span></div><div><b>{s.byBand.medium}</b><span>suspicious (40–69)</span></div>
        <div><b>{s.byBand.low}</b><span>weak signals</span></div><div><b>{s.expired}</b><span>expired</span></div>
      </div>
      <div className="cols">
        <div style={{ display: 'grid', gap: 16, alignContent: 'start' }}>
          <Check />
          <section className="card">
            <h2>Indicators</h2>
            <div className="filters">
              <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search value or tag" aria-label="Search" />
              <select value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Kind"><option value="">all kinds</option>{Object.keys(s.byKind).map((k) => <option key={k}>{k}</option>)}</select>
              <select value={bandF} onChange={(e) => setBand(e.target.value)} aria-label="Score"><option value="">any score</option><option>high</option><option>medium</option><option>low</option></select>
            </div>
            <div className="scroll"><table><thead><tr><th>Score</th><th>Kind</th><th>Value</th><th>Last seen</th></tr></thead>
              <tbody>{rows.map((r) => (
                <tr key={r.id} className={`pick ${pick === r.id ? 'on' : ''}`} onClick={() => setPick(r.id)}>
                  <td className={`score ${r.band}`}>{r.score}</td><td>{r.kind}</td><td><code>{defang(r.kind, r.value)}</code>{r.status !== 'active' && <span className="tag">{r.status}</span>}</td><td>{day(r.last_seen)}</td></tr>))}</tbody></table>
              {rows.length === 0 && <p className="muted">No indicators match.</p>}</div>
          </section>
        </div>
        <div style={{ display: 'grid', gap: 16, alignContent: 'start' }}>
          {pick ? <Detail id={pick} onPick={setPick} /> : <section className="card"><p className="muted">Pick an indicator to see its sightings and what it's related to.</p></section>}
          <section className="card"><h2>Sources</h2><table><thead><tr><th>Source</th><th>Trust</th><th>Sightings</th><th>Latest</th></tr></thead>
            <tbody>{s.sources.map((x) => <tr key={x.name}><td>{x.name}</td><td>{x.reliability}</td><td>{x.sightings}</td><td>{day(x.last)}</td></tr>)}</tbody></table></section>
        </div>
      </div>
    </main>
  );
}
createRoot(document.getElementById('root')).render(<App />);
