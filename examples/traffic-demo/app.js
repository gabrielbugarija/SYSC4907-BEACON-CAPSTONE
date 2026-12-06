const h = React.createElement;

function Results({headers, rows}) {
  return h('div', {className:'scroll'}, h('table', null,
    h('thead', null, h('tr', null, headers.map(label => h('th', {key:label}, label)))),
    h('tbody', null, rows.map(({key, cells, flagged}) =>
      h('tr', {key}, cells.map((value, i) => h('td', {
        key:headers[i], className:flagged && i === cells.length - 1 ? 'flag' : '',
      }, value)))))));
}

function App() {
  const [saved, setSaved] = React.useState([]);
  const [live, setLive] = React.useState(null);
  const [message, setMessage] = React.useState('Loading results…');
  async function refresh() {
    try {
      const response = await fetch('/api/results');
      if (!response.ok) throw Error('Unable to load results.');
      const rows = await response.json();
      setSaved(rows);
      setMessage(rows.length ? rows.length + ' completed TCP flows · ' +
        rows.filter(row => row.flagged).length + ' flagged' : 'Run a capture to see decisions.');
    } catch (err) { setMessage(err.message); }
  }
  React.useEffect(() => {
    let feed, active = true;
    async function connect() {
      const response = await fetch('/api/capture');
      if (!response.ok) throw Error('Unable to read capture status.');
      const state = await response.json();
      if (!active) return;
      if (state.mode !== 'live') { await refresh(); return; }
      setLive(state);
      if (state.status !== 'reading') return;
      feed = new EventSource('/api/events');
      feed.onmessage = event => {
        const next = JSON.parse(event.data);
        setMessage('');
        setLive(next);
        if (next.status !== 'reading') feed.close();
      };
      feed.onerror = () => setMessage('Reconnecting to the capture…');
    }
    connect().catch(err => { if (active) setMessage(err.message); });
    return () => { active = false; feed?.close(); };
  }, []);
  if (live) {
    return h(React.Fragment, null, h('h1', null, live.scope === 'horizontal-scan' ? 'Horizontal scan detection' : 'Network traffic'),
      h('p', {'aria-live':'polite'}, 'Capture ' + live.status + ' · ' + live.scored +
        ' flow scores · ' + live.alerted + ' alerts · ' + live.flagged + ' flow model flags · ' +
        live.scanContextFlagged + ' scan model flags · ' + live.unscored + ' missing flow scores'),
      live.error && h('p', {role:'alert'}, live.error),
      message.startsWith('Reconnecting') && h('p', null, message),
      h('h2', null, 'Latest flows'),
      h(Results, {headers:['Source','Destination','Packets','Flow score','Flow decision','Scan score','Alert'],
        rows:live.rows.map(r => ({key:r.id, flagged:r.alerted, cells:[
          r.source + ':' + r.sourcePort, r.destination + ':' + r.destinationPort,
          r.packets, r.score?.toFixed(4) ?? '—', r.reason ? 'Unscored · ' + r.reason :
            (r.flagged ? 'Flagged' : 'Unflagged'),
          r.scanScore?.toFixed(4) ?? '—',
          r.alerted === null ? 'Undetermined' : r.alerted ? 'Yes' : 'No',
        ]}))}));
  }
  return h(React.Fragment, null, h('h1', null, 'Local traffic capture'),
    h('p', {'aria-live':'polite'}, message), h('button', {onClick:refresh}, 'Refresh results'),
    saved.length > 0 && h(Results, {headers:['HTTP request','Client port','Packets','Score','Decision'],
      rows:saved.map(r => ({key:r.clientPort, flagged:r.flagged, cells:[
        'GET ' + r.path, r.clientPort, r.packets, r.score.toFixed(4), r.flagged ? 'Flagged' : 'Unflagged',
      ]}))}));
}
ReactDOM.createRoot(document.getElementById('root')).render(h(App));
