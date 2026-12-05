const h = React.createElement;
function App() {
  const [rows, setRows] = React.useState([]);
  const [message, setMessage] = React.useState('Loading results…');
  async function refresh() {
    try {
      const response = await fetch('/api/results');
      if (!response.ok) throw Error('Unable to load results.');
      const data = await response.json();
      setRows(data);
      setMessage(data.length ? data.length + ' completed TCP flows · ' + data.filter(row => row.flagged).length + ' flagged' : 'Run the capture demo to see its first decisions.');
    } catch (error) { setMessage(error.message); }
  }
  React.useEffect(() => { refresh(); }, []);
  return h(React.Fragment, null, h('h1', null, 'Local traffic capture'),
    h('p', {'aria-live':'polite'}, message), h('button', {onClick:refresh}, 'Refresh results'),
    rows.length > 0 && h('div', {className:'scroll'}, h('table', null,
      h('thead', null, h('tr', null, ...['HTTP request','Client port','Packets','Score','Decision'].map(label => h('th', {key:label}, label)))),
      h('tbody', null, rows.map(row => h('tr', {key:row.clientPort},
        h('td', null, h('code', null, 'GET ' + row.path)), h('td', null, row.clientPort), h('td', null, row.packets),
        h('td', null, row.score.toFixed(4)), h('td', {className:row.flagged ? 'flag' : ''}, row.flagged ? 'Flagged' : 'Unflagged')))))));
}
ReactDOM.createRoot(document.getElementById('root')).render(h(App));
