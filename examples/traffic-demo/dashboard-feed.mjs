// Keep totals for the session and a bounded history for browser clients.
export function dashboardFeed(scope) {
  const clients = new Set();
  const state = {mode:'live', scope, status:'reading', scored:0, flagged:0, unscored:0,
    alerted:0, scanContextFlagged:0, rows:[]};
  let timer;
  const pending = new Set();
  function send(client) {
    if (!client.writableNeedDrain) {
      client.write('data: ' + JSON.stringify(state) + '\n\n');
    } else if (!pending.has(client)) {
      pending.add(client);
      client.once('drain', () => {
        pending.delete(client);
        if (clients.has(client)) send(client);
      });
    }
  }
  function publish() {
    timer = undefined;
    for (const client of clients) send(client);
  }
  return {
    state,
    accept(event) {
      if (event.alerted) state.alerted++;
      if (event.scanContextFlagged) state.scanContextFlagged++;
      if (event.reason) state.unscored++;
      else {
        state.scored++;
        if (event.flagged) state.flagged++;
      }
      state.rows.unshift({...event, id:state.scored + state.unscored});
      if (state.rows.length > 50) state.rows.pop();
      timer ??= setTimeout(publish, 300);
    },
    subscribe(response) {
      response.writeHead(200, {'Content-Type':'text/event-stream', 'Cache-Control':'no-cache'});
      clients.add(response);
      response.once('close', () => {
        clients.delete(response);
        pending.delete(response);
      });
      send(response);
    },
    finish(error) {
      clearTimeout(timer);
      state.status = error ? 'failed' : 'finished';
      if (error) state.error = error.message;
      publish();
    },
  };
}
