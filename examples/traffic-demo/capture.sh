#!/bin/sh
# Run inside a private Linux network namespace with only loopback enabled.
set -eu
cd "$(dirname "$0")"
run=$1
ip link set lo up
node_bin=${NODE_BIN:-node}
dump_bin=${TCPDUMP:-tcpdump}
if [ -x .runtime/node_modules/node-linux-x64/bin/node ]; then node_bin=.runtime/node_modules/node-linux-x64/bin/node; fi
if [ -x .capture-tools/usr/bin/tcpdump ]; then
  dump_bin=.capture-tools/usr/bin/tcpdump
  export LD_LIBRARY_PATH="$PWD/.capture-tools/usr/lib/x86_64-linux-gnu"
fi
filter='ip and tcp port 43127'
output="$run/http.pcap"
case "${2:-}" in
  --scenarios) filter='ip and tcp and host 127.0.0.1' ;;
  --stream-scenarios)
    filter='ip and tcp and host 127.0.0.1'
    output=-
    set -- "$run" --scenarios
    ;;
esac
LC_ALL=C "$dump_bin" -Z root -U -n -i lo -s 0 -w "$output" "$filter" 2>"$run/capture.log" &
capture=$!
trap 'kill -INT "$capture" 2>/dev/null || true; wait "$capture" || true' EXIT
for i in $(seq 1 100); do
  grep -q 'listening on' "$run/capture.log" && break
  kill -0 "$capture" || { cat "$run/capture.log" >&2; exit 1; }
  sleep .05
done
grep -q 'listening on' "$run/capture.log"
shift
"$node_bin" server.mjs --exercise "$@" > "$run/requests.jsonl"
sleep 1.2

