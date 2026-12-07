# BEACON local HTTP traffic demo

The horizontal scan demo includes a trained scan model, a held-out packet capture walkthrough, and a ledger of the flows it flags and misses. [Run the scan demo](SCAN-DEMO.md)

## Import the monitor in a Node host

Install the trusted BEACON scorer and Scapy in a Python 3.11+ environment. Point `BEACON_PYTHON` at that interpreter. In a separate Node project, run `npm install /path/to/BEACON/examples/traffic-demo` to install the local adapter. Start one consumer per capture stream when the host starts.

```js
import { scoreCapture } from '@beacon/flow-monitor';

// Supply a Node Readable carrying binary PCAP bytes from your interface collector.
for await (const event of scoreCapture(process.stdin)) {
  if (event.alerted) console.warn('Network alert', event);
  else if (event.reason) console.info('Unscored flow', event);
  else console.log(event.source, event.destination, event.score);
}
```

Each decision includes ports, timestamps in microseconds, packet count, termination and the frozen model score. Supply an `AbortSignal` as `{signal}` to stop a session. Each consumer owns one extractor and one persistent scorer. A capture collector needs visibility of the interface serving the app.

`score` and `flagged` come from the trial02 flow model. The horizontal scan classifier returns `scanScore` and `scanContextFlagged`. It uses the number of distinct destinations the source has contacted in the last 60 seconds, the number on the same service, and whether the responder sent a SYN+ACK. It needs a sensor that can see one source contacting multiple destinations. The connection qualifies for a nonzero scan score once that source contacts at least two destinations on its service. Both scores are detector outputs, and the scan score uses balanced training classes.

By default, `alerted` is true if either model raises an alert. For the horizontal-scan demo, pass `{scope: 'horizontal-scan'}` to `scoreCapture` or add `--horizontal-scan` to the dashboard or monitor command. This sets `alerted` from the scan model alone and keeps the broad flow score visible for comparison. A null alert means the selected detector lacked an input. The scan classifier can evaluate a connection with an opening SYN even when the broad model has insufficient coverage. Capture truncation can hide a SYN+ACK the classifier would otherwise observe.

From this checkout, install the demo dependencies with `npm ci`. Run `npm run test:live` to capture 48 ordinary app and socket connections in a private namespace and verify the host reports each decision while the input stream is still open. The test saves the capture, request log and matched report in a new `runs/live-*` directory.

To watch another capture on Linux, pipe binary PCAP output from the collector into the demo. For example, to observe an application on loopback port 3000, run the following and open [the dashboard](http://127.0.0.1:43127).

```sh
tcpdump -U -s 0 -i lo -w - 'ip and tcp port 3000' | node server.mjs --capture-stdin
```

For a saved capture, run `node server.mjs --capture-file PATH` to use the dashboard or `node monitor.mjs PATH` for one JSON record per line. The dashboard keeps the latest 50 records and session-wide totals. The monitor follows unfragmented IPv4/TCP and emits a decision on reset, completed close, or 120 seconds of inactivity after an observed opening SYN. Capture boundaries, incomplete reused connections and the shared 65,536-segment budget can produce explicit unscored records. Other protocols and IP fragments are outside coverage.

## Local HTTP regression

From this directory, run `npm test` to generate traffic and score it. Run `npm start` and open [the React dashboard](http://127.0.0.1:43127) to inspect the latest successful run. Refresh results after running another test.

The test launches the same Node app in a temporary Linux network namespace. A Node client fetches the HTML, JavaScript assets, health endpoint and results endpoint over six separate loopback TCP connections. tcpdump captures the demo port. The exporter matches each successful response to its captured connection by client port, checks for the opening SYN followed by a reset or a FIN in each direction, and converts the packets into flow features. Node sends the six records to one installed Python BEACON worker and validates its replies. Each run retains the pcap, capture log, requests, feature records and decisions under `runs/`.

## Setup

For offline packet-level scoring of the three CIC-IDS2017 Thursday web families, put the original Thursday capture in `runs/Thursday-WorkingHours.pcap` (SHA-256 `38f8b1bb276849bf1721f7c4de22bebfa7f59a74e52286d4c0a37edbb118fe01`) and run `node run.mjs --thursday`. The exporter joins a label to a contiguous packet span by bidirectional TCP endpoints, Atlantic capture minute, exact microsecond duration and directional packet counts. It records unmatched or overlapping candidates in `excluded.json` and passes the matched span through the demo's feature exporter and Node worker. Source row identifiers refer to the cleaned Thursday morning labels. Short flow segments can belong to the same TCP connection. Dataset labels describe traffic from an attack session and can include segments carrying zero client payload.

Run `node run.mjs --scenarios` to capture 48 bounded loopback connections across a request burst, open and refused connections, periodic check-ins, a health monitor and browsing. The output records scored connections in `report.json` and capture gaps in `excluded.json`. These are synthetic workloads.

Run `node run.mjs --web-controls` in this directory to capture six fresh web requests. The cases exercise ordinary searches, a name containing an apostrophe, a literal comparison containing angle brackets, a health check and a simulated rejected sign-in. The dashboard shows each decision after the capture finishes. These are benign controls for observing false alerts.

After a Thursday run, use the BEACON environment's Python to run `python verify_thursday.py runs/<run-directory>`. This checks every matched row's 77 float32 inputs and decision against the published features, and accounts for each excluded label.

To replay labeled attack records, run `node run.mjs --attacks` here. The runner samples eight flows per available attack family from the retained CIC-IDS2017 development-validation split with seed 42. It passes only the measured features to the same BEACON worker used for local captures. The per-flow decisions in `runs/latest-attacks.json` include the source filename, source row, and ground-truth family.

This checkout has the dependencies prepared. For a fresh checkout:

1. Follow the repository's development setup and supply the trusted trial02 model and policy, or use a Python environment with the release wheel installed. Set `BEACON_PYTHON` to its interpreter if it differs from the repository's `.venv`.
2. Run `npm ci` here. Install the exporter separately with `python -m pip install --target ../../.venv/demo-exporter cicflowmeter==0.5.0` from this directory.
3. On Windows use WSL with the distribution named Ubuntu-24.04. Ubuntu needs Linux Node.js 22, tcpdump, iproute2 and util-linux. Native Linux uses the same tools. The capture requires permission to create an unprivileged user and network namespace. The runner also recognizes the project-local Linux Node and tcpdump installations prepared on this machine.

Both capture modes use the same IPv4/TCP feature calculator. It measures TCP payload and TCP header bytes separately, computes timing in microseconds, and follows the original CIC-IDS2017 CSV conventions for sample deviations, first-packet flag encoding, window sizes and numeric precision. Packet-to-feature parity has been checked on the matched Thursday web-attack segments. In saved-run mode, the dashboard reads the latest report each time you refresh.

