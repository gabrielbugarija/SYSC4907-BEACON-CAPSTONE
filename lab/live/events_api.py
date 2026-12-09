"""Local BEACON monitoring engine: receive flow events over HTTP and score them live.

This is the "Local SentinelAI Monitoring Engine" box from diagrams/Middleware.png,
kept small enough for the lab:

    POST /events   Local HTTP API. Takes a batch of flow events and queues them.
    queue          Event receiver & queue (bounded, so a flood can't eat memory).
    scorer thread  Loads the BEACON release model once, scores each flow and
                   applies its alert threshold.
    alerts.jsonl   Event forwarder stand-in: every suspicious flow is appended
                   here and printed, instead of the gRPC stream to the platform.
    GET /metrics   Local monitoring metrics (counts, queue depth, last alert).
    GET /health    Is the service up and the model loaded?

An event is one record from examples/traffic-demo/packet_stream.py: connection
metadata plus either a "flow" object (the 77 features) or a "reason" it could
not be scored. post_events.py batches those records and sends them here.

Run from the repo folder with the Python that has the BEACON wheel installed:

    python lab/live/events_api.py --out lab/captures/live_01

Every decision is written to <out>/decisions.jsonl, suspicious ones also to
<out>/alerts.jsonl, so a live session can be compared with offline scoring.
"""

import argparse
import json
import sys
import threading
import time
from contextlib import redirect_stdout
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from queue import Full, Queue

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))  # use the repo's beacon/ like the other lab scripts

import beacon  # noqa: E402
import pandas as pd  # noqa: E402

MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_BATCH = 1000
QUEUE_SIZE = 20_000
SCORE_BATCH = 500


def utc(us):
    """Microseconds since the epoch -> ISO time, for readable logs."""
    if not isinstance(us, (int, float)):
        return None
    return datetime.fromtimestamp(us / 1e6, timezone.utc).isoformat(timespec="milliseconds")


class Engine:
    """Queue + scorer thread + metrics. One loaded model for the whole session."""

    def __init__(self, out: Path, quiet: bool):
        with redirect_stdout(sys.stderr):
            self.detector = beacon.Beacon.load()
        self.queue = Queue(maxsize=QUEUE_SIZE)
        self.quiet = quiet
        self.lock = threading.Lock()
        self.started = time.time()
        self.counts = dict(received=0, rejected=0, scored=0, normal=0, suspicious=0,
                           unscored=0, errors=0)
        self.last_alert = None
        out.mkdir(parents=True, exist_ok=True)
        self.decisions = (out / "decisions.jsonl").open("a", encoding="utf-8")
        self.alerts = (out / "alerts.jsonl").open("a", encoding="utf-8")
        threading.Thread(target=self.run, daemon=True).start()

    def accept(self, events: list) -> int:
        """Queue as many events as fit; return how many were accepted."""
        accepted = 0
        for event in events:
            try:
                self.queue.put_nowait(event)
                accepted += 1
            except Full:
                break
        with self.lock:
            self.counts["received"] += accepted
            self.counts["rejected"] += len(events) - accepted
        return accepted

    def run(self):
        while True:
            # Wait for one event, then take everything else already waiting:
            # scoring a batch in one model call is far faster than one by one.
            events = [self.queue.get()]
            while len(events) < SCORE_BATCH and not self.queue.empty():
                events.append(self.queue.get_nowait())
            for decision in self.decide(events):
                self.record(decision)
            for _ in events:
                self.queue.task_done()

    def record(self, decision: dict):
        line = json.dumps(decision, allow_nan=False) + "\n"
        self.decisions.write(line)
        self.decisions.flush()
        if decision.get("flagged"):
            self.alerts.write(line)
            self.alerts.flush()
            if not self.quiet:
                print(f"ALERT {decision['start_utc']}  {decision['source']}:{decision['sourcePort']}"
                      f" -> {decision['destination']}:{decision['destinationPort']}"
                      f"  score={decision['score']:.3f}", flush=True)

    def decide(self, events: list) -> list[dict]:
        received = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        decisions, flows, slots = [], [], []
        for event in events:
            if not isinstance(event, dict):
                decisions.append(dict(received_utc=received, score=None, flagged=None,
                                      error="event is not an object"))
                continue
            flow = event.get("flow")
            meta = {k: v for k, v in event.items() if k != "flow"}
            meta.update(received_utc=received, start_utc=utc(meta.get("startUs")),
                        end_utc=utc(meta.get("endUs")))
            if isinstance(flow, dict):
                flows.append(flow)
                slots.append(len(decisions))
                decisions.append(meta)
            else:
                decisions.append(dict(meta, score=None, flagged=None,
                                      reason=meta.get("reason", "no flow features")))
        for slot, result in zip(slots, self.score(flows)):
            decisions[slot].update(result)
        with self.lock:
            for d in decisions:
                if d.get("error"):
                    self.counts["errors"] += 1
                elif d["flagged"] is None:
                    self.counts["unscored"] += 1
                else:
                    self.counts["scored"] += 1
                    self.counts["suspicious" if d["flagged"] else "normal"] += 1
                    if d["flagged"]:
                        self.last_alert = d
        return decisions

    def score(self, flows: list[dict]) -> list[dict]:
        """Score flows in one model call; if one bad flow breaks the batch, go one by one."""
        if not flows:
            return []
        try:
            with redirect_stdout(sys.stderr):
                frame = self.detector.score_batch(pd.DataFrame(flows))
            return [dict(score=float(s), flagged=bool(f))
                    for s, f in zip(frame["attack_score"], frame["flagged"])]
        except Exception:
            results = []
            for flow in flows:
                try:
                    with redirect_stdout(sys.stderr):
                        r = self.detector.score(flow)
                    results.append(dict(score=r.score, flagged=r.flagged))
                except Exception as exc:
                    results.append(dict(score=None, flagged=None, error=str(exc)))
            return results

    def metrics(self) -> dict:
        with self.lock:
            counts = dict(self.counts)
            last = self.last_alert
        scored = counts["scored"]
        return dict(counts, queued=self.queue.qsize(), threshold=self.detector.threshold,
                    flag_rate=round(counts["suspicious"] / scored, 4) if scored else None,
                    uptime_s=round(time.time() - self.started, 1), last_alert=last)


def make_handler(engine: Engine):
    class Handler(BaseHTTPRequestHandler):
        def reply(self, status, body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/health":
                self.reply(200, dict(status="ok", model_threshold=engine.detector.threshold))
            elif self.path == "/metrics":
                self.reply(200, engine.metrics())
            else:
                self.reply(404, dict(error="not found"))

        def do_POST(self):
            if self.path != "/events":
                return self.reply(404, dict(error="not found"))
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self.reply(411, dict(error="Content-Length required"))
            if length > MAX_BODY_BYTES:
                return self.reply(413, dict(error=f"body over {MAX_BODY_BYTES} bytes"))
            try:
                body = json.loads(self.rfile.read(length))
            except ValueError:
                return self.reply(400, dict(error="body is not JSON"))
            events = body.get("events") if isinstance(body, dict) else body
            if not isinstance(events, list):
                return self.reply(400, dict(error='expected {"events": [...]} or a JSON list'))
            if len(events) > MAX_BATCH:
                return self.reply(413, dict(error=f"batch over {MAX_BATCH} events"))
            accepted = engine.accept(events)
            if accepted < len(events):
                # Tell the sender to back off and resend the rest.
                return self.reply(503, dict(accepted=accepted, error="queue full"))
            self.reply(202, dict(accepted=accepted))

        def log_message(self, *args):
            pass  # one line per batch would bury the alerts

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", default="127.0.0.1", help="address to listen on (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8090, help="port to listen on (default 8090)")
    parser.add_argument("--out", type=Path, default=REPO / "lab" / "captures" / "live",
                        help="folder for decisions.jsonl and alerts.jsonl")
    parser.add_argument("--quiet", action="store_true", help="don't print each alert")
    parser.add_argument("--append", action="store_true",
                        help="add to an --out folder that already has results (normally refused)")
    args = parser.parse_args()

    # Checked before the slow model load: one folder per session keeps sessions apart.
    old = args.out / "decisions.jsonl"
    if old.is_file() and old.stat().st_size and not args.append:
        parser.exit(1, f"{old} already has results. Use a new --out folder for each session"
                       " (or add --append to keep adding to this one).\n")
    engine = Engine(args.out, args.quiet)
    server = ThreadingHTTPServer((args.host, args.port), make_handler(engine))
    print(f"BEACON events API on http://{args.host}:{args.port}  threshold={engine.detector.threshold:.4f}"
          f"  writing to {args.out}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        engine.queue.join()  # let queued events finish before exiting
        print(json.dumps({k: v for k, v in engine.metrics().items() if k != "last_alert"}), flush=True)


if __name__ == "__main__":
    main()
