"""Adapter: read flow events (JSON lines) on stdin and POST them in batches to /events.

This is the "SentinelAI Adapter" + "Bounded Event Buffer" half of
diagrams/Middleware.png. On the target VM it sits at the end of the capture pipe:

    sudo tcpdump -U -s 0 -i enp0s8 -w - 'tcp and host 192.168.56.20' \\
      | python3 examples/traffic-demo/packet_stream.py \\
      | python3 lab/live/post_events.py

packet_stream.py prints one completed TCP connection per line. This script
keeps them in a bounded buffer and sends a batch when it has --batch events or
--interval seconds have passed, whichever comes first. If the API is down or
busy it retries; if the buffer fills up, the oldest events are dropped and
counted, so the capture never stalls.
"""

import argparse
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import deque


class Buffer:
    """Bounded FIFO shared by the reader (stdin) and the sender (HTTP)."""

    def __init__(self, size):
        self.items = deque()
        self.size = size
        self.dropped = 0
        self.closed = False
        self.cond = threading.Condition()

    def put(self, item):
        with self.cond:
            if len(self.items) >= self.size:
                self.items.popleft()
                self.dropped += 1
            self.items.append(item)
            self.cond.notify()

    def close(self):
        with self.cond:
            self.closed = True
            self.cond.notify()

    def take(self, batch, interval):
        """Wait for a full batch, the interval, or end of input; return up to `batch` items."""
        deadline = time.monotonic() + interval
        with self.cond:
            while len(self.items) < batch and not self.closed:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                self.cond.wait(left)
            return [self.items.popleft() for _ in range(min(batch, len(self.items)))]

    def give_back(self, items):
        """Put unsent events back at the front so their order is kept."""
        with self.cond:
            self.items.extendleft(reversed(items))
            while len(self.items) > self.size:
                self.items.pop()
                self.dropped += 1


def post(url, events, timeout):
    """Send one batch; return how many the API accepted (it may take part of a batch)."""
    data = json.dumps({"events": events}).encode()
    request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read()).get("accepted", len(events))
    except urllib.error.HTTPError as exc:
        if exc.code == 503:  # queue full: it tells us how many it did take
            return json.loads(exc.read() or b"{}").get("accepted", 0)
        raise


def read_stdin(buffer, stats):
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            buffer.put(json.loads(line))
            stats["read"] += 1
        except ValueError:
            stats["bad_lines"] += 1
    buffer.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("url", nargs="?", default="http://127.0.0.1:8090/events",
                        help="events endpoint (default http://127.0.0.1:8090/events)")
    parser.add_argument("--batch", type=int, default=100, help="max events per POST (default 100)")
    parser.add_argument("--interval", type=float, default=1.0,
                        help="send at least this often, in seconds, when events are waiting (default 1)")
    parser.add_argument("--buffer", type=int, default=50_000, help="max events held while waiting (default 50000)")
    parser.add_argument("--timeout", type=float, default=10.0, help="HTTP timeout in seconds (default 10)")
    args = parser.parse_args()

    buffer = Buffer(args.buffer)
    stats = dict(read=0, sent=0, bad_lines=0, failed_posts=0)
    reader = threading.Thread(target=read_stdin, args=(buffer, stats), daemon=True)
    reader.start()

    backoff = 0.5
    while True:
        events = buffer.take(args.batch, args.interval)
        if not events:
            if buffer.closed:
                break
            continue
        try:
            accepted = post(args.url, events, args.timeout)
            backoff = 0.5
        except (urllib.error.URLError, OSError, ValueError) as exc:
            stats["failed_posts"] += 1
            print(f"post_events: send failed ({exc}); retrying in {backoff:.1f}s", file=sys.stderr, flush=True)
            accepted = 0
        stats["sent"] += accepted
        if accepted < len(events):
            buffer.give_back(events[accepted:])
            time.sleep(backoff)
            backoff = min(backoff * 2, 10)

    stats["dropped"] = buffer.dropped
    print("post_events: " + json.dumps(stats), file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
