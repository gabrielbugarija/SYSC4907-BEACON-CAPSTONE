# BEACON traffic simulation lab

A hands-on guide to simulating network traffic against the mock app and scoring
it with BEACON. This expands on [the five-phase plan](../Reports/Traffic-Simulation-Plan.md)
with the setup and commands used to actually run it.

> **Run everything here only on the isolated host-only lab network.** The attack
> tools must never touch a school or home network, or any machine you don't own.

## The lab at a glance

```
  Kali attacker                 Ubuntu target                     Windows host
  192.168.56.20                 192.168.56.10                     192.168.56.1
  ┌───────────────┐             ┌────────────────────────┐        ┌──────────────┐
  │ curl / nmap / │  packets    │ NetShop app (:8080)     │  scp  │ score_pcap.py│
  │ hydra / ...   │ ──────────► │ tcpdump  → capture.pcap │ ─────►│ BEACON model │
  └───────────────┘             └────────────────────────┘        └──────────────┘
```

- **Target** (`beacon-target`, 192.168.56.10): Ubuntu 24.04. Runs the mock app
  and records traffic with `tcpdump`.
- **Attacker** (`kali-attacker`, 192.168.56.20): Kali Linux. Generates normal
  traffic and runs the attack tools.
- **Host** (Windows, 192.168.56.1): this repo, the Python `.venv` with the
  BEACON release wheel, and the scoring scripts.

Each VM has two network adapters: **Adapter 1 (NAT)** for internet during setup,
and **Adapter 2 (host-only)** for the lab network. Attacks run with Adapter 1
disconnected, so the lab is sealed off.

## Why flows, not packets

BEACON does not read raw packets. It reads **completed flows**: one row of ~77
numbers summarising one finished TCP conversation (its duration, packet counts,
byte sizes, timings and TCP flags). The pipeline is:

```
tcpdump → capture.pcap → packet_stream.py → 77 features → BEACON → score + alert
```

`packet_stream.py` (in `../examples/traffic-demo/`, written by the team) is the
converter. `lab/score_pcap.py` runs it, scores each flow with the installed
model, and matches each flow back to the app's request log.

A flow is only emitted once its connection **finishes** (a FIN or RST) or times
out. Attacks that never complete a connection (SYN floods, stealth scans)
produce no scorable flow — those show up as "not scored", and are a finding in
themselves.

---

## Phase 1: Set up the isolated lab

Two VMs on a VirtualBox host-only network. Done once.

- **Target:** Ubuntu 24.04, user `beacon`, static lab IP 192.168.56.10 on the
  host-only adapter, SSH enabled.
- **Attacker:** Kali, static lab IP 192.168.56.20 on the host-only adapter.
- **Both:** Adapter 1 = NAT, Adapter 2 = host-only (192.168.56.0/24).

**Enable SSH** so you can drive both VMs from Windows PowerShell (paste works):
```bash
sudo systemctl enable --now ssh      # run once on each VM
```
```powershell
ssh beacon@192.168.56.10             # target, from Windows
ssh kali@192.168.56.20               # attacker, from Windows
```

**Snapshots.** Power off a VM, then VirtualBox → select the VM → menu icon →
**Snapshots** → **Take**. Keep a `clean-baseline` (fresh install) and a
`phase3-ready` (tools installed, NAT cable disconnected). Restore with
Snapshots → select → **Restore**.

---

## Phase 2: The mock vulnerable app

NetShop is a small Flask store with four deliberate holes. See
[its README](mock_app/README.md) for the endpoints and install steps. In short,
on the target:

```bash
cd ~/mock_app
.venv/bin/python app.py              # serves on 192.168.56.10:8080
```

Every completed request is logged to `~/mock_app/logs/requests.jsonl` with its
source IP, port and timestamp. That log is the **ground truth** for matching
flows back to requests.

---

## Phase 3: Turn traffic into flows

Done once on the host; proven with a smoke test.

**Install the BEACON release model** (the wheel bundles the trial02 model):
```powershell
.venv\Scripts\python -m pip install path\to\beacon_flow_scorer-0.2.0-py3-none-any.whl
.venv\Scripts\python -c "from beacon import Beacon; print(Beacon.load().threshold)"   # 0.460740417928305
```
Also install Scapy, which the converter needs:
```powershell
.venv\Scripts\python -m pip install "scapy>=2.5,<3"
```

**Install tcpdump on the target** (Adapter 1 connected for this):
```bash
sudo apt update && sudo apt install -y tcpdump
```

**Smoke test:** record a handful of `curl` requests, convert, score. If
`score_pcap.py` reports every connection scored and matched, the pipeline works.

---

## Phase 4: Generate and score traffic

This is the core of the experiment: a normal baseline, then one attack per
session, each scored and labelled.

### Before every session: check isolation

Power off both VMs and **restore `phase3-ready`** on each (clean slate). Start
them. The `/health` check below needs the app running, so start it on the
target first — connect from Windows:
```powershell
ssh beacon@192.168.56.10                       # connect to the target
```
```bash
cd ~/mock_app && .venv/bin/python app.py       # start the app before you ping
```
Then on Kali confirm the lab is sealed:
```bash
ping -c 2 8.8.8.8                              # must FAIL (no internet)
curl http://192.168.56.10:8080/health          # must print {"status":"ok"}
```

### The normal baseline

Measures how often BEACON false-alarms on ordinary use. Run for 20–60 minutes
for a trustworthy number.

**Target #1** — app with a fresh log:
```bash
cd ~/mock_app
mv logs/requests.jsonl logs/requests-prev.jsonl 2>/dev/null
.venv/bin/python app.py
```
**Target #2** — record:
```bash
mkdir -p ~/captures
sudo tcpdump -i enp0s8 -Z $USER -w ~/captures/normal_01.pcap host 192.168.56.20
```
**Kali** — human-paced normal traffic (the script prints its start/finish times):
```bash
~/normal_traffic.sh 20                          # 20 minutes
```
Copy `normal_traffic.sh` to Kali once with:
```powershell
scp lab/normal_traffic.sh beacon@192.168.56.10:~/   # Windows → target
```
```bash
scp beacon@192.168.56.10:normal_traffic.sh ~/ && chmod +x ~/normal_traffic.sh   # target → Kali
```

Stop tcpdump (Ctrl+C) 10 s after the script prints `Done`, then copy and score
(see **Scoring** below). The `benign` row's **Rate** is your false-alarm rate.

### One attack per session

Record each attack type in its own session, from a clean `phase3-ready` restore.
The routine is identical to the baseline except Step 6 is the attack instead of
`normal_traffic.sh`:

1. Restore `phase3-ready`; start VMs; run the isolation check.
2. Start the app (Target #1) and tcpdump (Target #2), naming the pcap for the
   session, e.g. `~/captures/portscan_01.pcap`.
3. **Kali:** note the start time — `date -u +%Y-%m-%dT%H:%M:%SZ`
4. **Kali:** run the one attack against `192.168.56.10` only.
5. **Kali:** note the end time — `date -u +%Y-%m-%dT%H:%M:%SZ`
6. Stop tcpdump; copy the pcap and request log to the host.
7. Add the session row to `captures/sessions.csv` and score.

> **Get each attack command from the tool's own documentation
> (`man nmap`, kali.org/tools, the project sites) or your supervisor/TA.**
> Target only `192.168.56.10`, and run one attack type per recording.

> **Start tcpdump before launching the attack**, and stop it a few seconds
> after. Connections already in flight when the capture starts have no opening
> SYN on tape and are dropped as "missing opening SYN" — never scored. See
> [Finding B](#finding-b--start-tcpdump-before-the-attack-or-lose-half-the-flows).

### Attack reference

Fill in the two blank columns as you run each attack — the exact command you
used and a short example request for a future demo.

| Attack | Tool on Kali | Example command *(fill in)*                                                                                                                                       | Example attack request *(fill in)* | Expected flow-level detection |
|---|---|-------------------------------------------------------------------------------------------------------------------------------------------------------------------|---|---|
| Port scan | `nmap` | nmap 192.168.56.10                                                                                                                                                |No app-log entry — nmap probes don't complete an HTTP request; visible only as probe flows in the pcap | Good — many tiny probe flows stand out |
| Brute force | `hydra` (login page) | hydra -l admin -P /usr/share/wordlists/rockyou.txt -s 8080 192.168.56.10 \ http-post-form "/login:username=^USER^&password=^PASS^:F=Invalid username or password" |{"ts": "2026-12-07T21:09:12.061+00:00", "src_ip": "192.168.56.20", "src_port": 45388, "method": "POST", "path": "/login", "query": "", "status": 401, "bytes": 868, "duration_ms": 5.07, "user_agent": "Mozilla/5.0 (Hydra)"}| **Missed** by the release model — see [Finding A](#finding-a--the-release-model-misses-http-brute-force) |
| SQL injection | `sqlmap` (search box) | sqlmap -u "http://192.168.56.10:8080/search?q=cam" -p q --dbms=sqlite --batch --dump -T users | `GET /search?q=' UNION SELECT username,password,1 FROM users--` (dumps the users table) | **Missed** by the release model — see [Finding C](#finding-c--the-release-model-misses-sql-injection) |
| Web scan / XSS | `nikto` or hand-made payloads | nikto -h http://192.168.56.10:8080 -o ~/nikto_webscan_01.txt  &nbsp;·&nbsp;  curl -s -o /dev/null -d 'author=attacker&body=<script>alert(1)</script>' http://192.168.56.10:8080/comments | Web scan: thousands of `GET` probes, most returning `404` (e.g. `/index.php`, `/modules.php`). XSS: `POST /comments` with `body=<script>alert(1)</script>` (also `<img src=x onerror=alert(document.cookie)>`, `<svg/onload=alert(1)>`) — stored and served back unescaped | Poor — both missed at the flow level — see [Finding D](#finding-d--the-release-model-misses-web-scanning-nikto) and [Finding E](#finding-e--the-release-model-misses-stored-xss) |
| DoS | `hping3` (SYN flood) + `slowhttptest` (slowloris) | sudo timeout 8 hping3 -S --flood -p 8080 192.168.56.10 &nbsp;·&nbsp; slowhttptest -c 300 -H -i 10 -r 50 -t GET -u http://192.168.56.10:8080/ -x 24 -p 3 -l 60 | SYN flood: no app-log entry (completes no request). Slowloris: completes short `GET /` requests but holds each connection open ~60 s exchanging only ~22 packets (322 logged, odd PhantomJS/Opera user-agents) | **Mostly missed** — the SYN flood gave the lab's only true positives (26/8,769 ≈ 0.3%) via flow accounting ([Finding F](#finding-f--the-syn-flood-is-the-first-attack-beacon-flags-but-is-really-caught-by-flow-accounting)); slowloris flagged 0 of 321 despite its abnormal long-slow shape ([Finding G](#finding-g--slowloris-has-the-abnormal-flow-shape-beacon-measures-yet-is-still-missed)) |

*(Example request column: paste a representative request, e.g. a crafted URL or
form body, so the attack can be re-demonstrated by hand later.)*

### Brute force (hydra) setup

`rockyou.txt` ships **gzipped** on Kali — the plaintext list hydra needs does
not exist until you extract it once:
```bash
ls -l /usr/share/wordlists/rockyou.txt.gz             # confirm the .gz is there
sudo gunzip -k /usr/share/wordlists/rockyou.txt.gz    # -k keeps the .gz too
```
If the `.gz` is missing, install it first: `sudo apt install -y wordlists`.

The validated command for this lab's `/login`. The `F=` failure string must
match the app's 401 body **exactly** — hydra treats any response *without* it as
a successful login:
```bash
hydra -f -l admin -P /usr/share/wordlists/rockyou.txt -s 8080 192.168.56.10 \
  http-post-form "/login:username=^USER^&password=^PASS^:F=Invalid username or password"
```
`-f` stops at the first valid password (`admin` / `password123`). **Without
`-f`, hydra keeps running the whole 14M-line list even after it cracks the
account** — that is why an un-flagged run against full rockyou never seems to
finish. Stopping it early is fine: the goal is to generate login traffic, not to
crack the account, and a partial run is still a valid capture.

For a short, fully-scored capture (recommended for a clean writeup), use a tiny
wordlist that finishes in seconds instead:
```bash
printf 'wrong1\nwrong2\nletmein\nadmin\npassword123\n' > ~/pw.txt
hydra -f -l admin -P ~/pw.txt -s 8080 192.168.56.10 \
  http-post-form "/login:username=^USER^&password=^PASS^:F=Invalid username or password"
```

### Ground truth and labels

Every capture is one row in `captures/sessions.csv`:

```
session,pcap,label,start_utc,end_utc,notes
normal_01,normal_01.pcap,benign,2026-12-07T02:03:50Z,2026-12-07T02:05:32Z,short baseline
portscan_01,portscan_01.pcap,portscan,2026-12-07T03:00:05Z,2026-12-07T03:08:02Z,nmap
```

`score_pcap.py --sessions` uses the time window to label every flow from Kali in
that window, which is how scans and floods (never in the app log) still get
labelled. Times come from Kali's `date -u`; the scorer allows 10 s of slack for
the small clock difference between the VMs.

---

## Scoring

From the repo folder on Windows, for any capture:

```powershell
.venv\Scripts\python lab\score_pcap.py ^
    lab\captures\<session>.pcap ^
    lab\captures\<session>_requests.jsonl ^
    --sessions lab\captures\sessions.csv
```

Copy the files off the target first:
```powershell
scp beacon@192.168.56.10:captures/<session>.pcap lab/captures/
scp beacon@192.168.56.10:mock_app/logs/requests.jsonl lab/captures/<session>_requests.jsonl
```

The script prints a per-session table and writes `<session>_scored.csv` (one row
per connection: endpoints, timing, packet count, termination, BEACON score,
flagged, and the matched request). Ignore the `No libpcap provider` and
`[Parallel ...]` lines. A large capture can take a few minutes — model load
alone is ~20 s.

How to read the summary:
- **scored by BEACON** should equal connections found; any shortfall shows a
  `reason` (truncated capture, no opening SYN, attacks that never complete).
- **flagged** on a `benign` session = false alarms; on an attack session =
  detections.
- **Matched to a request** confirms you can tie flows to the app log (scans and
  floods match little, which is expected).

---

## Phase 5: Live scoring

Offline scoring (above) records first and scores afterwards. Live scoring scores
each connection a moment after it ends, while the attack is still running. It
follows the middleware design in [`diagrams/Middleware.png`](../diagrams/Middleware.png):

```
 target VM (beacon-target)
 ┌────────────────────────────────────────────────────────────────────────────┐
 │ tcpdump ──pcap──► packet_stream.py ──flows (JSON lines)──► post_events.py  │
 │  (enp0s8)          (same extractor as score_pcap.py)        adapter +      │
 │                                                             bounded buffer │
 │                                                                  │         │
 │                                             HTTP POST /events (batches)    │
 │                                                                  ▼         │
 │   decisions.jsonl ◄── scorer thread ◄── queue ◄── events_api.py            │
 │   alerts.jsonl   ◄──┘ (BEACON model,              GET /metrics, /health    │
 │   ALERT lines on screen  threshold 0.461)                                  │
 └────────────────────────────────────────────────────────────────────────────┘
```

| Diagram box | Lab piece |
|---|---|
| SentinelAI Adapter + Bounded Event Buffer | `live/post_events.py`: batches up to 100 flows or 1 s, retries if the API is down, drops the oldest (and counts them) if its 50,000-flow buffer fills |
| Async HTTP `POST /events` | JSON body `{"events": [...]}`, answered `202 {"accepted": n}` |
| Local HTTP API, Event Receiver & Queue | `live/events_api.py`, bounded queue of 20,000 (answers `503` when full, and the adapter backs off) |
| Feature extraction, model, detection threshold | `packet_stream.py` makes the 77 features; the scorer thread scores everything waiting in one model call |
| Event Forwarder | `alerts.jsonl` + an `ALERT` line on screen (stand-in for the gRPC stream) |
| Local Monitoring Metrics | `GET /metrics`: received, scored, normal, suspicious, unscored, queued, flag rate, last alert |

One difference from the diagram: the events are **flows from packet capture**,
not request metadata from the app, because the model scores flows.

### One-time setup on the target

1. **Get the release wheel** (the repo is private, so download it on Windows):
   ```powershell
   gh release download v0.2.0 -p "*.whl" -D lab\captures
   ```
2. **Copy the files to the target** (from the repo folder on Windows):
   ```powershell
   ssh beacon@192.168.56.10 "mkdir -p ~/beacon-live/lab/live ~/beacon-live/examples/traffic-demo"
   scp lab/live/events_api.py lab/live/post_events.py beacon@192.168.56.10:beacon-live/lab/live/
   scp examples/traffic-demo/packet_stream.py examples/traffic-demo/cic2017_tcp.py examples/traffic-demo/scan_context.py examples/traffic-demo/scan_model.json beacon@192.168.56.10:beacon-live/examples/traffic-demo/
   scp lab/captures/beacon_flow_scorer-0.2.0-py3-none-any.whl beacon@192.168.56.10:
   ```
3. **Install Python packages.** This needs the internet for a few minutes. In
   the beacon-target window: **Devices → Network → Connect Network Adapter 1**.
   Then on the target:
   ```bash
   sudo apt install -y python3-venv
   python3 -m venv ~/beacon-live/.venv
   ~/beacon-live/.venv/bin/pip install ~/beacon_flow_scorer-0.2.0-py3-none-any.whl scikit-learn==1.9.1 scapy==2.8.0
   ```
   scikit-learn must be 1.9.1 or the model bundle won't load.
4. **Cut the internet again:** **Devices → Network → Connect Network Adapter 1**
   (untick it), then check isolation as in Phase 4.
5. **Add swap** so the model can load (Finding H): the target needs ~4.1 GB
   free while the model loads, more than a 6 GB Ubuntu Desktop VM has spare.
   Check `df -h /` shows over 10G available, then:
   ```bash
   sudo fallocate -l 8G /swapfile2
   sudo chmod 600 /swapfile2
   sudo mkswap /swapfile2
   sudo swapon /swapfile2
   echo '/swapfile2 none swap sw 0 0' | sudo tee -a /etc/fstab
   ```
   `free -h` should now show about 8G or more on the `Swap:` row.
6. **Smoke test:**
   ```bash
   cd ~/beacon-live && .venv/bin/python lab/live/events_api.py --out ~/captures/live_smoke
   ```
   It should print `BEACON events API on http://127.0.0.1:8090 threshold=0.4607`.
   That takes ~30 s on Windows and can take a few minutes on the VM. `Killed`
   means it ran out of memory: check the swap step. Press **Ctrl+C** to stop it.
7. **Snapshot** the target as `phase5-ready`. From now on restore this one
   instead of `phase3-ready` before a live session.

### A live session

Use three terminals on the target (or three SSH windows from Windows). Start
them in this order, **before** any traffic from Kali (Finding B).

| Terminal | Command | What you see |
|---|---|---|
| 1 | Start NetShop as usual (Phase 2) | request log lines |
| 2 | `cd ~/beacon-live && .venv/bin/python lab/live/events_api.py --out ~/captures/<session>_live` | one `ALERT ...` line per flagged connection |
| 3 | see below | nothing until it stops |

Wait for terminal 2's `BEACON events API on ...` line before starting terminal 3.
Use a **new `--out` folder for every session**: the service refuses a folder
that already has results (add `--append` if you really mean to add to it), so
two sessions can't end up mixed in one file.

Terminal 3, the capture pipe (`tee` also keeps the pcap, so the session can be
scored offline later and compared):

```bash
cd ~/beacon-live
sudo tcpdump -U -s 0 -i enp0s8 -w - 'tcp and host 192.168.56.20' \
  | tee ~/captures/<session>.pcap \
  | .venv/bin/python -u examples/traffic-demo/packet_stream.py \
  | .venv/bin/python lab/live/post_events.py
```

Watch the totals at any time from a fourth terminal: `curl -s localhost:8090/metrics`.

**Stopping cleanly** (so the last connections are still scored):
1. Stop Kali's traffic.
2. In another terminal: `sudo pkill -INT tcpdump`. Terminal 3 then finishes the
   open connections and prints `post_events: {"read": ..., "sent": ..., "dropped": 0}`.
   `read` should equal `sent`, and `dropped` should be 0.
3. Press **Ctrl+C** in terminal 2. It prints the final totals.

Don't press Ctrl+C in terminal 3: that kills the pipe before the last
connections are sent.

`<session>_live/decisions.jsonl` has one line per connection (endpoints, times,
score, flagged, or the reason it wasn't scored). `alerts.jsonl` has only the
flagged ones. Copy them and the pcap to Windows like the other captures.

### Checking live against offline

Live scoring runs the same extractor and the same model as `score_pcap.py`, so
a live session should give exactly the same decisions as scoring its pcap
offline. Replaying three saved Phase 4 captures through the live pipe on
Windows confirmed this:

| Capture | Connections | Scored | Flagged (live) | Flagged (offline) | Per-flow scores |
|---|---:|---:|---:|---:|---|
| normal_02 | 200 | 200 | 0 | 0 | identical |
| portscan_01 | 2,001 | 2,001 | 1,744 | 1,744 | identical |
| bruteforce_01 | 11,824 | 6,235 | 0 | 0 | identical |

The 2,001 port scan connections went through in about 2 seconds after the
model loaded, so the API keeps up with the fastest attack the model detects.
Scoring flows one at a time only managed ~15 flows/s, which is why the scorer
takes every waiting flow in one batch. With the API stopped, the adapter
retried with backoff and delivered every flow once it came up.

To replay a saved capture yourself (Windows, two terminals):

```powershell
.venv\Scripts\python lab\live\events_api.py --out lab\captures\replay_portscan
.venv\Scripts\python -u examples\traffic-demo\packet_stream.py < lab\captures\portscan_01.pcap | .venv\Scripts\python lab\live\post_events.py
```

### Live results on the VMs

Two live sessions on 2026-12-08, run on beacon-target with the routine above,
then each pcap scored offline with `score_pcap.py` for comparison:

| Session | Traffic | Scored flows | Flagged live | Flagged offline | Same decision per flow | Connection end → scored |
|---|---|---:|---:|---:|---|---|
| `live_normal_01` | benign, `normal_traffic.sh` 10 min | 100 | 0 | 0 | yes, all 100 | median 1.0 s, max 4.4 s |
| `live_portscan_01` | port scan (nmap) | 1,000 | **880 (88.0%)** | 880 | yes, all 1,000 | median 3.8 s, max 4.0 s |

- **The alerts appear during the attack.** The scan's 1,000 connections took
  0.3 s; the first `ALERT` reached terminal 2 0.5 s after the first scan
  connection, and every connection was scored within 4 s of ending.
- **Nothing was lost on the way.** The adapter reported
  `{"read": 1000, "sent": 1000, "bad_lines": 0, "failed_posts": 0, "dropped": 0}`
  for the scan, and the service received and scored all 1,000.
- **Live and offline agree exactly**, flow for flow, so the offline Phase 4
  numbers also describe what the live pipeline would have alerted on.
- **The detection rate repeats:** 88.0% live against 87.2% for `portscan_01`,
  and 0 false alarms on normal traffic again.
- An earlier 10-minute normal run (21:02–21:12 UTC, pcap not kept) also scored
  103 flows with 0 alerts. Its decisions are in `live_normal_01_live/`. The
  `live_normal_01` row's decisions ended up in `live_portscan_01_live/` because
  that session's service was started with the port-scan folder name. The two
  sessions were separated by time for the comparison, and the service now
  refuses a folder that already has results.

Gabriel's Node monitor (`node examples/traffic-demo/monitor.mjs`, Node.js 22)
is an alternative live view with a dashboard. It scores the same way but
doesn't go through `POST /events`.

---

## What to expect in the results

- **More false alarms than the CIC experiments.** The model learned other
  networks; yours looks different. This domain shift is itself a finding.
  (The team's [independent evaluation](../examples/traffic-demo/INDEPENDENT.md)
  saw ~5% false alarms and missed attacks on outside captures.)
- **Most attacks are invisible at the per-flow level.** The release model missed
  HTTP brute force ([A](#finding-a--the-release-model-misses-http-brute-force)),
  SQL injection ([C](#finding-c--the-release-model-misses-sql-injection)),
  web scanning ([D](#finding-d--the-release-model-misses-web-scanning-nikto)),
  stored XSS ([E](#finding-e--the-release-model-misses-stored-xss)) and
  slowloris ([G](#finding-g--slowloris-has-the-abnormal-flow-shape-beacon-measures-yet-is-still-missed))
  — every attack tried except the port scan and a 0.3% sliver of the SYN flood
  ([F](#finding-f--the-syn-flood-is-the-first-attack-beacon-flags-but-is-really-caught-by-flow-accounting)).
  Two blind spots run through these: attacks anomalous in *content* rather than
  flow shape (brute force, SQLi, XSS) hide inside ordinary HTTP, and attacks that
  live in *cross-flow* volume or concurrency (web scan, both DoS variants) can't
  be seen by scoring that reads one finished connection at a time. This revises
  the original expectation that "scans and floods stand out" — at the flow level,
  mostly they don't.
- **Scan type changes coverage.** A connect scan completes handshakes (every
  probe scorable); a stealth SYN scan does not (many "not scored"). Note which
  you ran.

## Results summary

One representative session per traffic type, scored offline with the release
model (alert threshold 0.46). **Rate** is the false-alarm rate on the benign
baseline and the detection rate on each attack.

| Session | Traffic | Scored flows | Flagged | Rate | Max score | Detail |
|---|---|---:|---:|---|---:|---|
| `normal_02` | benign baseline | 200 | 0 | **0.0% false alarms** | 0.36 | 20-min human-paced baseline |
| `portscan_01` | port scan (nmap) | 2,001 | 1,744 | **87.2% detected** | 0.99 | the one attack caught well |
| `bruteforce_01` | brute force (hydra) | 6,235 | 0 | 0.0% | 0.17 | [A](#finding-a--the-release-model-misses-http-brute-force), [B](#finding-b--start-tcpdump-before-the-attack-or-lose-half-the-flows) |
| `sqli_01` | SQL injection (sqlmap) | 101 | 0 | 0.0% | 0.34 | [C](#finding-c--the-release-model-misses-sql-injection) |
| `webscan_01` | web scan (nikto) | 8,276 | 0 | 0.0% | 0.32 | [D](#finding-d--the-release-model-misses-web-scanning-nikto) |
| `xss_01` | stored XSS | 3 | 0 | 0.0% | 0.17 | [E](#finding-e--the-release-model-misses-stored-xss) |
| `dos_synflood_01` | DoS SYN flood (hping3) | 8,769 | 26 | 0.3% | 0.61 | [F](#finding-f--the-syn-flood-is-the-first-attack-beacon-flags-but-is-really-caught-by-flow-accounting) |
| `dos_slow_01` | DoS slowloris (slowhttptest) | 321 | 0 | 0.0% | 0.27 | [G](#finding-g--slowloris-has-the-abnormal-flow-shape-beacon-measures-yet-is-still-missed) |

**Headline.** The benign baseline produced **0 false alarms in 200 flows
(0.0%)** — better than the independent eval's ~5% — and the only attack the
release model detects at the flow level is the **nmap port scan (87.2%)**, whose
many tiny, abnormal probe flows are exactly the shape BEACON scores high (max
0.99). Every content- or volume-based attack — brute force, SQL injection, web
scan, XSS, and both DoS variants — is missed or nearly so. The findings below
explain why, and group the misses into two blind spots: content anomalies that
hide inside normal HTTP, and cross-flow volume/concurrency that per-flow scoring
cannot see.

## Findings

Confirmed results from actual lab sessions. Add one entry per finding as you run
each attack.

### Finding A — the release model misses HTTP brute force

Session `bruteforce_01` (`hydra` against `POST /login`, ~11,800 connections)
produced **zero detections**: 0 of 6,235 scored flows were flagged. The whole
score distribution sat far below the 0.46 alert threshold:

| min | median | 90th pct | max | threshold |
|-----|--------|----------|-----|-----------|
| 0.06 | 0.10 | 0.12 | 0.17 | 0.46 |

The single most suspicious flow in the entire attack (0.17) was not even halfway
to the line, so this is a *confident* miss, not a borderline one.

**Why.** BEACON scores each flow in isolation from ~77 summary features
(duration, packet/byte counts, timings, TCP flags). One hydra login attempt — a
short, well-formed HTTP POST — is statistically indistinguishable from a normal
login at the flow level. The attack only exists in the **pattern across many
flows** (hundreds of near-identical POSTs to `/login` in seconds), and per-flow
scoring cannot see that cross-flow burst. This revises the Phase 4 table's
prediction that brute force would stand out: at the flow level, it does not.

**Reproduced.** A clean re-run `bruteforce_02` (`hydra -f` against a small
wordlist, tcpdump started first) gave the same result: 0 of 17 scored login
flows flagged. Same confident miss on a small, fully-labelled capture.

### Finding B — start tcpdump before the attack, or lose half the flows

In `bruteforce_01`, 5,573 of 11,824 connections (~47%) were dropped as
**"missing opening SYN"** and never scored:

```
not scored (see reason): 5589
  5573  missing opening SYN
    16  connection incomplete at end of capture
```

A flow is only scorable if the converter saw the connection's opening SYN.
Connections already in flight when tcpdump started have no handshake on tape, so
they cannot be reconstructed — the capture had been started *after* hydra was
already running.

This is a **capture-procedure issue, not a model result**: the flows that *were*
scored are still a clean, representative sample, so Finding A holds. To avoid it,
start tcpdump a few seconds before launching any attack and stop it a few seconds
after (see the caution in [Phase 4](#one-attack-per-session)). A high not-scored
count with this reason means the capture missed the start of the traffic.

Starting tcpdump first in `bruteforce_02` cut this loss from ~47% to ~28%
(7 of 25) — the remainder being the first few hydra connections that still
beat the capture. Start it a few seconds earlier to close the gap further.

### Finding C — the release model misses SQL injection

Session `sqli_01` (`sqlmap --dump -T users` against `GET /search`, 101
connections) produced **zero detections**: 0 of 101 scored flows were flagged,
and tcpdump started first gave a clean capture (all 101 scored, 98 matched to
the app log). The whole score distribution sat below the 0.46 threshold:

| min | median | 90th pct | max | threshold |
|-----|--------|----------|-----|-----------|
| 0.08 | 0.22 | 0.27 | 0.34 | 0.46 |

The most suspicious flow in the attack (0.34) never reached the line, so this
is a *confident* miss. Scores ran a little higher than brute force (max 0.34 vs
0.17), but still with comfortable margin.

**Why.** Each sqlmap request is a short, well-formed `GET /search` that differs
from a normal search only in the `q=` string — a payload the ~77 flow features
(duration, packet/byte counts, timings, TCP flags) never see. The injection
lives in the HTTP body, not the flow shape, so per-flow scoring cannot
distinguish it from ordinary browsing. This confirms the Phase 4 prediction that
SQL injection hides inside normal HTTP, and matches [Finding A](#finding-a--the-release-model-misses-http-brute-force):
attacks that are anomalous in *content* rather than *flow shape* are invisible
to BEACON.

### Finding D — the release model misses web scanning (nikto)

Session `webscan_01` (`nikto` against the app, ~108 s) generated **8,275 logged
requests** — overwhelmingly `GET` probes for files that don't exist (8,109 were
`404`s, e.g. `/index.php`, `/modules.php`, `/forum1.asp`), plus the usual nikto
oddities: `TRACE`/`TRACK`/`PROPFIND` methods, a Shellshock `User-Agent`
(`() { :; }; …`), and an XSS probe in the request path. It produced **8,276
scored flows and zero detections**: 0 flagged. The whole distribution sat below
the 0.46 threshold:

| min | median | 90th pct | max | threshold |
|-----|--------|----------|-----|-----------|
| 0.05 | 0.11 | 0.14 | 0.32 | 0.46 |

The single most suspicious flow (0.32) came closest of any attack so far but
still fell short of the line — a confident miss.

**Why.** This revises the Phase 4 table's guess that a web scan would stand out.
Each nikto request is an individually unremarkable short HTTP `GET`; the scan is
only visible in the **volume and 404 ratio across thousands of flows** (8k
requests in under two minutes, ~98% missing). Per-flow scoring sees each probe
in isolation and cannot see the burst — the same blind spot as HTTP brute force
([Finding A](#finding-a--the-release-model-misses-http-brute-force)). A scan that
lives in cross-flow volume, not flow shape, is invisible to BEACON, even though
the raw request log makes it glaringly obvious.

> **Matching note.** The scorer matched **0 of 8,276** flows back to the app log
> even though the app logged all 8,275 requests. The likely cause is ephemeral
> source-port reuse: with ~8k connections opened in ~108 s, `(src_ip, src_port)`
> is no longer unique within the time window, so the request-to-flow matcher has
> nothing unambiguous to key on. This is a limit of the matching step under high
> connection churn, not a scoring result — the 8,276 flows were still all scored.

### Finding E — the release model misses stored XSS

Session `xss_01` (three hand-made XSS payloads `POST`ed to `/comments`, 3
connections) produced **zero detections**: 0 of 3 scored flows were flagged, on a
clean capture (all 3 scored, all 3 matched to the app log). Every score sat far
below the 0.46 threshold:

| min | median | 90th pct | max | threshold |
|-----|--------|----------|-----|-----------|
| 0.12 | 0.17 | 0.17 | 0.17 | 0.46 |

The most suspicious flow (0.17) was nowhere near the line — a *confident* miss,
and almost identical to the brute-force distribution (also max 0.17). That
similarity is the point: both are short, well-formed HTTP POSTs, so they look
the same to BEACON.

**Why.** Each XSS request is an ordinary `POST /comments` that differs from a
legitimate comment only in the `body` form field — a `<script>` / `onerror`
payload the ~77 flow features (duration, packet/byte counts, timings, TCP flags)
never inspect. The attack lives entirely in the request *body*, and in what the
server later does with it (stores and serves it back unescaped), not in the flow
shape. Per-flow scoring therefore cannot tell it from normal browsing. This
confirms the Phase 4 prediction and joins [Finding A](#finding-a--the-release-model-misses-http-brute-force)
and [Finding C](#finding-c--the-release-model-misses-sql-injection):
content-anomalous attacks are invisible to BEACON.

> **Capture note.** The first two `xss_01` attempts scored **0 connections**
> while the app still logged the requests — the classic empty-pcap symptom. The
> cause was procedural (the `-w` capture not running over the curls / a stale
> empty pcap being scored), not the model: a live `tcpdump` to screen showed the
> Kali→target flows crossing `enp0s8` cleanly. Always read tcpdump's
> "packets captured" count at Ctrl+C — a `0` there means recapture before
> scoring.

### Finding F — the SYN flood is the first attack BEACON flags, but is really caught by flow accounting

Session `dos_synflood_01` (`hping3 -S --flood` against port 8080; scored on the
first 50,000-packet slice of the full capture — see the capture note below) is
the **first and only attack so far to produce any detections**: 26 of 8,769
scored flows were flagged. But at **0.3%** that is a sliver, and the flood as a
whole scored as strongly *benign*:

| min | median | 90th pct | max | threshold |
|-----|--------|----------|-----|-----------|
| 0.00 | 0.03 | 0.13 | 0.61 | 0.46 |

The median flood flow (0.03) is *lower* — more benign-looking — than brute force
(0.10) or SQL injection (0.22): a single half-open SYN connection is utterly
unremarkable per-flow. Only a thin tail of 26 flows (scores 0.465–0.605) crosses
the 0.46 line, and nothing suggests those 26 are a reliable signal rather than
the upper edge of noise. A 0.3% hit rate would miss the attack in practice.

**Why the real signal is flow accounting, not the score.** The flood's true
fingerprint is in the connection bookkeeping, not BEACON's per-flow output. Of
20,615 connections, **11,846 (~57%) were never scored** because they were
`connection incomplete at end of capture` (11,034) or `previous connection
incomplete` (812): the flood opens connections far faster than they complete, so
at any instant most are half-open. Add the sheer volume (20k connections in a
~43 s window) and the fact that **0 of 20,615 matched an app-log request** (an
HTTP flood completes no request, like the nmap row), and the attack is glaring
at the accounting level while nearly invisible at the scoring level. This refines
the Phase 4 prediction that floods "stand out": they do, but via
incompletion ratio and volume — the same cross-flow / flow-accounting signal as
[Finding B](#finding-b--start-tcpdump-before-the-attack-or-lose-half-the-flows),
not via the per-flow score. Unlike the content-anomalous attacks
([Finding A](#finding-a--the-release-model-misses-http-brute-force),
[C](#finding-c--the-release-model-misses-sql-injection),
[E](#finding-e--the-release-model-misses-stored-xss)), the flood at least leaves
a structural trace BEACON's pipeline exposes — just not through the score it was
built to read.

> **Capture / trim note.** The raw `--flood` capture was ~500k packets (31 MB) and
> too slow to score through Scapy, so it was trimmed to its first 50,000 packets
> (3.7 MB) with a streaming reader; the full pcap is kept as
> `dos_synflood_01_full.pcap`. The trim starts at the true beginning of the flood
> (opening SYNs intact), so the dominant not-scored reason is `incomplete at end
> of capture` — connections still half-open where the slice ends — rather than
> the `missing opening SYN` of [Finding B](#finding-b--start-tcpdump-before-the-attack-or-lose-half-the-flows).
> A SYN flood leaves most connections half-open regardless of trim length, so the
> ~57% incompletion ratio is representative, not an artifact of slicing.

### Finding G — slowloris has the abnormal flow shape BEACON measures, yet is still missed

Session `dos_slow_01` (`slowhttptest` in slowloris mode, ~300 connections held
open for 60 s) produced **zero detections**: 0 of 321 scored flows were flagged,
on a clean capture (321 scored, all 321 matched to the app log). The whole score
distribution sat far below the 0.46 threshold:

| min | median | 90th pct | max | threshold |
|-----|--------|----------|-----|-----------|
| 0.01 | 0.08 | 0.11 | 0.27 | 0.46 |

The most suspicious flow (0.27) was nowhere near the line — a *confident* miss,
and lower even than the SYN flood's tail ([Finding F](#finding-f--the-syn-flood-is-the-first-attack-beacon-flags-but-is-really-caught-by-flow-accounting), max 0.61).

**Why this one is the interesting miss.** Unlike every other missed attack, the
slowloris flows are genuinely abnormal in exactly the dimensions BEACON's ~77
features *do* measure: duration, packet counts and timings. These flows ran a
**median of 56.5 s (max 61.9 s) while exchanging only ~22 packets each** — a
minute-long connection that moves almost no data, nothing like a normal
sub-second `GET`. The content-anomaly explanation from
[Findings A](#finding-a--the-release-model-misses-http-brute-force),
C and E does **not** apply here: the attack is in the flow *shape*, not the
request body. BEACON still missed it, which points to a different cause — a
long-lived, low-rate connection looks to the model like an idle keep-alive or a
slow-but-legitimate transfer, a benign pattern well represented in its training
traffic. So an unusual flow shape is necessary but not sufficient for detection:
the model has learned that *slow* is normal.

This overturns the Phase 4 table's prediction that "long silent flows stand out."
Taken with [Finding F](#finding-f--the-syn-flood-is-the-first-attack-beacon-flags-but-is-really-caught-by-flow-accounting),
neither DoS variant is reliably caught at the per-flow score: the volumetric
flood is visible only through flow *accounting* (incompletion ratio and volume),
and the slow variant is visible only through *concurrency* — ~300 simultaneous
minute-long connections starving the server — which per-flow scoring, by
construction, cannot see. The real slowloris signal is how many of these flows
are open **at once**, not what any one of them scores.

> **Capture note.** 207 of 528 connections (~39%) were not scored as
> `missing opening SYN`, even though tcpdump was started first. With ~300
> connections opened in a tight window, ephemeral source-port reuse leaves the
> converter unable to pair some segments to a captured handshake — the same
> high-churn matching limit noted for the nikto scan in
> [Finding D](#finding-d--the-release-model-misses-web-scanning-nikto). The 321
> flows that *were* scored are a clean, representative sample (all matched to the
> log), so the zero-detection result holds.

### Finding H — the release model needs ~4 GB of free memory to load

The v0.2.0 model bundle is 916 MB on disk. Loading it peaks at **~4.1 GB**
of memory and settles at **~1.75 GB** once loaded (measured on Windows). On
the 6 GB Ubuntu Desktop target, with the desktop and NetShop using ~2 GB, the
load was killed by Linux's out-of-memory killer (`Killed`) until an 8 GB swap
file was added. After that it loaded (slowly) and scored live without trouble.

**Why it matters.** BEACON is meant to run as a light local engine next to the
host app (diagrams/Middleware.png). A ~4 GB load peak on a 1.75 GB model limits
which hosts can run it.

**What would fix it.** A smaller model (fewer or shallower trees), or exporting
it to ONNX as the middleware diagram plans, would cut both the file size and the
load peak. Until then, give the host ~4 GB free memory or swap for start-up.

---

## Files

| File | What it is |
|---|---|
| [`mock_app/`](mock_app/) | The NetShop vulnerable app and its request log |
| `normal_traffic.sh` | Human-paced normal traffic generator, run on Kali |
| `score_pcap.py` | Convert a pcap to flows, score with BEACON, match to the log |
| `live/events_api.py` | Live scoring service: `POST /events`, queue, BEACON scorer, alerts, `/metrics` |
| `live/post_events.py` | Adapter: batches flows from `packet_stream.py` and posts them to `/events` |
| `captures/sessions.csv` | One row per capture: label and time window |
| `captures/*.pcap`, `*_scored.csv` | Recordings and results (kept out of git) |
