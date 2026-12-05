# Plan: Simulating Network Traffic Against a Mock Vulnerable App

Build it as a small isolated lab in five phases. Each phase works on its own
before you add the next.

## Phase 1: Set up an isolated lab

- **Two machines on a private network:** a **target** running the mock app,
  BEACON and the flow capture, and an **attacker** running the traffic
  generators. Use two VMs on a host-only network (VirtualBox or VMware), or two
  of your own devices on your own router.
- **Keep it isolated.** Don't run attack tools on the school or a home network
  you share, or against anything you don't own. A host-only VM network removes
  that risk entirely.
- **Suggested setup:** an Ubuntu VM as the target and a Kali Linux VM as the
  attacker, since Kali ships with most of the tools you'll need.

## Phase 2: Build the mock vulnerable app

- **A small web app** (Flask or Express) with a few deliberate holes that match
  what the model was trained on:
  - a login page with no rate limiting (brute force)
  - a search box that builds SQL from raw input (SQL injection)
  - a comment field that displays input unescaped (XSS)
  - an endpoint that's expensive to serve (DoS)
- **Optional benchmark:** to save time, also run an existing deliberately
  vulnerable app such as DVWA or OWASP Juice Shop (both run in Docker) and
  compare the two.
- **Logging:** have the app write each request with its source IP and
  timestamp. You'll need this later to know which traffic was an attack.

## Phase 3: Turn traffic into flows

- **Run CICFlowMeter on the target's network interface.** It turns live packets
  into the same 77-feature flow records BEACON expects.
- **Record first, score later.** Start with `tcpdump` to save a `.pcap`,
  convert it with CICFlowMeter, and score the CSV with `python -m beacon.csv`.
  Move to live capture once that works.
- **Flows only appear when a connection finishes or times out,** so expect a
  delay between an attack and its alert.

## Phase 4: Generate traffic from the attacker

- **Normal traffic first:** browse the app, or script normal logins and
  searches. Capture at least 30–60 minutes. This baseline is how you measure
  false alarms.
- **Then one attack type per session,** each in its own timed window:

| Attack | Tool on Kali |
|---|---|
| Port scan | `nmap` |
| Brute force | `hydra` against the login page |
| SQL injection | `sqlmap` against the search box |
| Web scan / XSS | `nikto`, or hand-made payloads |
| DoS | `hping3`, or `slowhttptest` (Slowloris) |

- **Ground truth:** label flows by the attacker's IP and the time window of
  each session. This is how you'll know whether each alert was right.

## Phase 5: Connect it to BEACON and measure

- **Feed the flows to the worker,** the same way `simulate_traffic.py` does, or
  build the small `POST /events` layer from the middleware diagram in front of it.
- **Report** detection rate per attack type and false-alarm rate on normal traffic.

## Things to expect

- **More false alarms than in your experiments.** The model learned the CIC
  labs' networks, and your network will look different. That domain shift is an
  important finding in itself, so report it.
- **Some attacks are invisible at the flow level.** SQL injection and XSS mostly
  hide inside normal-looking HTTP requests. The 2018 results already showed low
  recall for web attacks. Scans, brute force and DoS should be detected much
  better.
- **Check the CICFlowMeter version.** Its output headers vary by version.
  BEACON's feature adapter already handles the common ones, but check on the
  first CSV.

## Suggested order

1. Lab VMs and the mock app.
2. Normal traffic captured to a pcap, scored offline.
3. One easy attack (port scan or brute force), scored offline.
4. The other attacks.
5. Live capture to BEACON in real time.
6. The `POST /events` middleware layer.

Getting one attack detected offline first proves the whole pipeline before you
spend time on the live parts.
