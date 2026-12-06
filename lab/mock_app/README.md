# NetShop: mock vulnerable app for the BEACON lab

Phase 2 of [the traffic simulation plan](../../Reports/Traffic-Simulation-Plan.md).
A small Flask store with four deliberate holes. **Run it only on the isolated
host-only lab network.** By default it binds to the target's lab address
(`192.168.56.10:8080`), and it refuses to bind `0.0.0.0`.

| Endpoint | Hole | Attack it invites |
|---|---|---|
| `POST /login` | No rate limit or lockout; weak passwords (`admin` / `password123`) | Brute force (`hydra`) |
| `GET /search?q=` | Input pasted into the SQL; database errors shown | SQL injection (`sqlmap`) |
| `/comments` | Stored and rendered unescaped | Stored XSS |
| `GET /report?rounds=` | Client chooses the CPU cost (up to 5,000,000 SHA-256 rounds) | DoS |
| `GET /health` | None | Liveness check |

## Ground-truth log

Each completed request is appended to `logs/requests.jsonl`:

```json
{"ts": "2026-12-06T18:33:07.085+00:00", "src_ip": "192.168.56.20", "src_port": 61345,
 "method": "GET", "path": "/search", "query": "q=cam", "status": 200,
 "bytes": 849, "duration_ms": 2.88, "user_agent": "curl/8.7.1"}
```

Times are UTC. `src_ip` + `src_port` match the `Src IP` / `Src Port` of the
CICFlowMeter flow that carried the request. Connections that never finish a
request (port scans, Slowloris) are **not** in this log. Only the flow capture
sees them.

The database is rebuilt on every start (comments are wiped). Pass `--keep-db`
to keep them.

## Try it on your own computer (Windows)

To look around the app without the VMs, run it on `127.0.0.1` so only your
own computer can reach it. In PowerShell, from the repo folder:

```powershell
cd lab\mock_app
python -m venv .venv                                  # first time only
.venv\Scripts\python -m pip install -r requirements.txt   # first time only
.venv\Scripts\python app.py --host 127.0.0.1
```

Open <http://127.0.0.1:8080> in your browser. Press `Ctrl+C` in PowerShell to
stop the app. Next time, only the `cd` line and the last line are needed.

## Install on `beacon-target`

1. In VirtualBox, check that **Adapter 1 (NAT) has "Cable Connected" ticked**,
   because the next step needs the internet. Start `beacon-target`.
2. In a terminal on the target:
   ```bash
   sudo apt update && sudo apt install -y python3-venv
   ```
3. From the repo folder on Windows (PowerShell), copy the app's three files to
   the target. Don't use `scp -r` on the folder: that would also copy your
   Windows `.venv`, which doesn't work on Ubuntu.
   ```powershell
   ssh beacon@192.168.56.10 "mkdir -p ~/mock_app"
   scp lab/mock_app/app.py lab/mock_app/requirements.txt lab/mock_app/README.md beacon@192.168.56.10:~/mock_app/
   ```
   Keep the `:~/mock_app/` at the end. Without the `:`, scp copies to a local
   folder on Windows instead of the VM.
4. On the target (or over `ssh beacon@192.168.56.10`):
   ```bash
   cd ~/mock_app
   python3 -m venv .venv
   .venv/bin/pip install -r requirements.txt
   .venv/bin/python app.py
   ```
   Leave this running. Stop it with `Ctrl+C`.
5. Check it from both other machines:
   - Windows browser: <http://192.168.56.10:8080>
   - Kali terminal: `curl http://192.168.56.10:8080/health` should print `{"status":"ok"}`
6. Shut the target down and take a snapshot named `mock-app-installed`.

Before any attack session, untick "Cable Connected" on Adapter 1 of both VMs.
The app and the attacks only need the host-only network.

## Quick manual checks (from Kali)

```bash
# Brute force target: wrong password returns 401 and "Invalid username or password"
curl -s -o /dev/null -w "%{http_code}\n" -d "username=admin&password=x" http://192.168.56.10:8080/login

# SQL injection: dumps the users table
curl -s "http://192.168.56.10:8080/search?q=%27%20UNION%20SELECT%20username,password,1%20FROM%20users--"

# Hydra form string for Phase 4
# hydra -l admin -P /usr/share/wordlists/rockyou.txt -s 8080 192.168.56.10 \
#   http-post-form "/login:username=^USER^&password=^PASS^:F=Invalid username"
```
