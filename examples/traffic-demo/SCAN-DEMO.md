# Horizontal scan demo

From this directory, run the following command with the prepared holdout in place. Open the React dashboard at `http://127.0.0.1:43127`. It shows each flow's endpoints, packet count, both model scores and the scoped alert. The complete per-flow CSV includes the ground truth.

```shell
npm run demo:scan
```

In a host application use `scoreCapture(pcapReadable, {scope: 'horizontal-scan'})`. An alert in this mode means the connection was classified as part of a horizontal scan. A negative decision leaves the other attack families outside this demo's scope. The default integration can also report alerts from the broad trial02 model. [Node integration and live capture setup](README.md)

## Results

The final policy was committed at `f43a785` before the following held-out windows were scored. The two IoT-23 malware windows each contain a contiguous prefix ending at the 2,000th IPv4/TCP packet. The classifier received the timestamped packet stream. Only the evaluator read the labels.

| Held-out source and label | Scan alerts | Scan negatives | Undetermined |
|---|---:|---:|---:|
| Hajime 9-1, horizontal scan | 1,955 | 15 | 0 |
| Hajime 9-1, benign | 1 | 3 | 2 |
| Torii 20-1, benign | 0 | 0 | 1 |
| Torii 20-1, bot command and control | 0 | 4 | 0 |
| Amazon Echo 5-1, benign | 0 | 27 | 39 |
| CIC-DDoS2019 benign capture excerpt, capture-level label | 4 | 379 | 356 |

All 1,970 scan events matched the Zeek connection start time, direction and endpoint ports. Scan recall was 99.24% in this window. Of the 1,955 alerts, 1,940 had the same score of 0.50653, just above the fixed 0.5 threshold. These repeated measurements come from one scanning host. One additional Hajime event had no matching label and no decision. The broad model received zero completed scan flows in this excerpt. The scan model could use the observed opening packets when the capture ended. A trace that cuts off a responder's reply can change that decision.

The CIC-DDoS2019 excerpt produced 4 false alerts among 383 records with scan scores (1.04%). Its 356 remaining records lacked enough visible traffic to score. In the Hajime window, one of only four scorable benign records raised a false alert. These capture-specific rates have different denominators and different strengths of labeling. [CIC-DDoS2019 excerpt and checksums](https://zenodo.org/records/17121740) · [IoT-23 capture descriptions](https://www.stratosphereips.org/datasets-iot23)

## Model and development history

The scan model uses class-balanced logistic regression. It sees two bounded counts from the preceding 60 seconds at the opening SYN and one bit indicating a responder SYN+ACK by the time the record is emitted. The counts are distinct destinations for the source across all TCP services and on the current service. Each count is capped at 16. The predictor has no address, raw port number, payload, label or dataset identifier as an input.

Training matched the original SYN to the Zeek start timestamp and directional tuple. The fit used 134,474 labeled scan starts and 2,622 benign starts with two or more observed destinations. Cases 3-1 and 4-1 supplied the matched examples. Case 8-1 supplied zero eligible starts. The coefficients, class counts and feature definitions ship with the adapter. The scan threshold is 0.5. A single observed destination on the current service yields zero under the final attribution rule. [Training code](train_scan.py) · [Fitted model](scan_model.json) · [Zeek connection history](https://docs.zeek.org/en/current/scripts/base/protocols/conn/main.zeek.html)

The first candidate flagged 379 of 386 scan records and all 40 benign records from the same source in the Hide and Seek 1-1 development window. It assigned the source's activity on other services to individual connections. Requiring a second destination on the current service reduced those 40 false alerts to zero. The revised policy flagged 375 of the 386 scan records, missing four more than the first candidate. The single record in the 7-3 benign-device window began midstream and remained undetermined. These development windows influenced the attribution fix and are excluded from the independent recall claim.

The original broad detector also struggled on independently captured bot and DDoS traffic. Its separate baseline report includes unscored coverage. [Frozen trial02 evaluation](INDEPENDENT.md)

## Reproduce

Use the Python environment described in the demo README. Place each original PCAP at `runs/independent-iot23/<scenario>/traffic.pcap` and the scenario's top-level Zeek connection log at `labels.log`. For 9-1 use the first 4 MiB of the PCAP and first 8 MiB of the log. For the additional benign Echo 5-1 check use the first 64 MiB of the PCAP and the full log. All other listed files are complete. The preparation step checks the SHA-256 of exactly those bytes. For 7-3 the original directory supplies an unlabeled Zeek log and the scenario-level benign designation. [9-1](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-IoT-Malware-Capture-9-1/) · [20-1](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-IoT-Malware-Capture-20-1/) · [5-1](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-Honeypot-Capture-5-1/) · [1-1](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-IoT-Malware-Capture-1-1/) · [7-3](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-Honeypot-Capture-7-3/)

```powershell
$root = 'runs/independent-iot23'
$python = '../../.venv/Scripts/python'
& $python scan_holdout.py prepare $root --phase holdout
foreach ($scenario in 'CTU-IoT-Malware-Capture-9-1', 'CTU-IoT-Malware-Capture-20-1') {
    $dir = Join-Path $root $scenario
    node monitor.mjs --horizontal-scan (Join-Path $dir window.pcap) | Out-File -Encoding utf8 (Join-Path $dir decisions.jsonl)
    if ($LASTEXITCODE -ne 0) { throw "Monitor failed for $scenario" }
}
& $python scan_holdout.py evaluate $root --phase holdout
```

The resulting `scan-holdout-decisions.csv` includes every monitor event, both scores, alert, coverage reason, label and match method. The evaluator requires an exact start for 9-1 because its label file is a prefix. For complete logs it can also use a label shared by all records on the same bidirectional tuple. For the development comparison use `--phase development` and the 1-1 and 7-3 inputs. For the additional benign device use `--phase benign`, which retains the first 25,000 IPv4/TCP packets of 5-1. For the CIC benign check, pass the complete `CIC-DDoS-2019-Benign.pcap` from the cited deposit directly to `node monitor.mjs --horizontal-scan`.

To reproduce the fit from the pinned development inputs, run `python train_scan.py runs/independent-iot23 runs/refit.json`. To run the live control test on a new capture, run `npm run test:live -- --horizontal-scan`. The verified run scored 48 of 48 connections before the stream ended, with zero scoped scan alerts and three broad model flags. The host captured 433 packets with zero kernel drops.

Run `node verify-open-scan.mjs runs/independent-iot23/CTU-IoT-Malware-Capture-9-1` to feed held-out packets into an open stream. The check waits for a scan alert matched to a labeled start and rejects any decision produced by file closure. In the verified run it matched Zeek UID `CF0lQrd6VJxG2Yiej` on the 120-second idle timeout. The scan model scored it 0.50152 and alerted. The broad model scored it 0.30128 and left it unflagged.
