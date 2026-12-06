# Independent packet capture evaluation

The frozen trial02 model flagged zero of 156 scored monitor events from the three target traffic groups and seven of 142 scored benign events. The 2017/2018 CIC training and threshold-selection workflow used different captures. This experiment used previously recorded packets, preserved their capture timestamps, and passed the sampled frames through the Node capture monitor with the saved threshold of 0.460740417928305.

| Source label | Sampled endpoint tuples | Flagged events | Unflagged events | Unscored events | Tuples with any score |
|---|---:|---:|---:|---:|---:|
| CIC-DDoS2019 SYN flood capture | 64 | 0 | 21 | 64 | 21 |
| IoT-23 horizontal port scan | 64 | 0 | 65 | 0 | 64 |
| IoT-23 bot command and control | 72 | 0 | 70 | 4 | 70 |
| IoT-23 benign | 130 | 7 | 135 | 5 | 128 |

An endpoint tuple is the pair of IPv4 addresses and TCP ports in either direction within one capture. The monitor can emit multiple events for a tuple. It returned 45 incomplete-at-EOF events and 28 events missing an opening SYN. The benign event false alert rate was 7/142 (4.93%). The sample sizes, capture boundaries, and choice of IPv4/TCP limit the conclusions to these samples.

## Inputs and labels

* Stratosphere Laboratory's IoT-23 v2 scenarios provide packet captures and expert-labeled Zeek connection logs. Use the original PCAP from each scenario's `pcap/` directory and its top-level labeled Zeek connection log. Save these as `runs/independent-iot23/<scenario>/traffic.pcap` and `labels.log` beneath the same scenario directory. The preparation script checks both SHA-256 digests for each scenario. [Muhstik 3-1](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-IoT-Malware-Capture-3-1/) · [Hakai 8-1](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-IoT-Malware-Capture-8-1/) · [Philips Hue 4-1](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-Honeypot-Capture-4-1/) · [Garcia, Parmisano and Erquiaga, IoT-23](https://doi.org/10.5281/zenodo.4743746)
* Antonio, Jonathan and Leon Saputra's 2025 deposit includes an excerpt of UNB's CIC-DDoS2019 SYN flood capture. Save `CIC-DDoS-2019-SynFlood.pcap` in `runs/ddos2019/`. The preparation script checks the MD5 from the deposit. The SYN flood label applies to the capture as a whole. Individual emitted events have no separately verified ground truth. [Sample record and file](https://doi.org/10.5281/zenodo.17121740) · [Sharafaldin et al., CIC-DDoS2019](https://www.unb.ca/cic/datasets/ddos-2019.html)

For each IoT-23 scenario, the sampler selects up to 64 IPv4/TCP records per eligible label in SHA-256 order of the Zeek connection UID. The DDoS sampler selects 64 tuples in hash order. Both retain all original packets on each selected tuple. Selection is independent of model scores. The monitor sees only the packets. The evaluator joins the family afterward using the capture and bidirectional endpoints. For IoT-23, it checks agreement across all labeled TCP records sharing those endpoints and marks disagreements ambiguous.

## Repeat the evaluation

Start in `examples/traffic-demo` with the four source directories populated and the verified BEACON model installed. The commands below use the checkout's Windows Python environment.

```powershell
../../.venv/Scripts/python independent_iot23.py runs/independent-iot23
../../.venv/Scripts/python independent_ddos.py runs/ddos2019
$names = 'CTU-IoT-Malware-Capture-3-1', 'CTU-IoT-Malware-Capture-8-1', 'CTU-Honeypot-Capture-4-1'
$directories = @($names | ForEach-Object { Get-Item (Join-Path runs/independent-iot23 $_) }) + @(Get-Item runs/ddos2019)
foreach ($directory in $directories) {
    $sample = Join-Path $directory.FullName 'sample.pcap'
    $events = Join-Path $directory.FullName 'events.jsonl'
    node monitor.mjs $sample | Out-File -LiteralPath $events -Encoding utf8
    if ($LASTEXITCODE -ne 0) { throw "Monitor failed for $sample" }
}
../../.venv/Scripts/python independent_results.py runs
```

`runs/independent-decisions.csv` records the capture, label, endpoints, time, packet count, termination, score, flag and any exclusion reason. The published counts above use the original run with model SHA-256 `af85d55ad36bc72d1adf796ff447f42aa826ff61cce2f5f0e6db616e2dde97fd`. These samples can now guide development. A subsequent efficacy test needs separate captures if this result influences training or threshold selection.
