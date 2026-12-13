# Pilot diagnostics

`wifi_real_diag.sh` is a **pilot diagnostic** for the `wifi-real` testbed. It looks for the cause of the
extra delay that made the pilot's isolation reference fail. The tests, what each separates and the
decision rule are fixed in [`docs/findings/wifi_real.md`](../../../docs/findings/wifi_real.md),
"Diagnostic pilot plan (12 Dec 2026)".

- It starts no client (no curl, no Chromium) and **writes no run records**. Its output is never part of a
  dataset.
- Output goes to `captures/diag/<UTC>_PILOT_wifi_real_diag/`: `diag.log`, one pcap per interface
  (`hl-rsta`, `hl-rap`, `hl-ifbr`; only the diagnostic's ICMP, ICMPv6 and UDP port 45999) and the tcpdump
  logs. `captures/` is gitignored and never committed.
- It changes only the qdiscs on `hl-rap` and `hl-ifbr` inside `hl-server`, and ends with no netem on
  `hl-rap`. **It must be followed by teardown**, also if it stops part-way. Never run a session or a
  campaign on the link it leaves behind.

```bash
sudo src/lab/wifi_real_setup.sh
sudo src/lab/diag/wifi_real_diag.sh      # about 15 minutes
sudo src/lab/wifi_real_teardown.sh       # always
```

`hold.py` is its helper: a UDP echo server that waits a given time before it replies, so the same 20 ms
gap exists on the link without a netem delay.

`diag_summary.py` recomputes every number of the recorded result ("Diagnostic pilot result (13 Dec 2026)" in
`docs/findings/wifi_real.md`) from `diag.log`, the three captures and the session logs. It is read-only, needs
no root and runs on the machine that holds the captures:
`.venv/bin/python src/lab/diag/diag_summary.py`.
