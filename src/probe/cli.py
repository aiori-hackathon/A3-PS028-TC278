"""happylab: HappyLab as a one-command probe. Output is JSON Lines, one happylab-probe/1 object per run.

  happylab replay RECORD.json|RUN.pcap|DIR ...   re-parse committed captures (no sudo, no lab)
  happylab replay --scheme https LONE.pcap       a capture without a record (default scheme http)
  happylab run --scenario S1 --client curl --json
                                                 one live demo run through scripts/demo.sh (needs the lab
                                                 and sudo, which demo.sh asks for), then replayed

With replay, and with run --json, stdout carries only the JSON Lines; every message goes to stderr.
Replay exit status: 0 every input replayed and identical to its record (or had none), 1 some input refused or
re-derived differently from its record (the others are still written), 2 usage error.
Run exit status: demo.sh's (3: finished but flagged, object still written; see src/probe/live.py).
The format: schemas/happylab-probe-1.schema.json and docs/integration.md.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from probe import live
from probe import replay as rp


def cmd_replay(args: argparse.Namespace) -> int:
    rc = 0
    for path in rp.expand([Path(p) for p in args.inputs]):
        try:
            obj = rp.replay_path(path, args.scheme)
        except rp.ProbeError as exc:
            print(f"happylab replay: refused: {exc}", file=sys.stderr)
            rc = 1
            continue
        if obj["record_check"]["status"] == "differs":
            print(f"happylab replay: {obj['run_id']}: re-derived values differ from the record in "
                  + ", ".join(obj["record_check"]["differences"]), file=sys.stderr)
            rc = 1
        sys.stdout.write(rp.dumps(obj) + "\n")
        sys.stdout.flush()
    return rc


def cmd_run(args: argparse.Namespace) -> int:
    return live.run(args.scenario, args.client, args.link, args.json)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="happylab", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)
    r = sub.add_parser("replay", help="re-parse committed captures; one JSON object per run")
    r.add_argument("inputs", nargs="+", metavar="RECORD|PCAP|DIR")
    r.add_argument("--scheme", default="http",
                   help="for a capture with no record beside it: http (port 80) or https (port 443). "
                        "quic is refused")
    r.set_defaults(func=cmd_replay)
    lv = sub.add_parser("run", help="one live demo run (scripts/demo.sh), written to data/demo/ only, then replayed")
    lv.add_argument("--scenario", required=True, help="one scenario ID, e.g. S1")
    lv.add_argument("--client", required=True, help="one client label, e.g. curl, chromium, curl@he200")
    lv.add_argument("--link", default="veth", choices=live.LINKS, help="lab link (default veth)")
    lv.add_argument("--json", action="store_true",
                    help="print the probe object on stdout; demo.sh's progress then goes to stderr")
    lv.set_defaults(func=cmd_run)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
