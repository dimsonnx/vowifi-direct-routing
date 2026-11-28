"""Dependency-free desktop CLI: discover DNS and generate, never deploy implicitly."""
import argparse
import json
import os
from pathlib import Path
import sys

from . import __version__
from .bundle import PLATFORMS, generate
from .carriers import CARRIERS
from .discovery import load_snapshot, resolve
from .pcap import compare
from .ike import probe
from .discovery import all_addresses


def write_private_json(path, data):
    """Create once with private permissions from the first byte, regardless of umask."""
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    with open(path, 'x', encoding='utf-8', opener=lambda name, flags: os.open(name, flags, 0o600)) as target:
        target.write(json.dumps(data, ensure_ascii=False, indent=2) + '\n')


def main(argv=None):
    parser = argparse.ArgumentParser(description="VoWiFi destination routing planner")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    dns = commands.add_parser("discover", help="Resolve selected operator ePDG A records")
    dns.add_argument("--carrier", action="append", choices=CARRIERS, dest="carriers")
    dns.add_argument("--output", required=True, type=Path)
    gen = commands.add_parser("generate", help="Generate a new private install/rollback bundle")
    gen.add_argument("--platform", choices=PLATFORMS, required=True)
    gen.add_argument("--snapshot", type=Path, help="Explicit offline DNS snapshot; otherwise resolve now")
    gen.add_argument("--carrier", action="append", choices=CARRIERS, dest="carriers")
    gen.add_argument("--out", required=True, type=Path)
    gen.add_argument("--gateway")
    gen.add_argument("--wan-device", default="eth0")
    gen.add_argument("--wan-interface", default="wan")
    gen.add_argument("--ndms-interface", default="ISP")
    gen.add_argument("--ndmc", default="/bin/ndmc")
    gen.add_argument("--xkeen", default="/opt/sbin/xkeen")
    gen.add_argument("--xkeen-exclude", default="/opt/etc/xkeen/ip_exclude.lst")
    gen.add_argument("--pbr-service", default="/etc/init.d/pbr")
    gen.add_argument("--state-root")
    gen.add_argument("--tproxy-chain", action="append", dest="tproxy_chains", default=[])
    gen.add_argument("--rule-priority", type=int, default=1000)
    gen.add_argument("--route-protocol", type=int, default=242)
    analyze = commands.add_parser("analyze", help="Compare filtered LAN/WAN classic PCAP files locally")
    analyze.add_argument("--lan", type=Path, required=True)
    analyze.add_argument("--wan", type=Path, required=True)
    analyze.add_argument("--phone-ip", required=True)
    analyze.add_argument("--wan-ip", required=True)
    analyze.add_argument("--snapshot", type=Path, required=True)
    analyze.add_argument("--clock-budget-ms", type=int, default=250)
    analyze.add_argument("--output", type=Path, required=True)
    ike = commands.add_parser("probe", help="Preview or send bounded unauthenticated IKE SA_INIT probes")
    ike.add_argument("--snapshot", type=Path, required=True)
    ike.add_argument("--timeout", type=float, default=2)
    ike.add_argument("--run", action="store_true", help="Actually send UDP; without this flag only list targets")
    args = parser.parse_args(argv)
    try:
        carriers = getattr(args, "carriers", None) or list(CARRIERS)
        if len(carriers) != len(set(carriers)):
            raise ValueError("A carrier must not be repeated")
        if args.command == "probe":
            data = load_snapshot(args.snapshot)
            if not 0.1 <= args.timeout <= 5:
                raise ValueError("Probe timeout must be 0.1–5 seconds")
            for address in all_addresses(data):
                for port in (500, 4500):
                    result = probe(address, port, args.timeout) if args.run else {
                        "destination": address, "port": port, "mode": "preview; pass --run to send at most two SA_INIT requests"}
                    print(json.dumps(result, ensure_ascii=False), flush=True)
        elif args.command == "analyze":
            data = compare(args.lan, args.wan, args.phone_ip, args.wan_ip,
                           load_snapshot(args.snapshot), args.clock_budget_ms)
            write_private_json(args.output, data)
            print(f"Saved local metadata comparison to {args.output}; no voice payload exported")
        elif args.command == "discover":
            data = resolve(carriers)
            write_private_json(args.output, data)
            print(f"Saved {len(data['carriers'])} carrier records to {args.output}")
        else:
            data = load_snapshot(args.snapshot) if args.snapshot else resolve(carriers)
            if args.snapshot and args.carriers:
                data["carriers"] = [r for r in data["carriers"] if r["id"] in carriers]
                if len(data["carriers"]) != len(carriers):
                    raise ValueError("Selected carrier is missing from snapshot")
            options = {key: value for key, value in vars(args).items() if key not in {
                "command", "platform", "snapshot", "carriers", "out"} and value is not None}
            manifest = generate(data, args.platform, args.out, **options)
            print(f"Generated plan {manifest['plan_id']} with {manifest['address_count']} IPv4 destinations: {args.out}")
            print("No router connection or change was made. Review PLAN.txt and apply/rollback scripts.")
        return 0
    except (ValueError, OSError, TypeError, json.JSONDecodeError) as error:
        parser.exit(2, f"ERROR: {error}\n")


if __name__ == "__main__":
    sys.exit(main())
