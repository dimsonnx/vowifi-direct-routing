#!/usr/bin/env python3
"""Stateful command boundary used by installer integration tests.

This emulates routing/configuration commands, not a physical router or IMS.
All state stays in a temporary directory. The generated shell scripts really
execute; none of their ip/iptables/ndmc/uci commands reaches the host system.
"""
import ipaddress
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

path = Path(os.environ["MOCK_STATE"])
state = json.loads(path.read_text())
name = Path(sys.argv[0]).name
args = sys.argv[1:]
code = 0
output = ""


def abort(message="mock command failed"):
    global code, output
    code = 1
    output = message


def once(key):
    if state.get("failures", {}).get(key):
        state["failures"][key] = False
        return True
    return False


def route_line(address, row):
    return f"{address} via {row['gateway']} dev {row.get('device', 'eth3')} proto {row.get('proto', 'static')}"


if name == "id":
    output = "0"
elif name == "timeout":
    # Preserve argv boundaries and the real exit status of the requested command.
    raise SystemExit(subprocess.call(args[1:]))
elif name == "ndmc":
    command = shlex.split(args[1])
    if command == ["show", "running-config"]:
        output = "! Synthetic NDMS\nsystem hostname synthetic\n" + "\n".join(
            f"ip route {a} {r['gateway']} {r.get('interface', 'ISP')} {r.get('comment', '!existing')}"
            for a, r in sorted(state["routes"].items()))
    elif command[:2] == ["ip", "route"]:
        address, gateway, interface, comment = command[2:6]
        if once("route:" + address):
            abort("injected NDMS route failure")
        else:
            state["routes"][address] = {"gateway": gateway, "interface": interface,
                                         "device": "eth3", "comment": comment}
    elif command[:3] == ["no", "ip", "route"]:
        state["routes"].pop(command[3], None)
    elif command == ["system", "configuration", "save"]:
        state["configuration_saves"] += 1
    else:
        abort("unknown synthetic NDMS command")
elif name == "xkeen":
    state["proxy_restarts"] += 1
    if once("proxy_restart"):
        abort("injected proxy restart failure")
    else:
        rows = Path(os.environ["MOCK_EXCLUSION"]).read_text().splitlines()
        state["proxy_ips"] = []
        for row in rows:
            try:
                network = ipaddress.ip_network(row.strip())
                if network.version == 4:
                    state["proxy_ips"].append(str(network))
            except ValueError:
                pass
elif name == "ip":
    args = [a for a in args if a != '-N']
    if args[:2] == ["link", "show"]:
        if args[2] not in {"eth3", "eth0", "wan0"}: abort("device not found")
    elif args[:2] == ["route", "get"]:
        address = args[2]
        output = route_line(address, state["routes"][address]) if address in state["routes"] else f"{address} dev wg0"
    elif args[:3] == ["-4", "route", "show"]:
        if "exact" in args:
            address = args[args.index("exact")+1].removesuffix("/32")
            if address in state["routes"]: output = route_line(address, state["routes"][address])
        elif "proto" in args:
            proto = args[args.index("proto")+1]
            output = "\n".join(route_line(a, r) for a, r in state["routes"].items() if str(r.get("proto")) == proto)
    elif args[:3] in (["-4", "route", "add"], ["-4", "route", "del"]):
        action, address = args[2], args[3].removesuffix("/32")
        if action == "add":
            if address in state["routes"]: abort("route exists")
            else:
                state["routes"][address] = {"gateway": args[args.index("via")+1],
                                             "device": args[args.index("dev")+1],
                                             "proto": args[args.index("proto")+1]}
        else:
            state["routes"].pop(address, None)
    elif args[:3] == ["-4", "rule", "show"]:
        output = "\n".join(f"{r['priority']}: from all to {r['address']} lookup main" for r in state["rules"])
    elif args[:3] in (["-4", "rule", "add"], ["-4", "rule", "del"]):
        action = args[2]
        rule = {"priority": args[args.index("priority")+1], "address": args[args.index("to")+1]}
        if action == "add":
            if once("rule:" + rule["address"]): abort("injected rule failure")
            else: state["rules"].append(rule)
        elif rule in state["rules"]: state["rules"].remove(rule)
    else:
        abort("unknown synthetic ip command")
elif name == "iptables":
    operation = args[2]
    chain = args[3]
    if operation == "-S":
        if chain not in {"xkeen", "xkeen_mask", "mihomo"}:
            abort("missing proxy chain")
        else:
            output = f"-N {chain}\n" + "\n".join(f"-A {chain} -d {a} -j RETURN" for a in state["proxy_ips"])
    else:
        rule = {"chain": chain, "address": args[args.index("-d")+1], "tag": args[args.index("--comment")+1]}
        if operation == "-I": state["firewall"].append(rule)
        elif operation == "-C":
            if rule not in state["firewall"]: abort("rule absent")
        elif operation == "-D":
            if rule in state["firewall"]: state["firewall"].remove(rule)
            else: abort("rule absent")
        else: abort("unknown synthetic iptables command")
elif name == "uci":
    args = [a for a in args if a != "-q"]
    operation = args[0]
    if operation == "get":
        key = args[1]
        if key in state["uci"]: output = state["uci"][key]
        else: abort("entry not found")
    elif operation == "changes": output = "\n".join(state["uci_pending"])
    elif operation == "export": output = json.dumps(state["uci"])
    elif operation == "set":
        key, value = args[1].split("=", 1)
        state["uci"][key] = value
        state["uci_pending"].append(key + "='" + value + "'")
    elif operation == "reorder":
        state["uci_pending"].append(args[1])
    elif operation == "commit":
        state["uci_committed"] = dict(state["uci"])
        state["uci_pending"] = []
    elif operation in {"delete", "revert"}:
        prefix = args[1]
        for key in list(state["uci"]):
            if key == prefix or key.startswith(prefix + "."): del state["uci"][key]
        if operation == "revert":
            for key, value in state["uci_committed"].items():
                if key == prefix or key.startswith(prefix + "."): state["uci"][key] = value
            state["uci_pending"] = [l for l in state["uci_pending"] if not l.startswith(prefix)]
        else: state["uci_pending"].append("-" + prefix)
    else: abort("unknown synthetic UCI command")
elif name == "pbr-init":
    if args == ["restart"]:
        state["pbr_restarts"] += 1
        if once("pbr_restart"):
            state["pbr_ok"] = False; abort("injected pbr restart failure")
        else: state["pbr_ok"] = True
    elif args == ["status"]:
        if not state["pbr_ok"]: abort("service unhealthy")
    else: abort("unknown pbr service command")
else:
    abort("unknown mocked executable")

path.write_text(json.dumps(state))
if output:
    print(output)
raise SystemExit(code)
