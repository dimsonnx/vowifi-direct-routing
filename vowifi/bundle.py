"""Generate reviewable router scripts; the desktop planner never logs into a router."""
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import shlex

from . import __version__
from .discovery import all_addresses, validate_snapshot

PLATFORMS = ("keenetic-xkeen", "openwrt", "linux", "mikrotik")
TEMPLATES = Path(__file__).with_name("templates")


def token(value, label):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,31}", value):
        raise ValueError(f"Invalid {label}; use a literal interface/chain name")
    return value


def absolute_path(value, label):
    if not isinstance(value, str) or not re.fullmatch(r"/[A-Za-z0-9_./-]+", value):
        raise ValueError(f"Invalid {label}; use a simple absolute POSIX path")
    if ".." in value.split("/") or value == "/":
        raise ValueError(f"Unsafe {label}")
    return value


def normalize_options(platform, options):
    if platform not in PLATFORMS:
        raise ValueError("Unknown router platform")
    values = {
        "WAN_INTERFACE": token(options.get("wan_interface", "wan"), "logical WAN interface"),
        "WAN_DEVICE": token(options.get("wan_device", "eth0"), "WAN device"),
        "NDMS_INTERFACE": token(options.get("ndms_interface", "ISP"), "NDMS WAN interface"),
        "NDMC": absolute_path(options.get("ndmc", "/bin/ndmc"), "NDMS executable"),
        "XKEEN": absolute_path(options.get("xkeen", "/opt/sbin/xkeen"), "Xkeen executable"),
        "XKEEN_EXCLUDE": absolute_path(options.get("xkeen_exclude", "/opt/etc/xkeen/ip_exclude.lst"), "exclusion path"),
        "PBR_SERVICE": absolute_path(options.get("pbr_service", "/etc/init.d/pbr"), "pbr service"),
        "STATE_ROOT": absolute_path(options.get("state_root", "/run/vowifi-direct-routing" if platform == "linux" else "/opt/var/lib/vowifi-direct-routing" if platform == "keenetic-xkeen" else "/etc/vowifi-direct-routing"), "state directory"),
    }
    gateway = options.get("gateway")
    if platform != "openwrt":
        if gateway is None:
            raise ValueError("An explicit current IPv4 WAN gateway is required")
        address = ipaddress.ip_address(gateway)
        if address.version != 4 or address.is_unspecified or address.is_multicast or address.is_loopback or address.is_reserved:
            raise ValueError("WAN gateway must be a unicast IPv4 address")
        values["GATEWAY"] = str(address)
    else:
        values["GATEWAY"] = "unused"
    chains = options.get("tproxy_chains", [])
    if not isinstance(chains, list):
        raise ValueError("Proxy chains must be a list")
    for chain in chains:
        token(chain, "dedicated proxy chain")
        if chain.upper() in {"PREROUTING", "POSTROUTING", "INPUT", "OUTPUT", "FORWARD"}:
            raise ValueError("A builtin firewall chain cannot be used as a proxy bypass chain")
    values["TPROXY_CHAINS"] = " ".join(dict.fromkeys(chains))
    priority = int(options.get("rule_priority", 1000))
    protocol = int(options.get("route_protocol", 242))
    if not 1 <= priority <= 32765:
        raise ValueError("Rule priority must be between 1 and 32765")
    if not 200 <= protocol <= 250:
        raise ValueError("Choose an unused local route protocol in 200–250")
    values["RULE_PRIORITY"] = str(priority)
    values["ROUTE_PROTOCOL"] = str(protocol)
    return values


def write(path, text, executable=False):
    # open(..., newline=) also works on Python 3.9 and preserves POSIX LF on Windows.
    with path.open("w", encoding="utf-8", newline="\n") as target:
        target.write(text)
    path.chmod(0o700 if executable else 0o600)


def routeros_bundle(values, addresses):
    """RouterOS 7 import script. Hardware validation is explicitly outstanding."""
    tag = "VoWiFi_v1_" + values["PLAN_ID"]
    addrlist = "vowifi_" + values["PLAN_ID"]
    ips = ";".join('"' + a + '"' for a in addresses)
    header = f'''# RouterOS 7. Review, then /import file-name=apply.rsc verbose=yes.
# Generated template, not certified on RouterOS hardware.
:local tag "{tag}"
:local epdgList "{addrlist}"
:local gateway "{values['GATEWAY']}%{values['WAN_DEVICE']}"
:local targets {{{ips}}}
'''
    rollback = f'''# Removes ONLY entries with this plan's exact ownership comment.
:local tag "{tag}"
/ip firewall mangle remove [find where comment=$tag]
/routing rule remove [find where comment=$tag]
/ip firewall address-list remove [find where comment=$tag]
/ip route remove [find where comment=$tag]
'''
    apply = header + '''# Preflight before any mutation.
:if ([:len [/ip route find where comment=$tag]] > 0) do={ :error "Plan already present: verify or rollback first" }
:if ([:len [/routing rule find where comment=$tag]] > 0) do={ :error "Routing-rule comment collision" }
:if ([:len [/ip firewall mangle find where comment=$tag]] > 0) do={ :error "Mangle comment collision" }
:if ([:len [/ip firewall address-list find where comment=$tag]] > 0) do={ :error "Address-list comment collision" }
:if ([:len [/ip firewall address-list find where list=$epdgList]] > 0) do={ :error "Address-list name collision" }
:foreach address in=$targets do={
    :local dst ($address . "/32")
    :if ([:len [/ip route find where dst-address=$dst and routing-table="main"]] > 0) do={ :error "Existing host route: inspect before import" }
}
:do {
    :foreach address in=$targets do={
        :local dst ($address . "/32")
        /ip route add dst-address=$dst gateway=$gateway routing-table=main comment=$tag
        /ip firewall address-list add list=$epdgList address=$address comment=$tag
        :local prior [/routing rule find]
        :if ([:len $prior] > 0) do={
            /routing rule add dst-address=$dst action=lookup-only-in-table table=main comment=$tag place-before=[:pick $prior 0]
        } else={
            /routing rule add dst-address=$dst action=lookup-only-in-table table=main comment=$tag
        }
    }
    # Mangle routing marks have priority over ordinary routing rules.
    # Accept here stops later mangle processing for these destinations only;
    # it does not open filter/input ports or change srcnat rules.
    :foreach chainName in={"prerouting";"output"} do={
        :local prior [/ip firewall mangle find]
        :if ([:len $prior] > 0) do={
            /ip firewall mangle add chain=$chainName dst-address-list=$epdgList action=accept comment=$tag place-before=[:pick $prior 0]
        } else={
            /ip firewall mangle add chain=$chainName dst-address-list=$epdgList action=accept comment=$tag
        }
    }
} on-error={
    /ip firewall mangle remove [find where comment=$tag]
    /routing rule remove [find where comment=$tag]
    /ip firewall address-list remove [find where comment=$tag]
    /ip route remove [find where comment=$tag]
    :error "Import failed; removed entries tagged with this plan"
}
:put "Imported. Verify routing counters and a real VoWiFi call."
'''
    return apply, rollback


def generate(snapshot, platform, output, **options):
    snapshot = validate_snapshot(snapshot)
    values = normalize_options(platform, options)
    addresses = all_addresses(snapshot)
    identity = {"version": __version__, "platform": platform, "settings": values, "addresses": addresses}
    plan_id = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:16]
    values.update(PLAN_ID=plan_id, ADDRESSES=" ".join(addresses),
                  CIDRS=" ".join(a + "/32" for a in addresses))
    output = Path(output)
    # Existing plans are immutable: do not silently replace a reviewed script.
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    manifest = {"schema_version": 1, "tool_version": __version__, "plan_id": plan_id,
                "platform": platform, "discovery": snapshot, "settings": values,
                "address_count": len(addresses), "scope": "Public ePDG IPv4 destinations only",
                "privacy": "Generated plan includes your WAN settings; keep it private",
                "validation": "See docs/TEST-RESULTS.md for actual hardware coverage"}
    write(output / "manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    write(output / "epdg-ipv4.txt", "".join(a + "/32\n" for a in addresses))
    plan = (f"VoWiFi direct routing plan {plan_id}\nPlatform: {platform}\n"
            f"ePDG IPv4 addresses: {len(addresses)}\n"
            f"WAN gateway: {values['GATEWAY']}\nWAN device: {values['WAN_DEVICE']}\n"
            f"NDMS interface: {values['NDMS_INTERFACE']}\nLogical WAN: {values['WAN_INTERFACE']}\n"
            f"Private state: {values['STATE_ROOT']}/{plan_id}\n\n"
            + "\n".join(addresses) + "\n\n"
            "Review apply/rollback scripts before transferring them. IPv6 is not changed.\n"
            "Do not apply when the WAN gateway has changed since generation.\n"
            "A config check or IKE reply is not proof of a completed Wi-Fi voice call.\n")
    write(output / "PLAN.txt", plan)
    if platform == "mikrotik":
        apply, rollback = routeros_bundle(values, addresses)
        write(output / "apply.rsc", apply)
        write(output / "rollback.rsc", rollback)
    else:
        write(output / "plan.conf", "# Generated, validated settings. Keep private.\n" + "".join(
            key + "=" + shlex.quote(value) + "\n" for key, value in sorted(values.items())))
        write(output / "common.sh", (TEMPLATES / "common.sh").read_text())
        prefix = "keenetic" if platform == "keenetic-xkeen" else platform
        for action in ("apply", "verify", "rollback"):
            body = (TEMPLATES / f"{prefix}-{action}.sh").read_text()
            write(output / (action + ".sh"), "#!/bin/sh\n. \"$(dirname \"$0\")/common.sh\"\n" + body, True)
    if platform == "keenetic-xkeen":
        tag = "VoWiFi_v1_" + plan_id
        write(output / "routes-ndms.txt", "".join(
            f"ip route {a} {values['GATEWAY']} {values['NDMS_INTERFACE']} !{tag}\n" for a in addresses)
            + "system configuration save\n")
        # This .bat is imported into the ROUTER UI, not executed on Windows.
        write(output / "routes-import.bat", "".join(
            f"route ADD {a} MASK 255.255.255.255 {values['GATEWAY']} :: rem {tag}\n" for a in addresses))
    if platform == "linux":
        target = "/usr/local/lib/vowifi-direct-routing/" + plan_id
        write(output / "vowifi-direct-routing.service", f"""[Unit]
Description=VoWiFi ePDG direct WAN routes
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh {target}/apply.sh --apply
ExecStop=/bin/sh {target}/rollback.sh --apply

[Install]
WantedBy=multi-user.target
""")
    return manifest
