"""Validate discovery results before they become privileged router commands."""
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import socket

from .carriers import CARRIERS, discovery_name


def public_ipv4(value):
    address = ipaddress.ip_address(value)
    if (address.version != 4 or not address.is_global or address.is_multicast
            or address.is_reserved or address.is_unspecified):
        raise ValueError(f"Not a public unicast IPv4 ePDG address: {value}")
    return str(address)


def validate_snapshot(data):
    """Accept a bounded, explicit schema, including user-supplied offline files."""
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise ValueError("Expected an ePDG snapshot with schema_version=1")
    rows = data.get("carriers")
    if not isinstance(rows, list) or not 1 <= len(rows) <= len(CARRIERS):
        raise ValueError("Snapshot must contain 1–4 known carriers")
    seen = set()
    normalized = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Invalid carrier record")
        key = row.get("id")
        if key not in CARRIERS or key in seen:
            raise ValueError("Unknown or repeated carrier")
        seen.add(key)
        if row.get("fqdn") != discovery_name(key):
            raise ValueError("Discovery name does not match the operator")
        addresses = row.get("ipv4")
        if not isinstance(addresses, list) or not 1 <= len(addresses) <= 16:
            raise ValueError("Each carrier needs 1–16 public IPv4 answers")
        addresses = sorted({public_ipv4(a) for a in addresses}, key=ipaddress.ip_address)
        normalized.append({"id": key, "fqdn": discovery_name(key), "ipv4": addresses})
    # Ignore arbitrary extra fields rather than copying untrusted metadata to a plan.
    return {"schema_version": 1, "captured_at": str(data.get("captured_at", "unknown"))[:80],
            "source": str(data.get("source", "offline snapshot"))[:120],
            "carriers": sorted(normalized, key=lambda x: x["id"])}


def resolve(carriers, resolver=socket.getaddrinfo):
    rows = []
    for key in carriers:
        if key not in CARRIERS:
            raise ValueError(f"Unknown carrier: {key}")
        name = discovery_name(key)
        try:
            answers = resolver(name, 4500, socket.AF_INET, socket.SOCK_DGRAM)
        except OSError as error:
            raise ValueError(f"DNS failed for {key}: {error}") from error
        addresses = sorted({public_ipv4(answer[4][0]) for answer in answers})
        if not addresses:
            raise ValueError(f"No usable A records for {key}; no fallback ranges are added")
        rows.append({"id": key, "fqdn": name, "ipv4": addresses})
    return validate_snapshot({"schema_version": 1,
                              "captured_at": datetime.now(timezone.utc).isoformat(),
                              "source": "system DNS resolver; IPv4 only; TTL not available via getaddrinfo",
                              "carriers": rows})


def load_snapshot(path):
    if Path(path).stat().st_size > 65536:
        raise ValueError("Snapshot exceeds 64 KiB")
    return validate_snapshot(json.loads(Path(path).read_text(encoding="utf-8")))


def all_addresses(snapshot):
    return sorted({address for row in snapshot["carriers"] for address in row["ipv4"]},
                  key=ipaddress.ip_address)
