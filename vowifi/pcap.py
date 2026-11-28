"""Compare encrypted ePDG datagrams before/after NAT without decrypting calls.

Classic PCAP only, IPv4 only. Counterexamples (fragmentation, truncation,
nonoverlapping capture windows) are reported instead of called packet loss.
"""
from collections import Counter, defaultdict
import hashlib
import ipaddress
from pathlib import Path
import struct

from .discovery import all_addresses


def read_capture(path, local_ip, peers, maximum_records=500000):
    local_ip = str(ipaddress.IPv4Address(local_ip))
    peers = set(peers)
    records, skipped = [], Counter()
    first = last = None
    frames = 0
    magic_formats = {b'\xd4\xc3\xb2\xa1': ('<', 1e6), b'\xa1\xb2\xc3\xd4': ('>', 1e6),
                     b'\x4d\x3c\xb2\xa1': ('<', 1e9), b'\xa1\xb2\x3c\x4d': ('>', 1e9)}
    with Path(path).open('rb') as source:
        header = source.read(24)
        if len(header) != 24 or header[:4] not in magic_formats:
            raise ValueError('Expected classic PCAP; convert PCAPNG with editcap -F pcap')
        endian, fraction_scale = magic_formats[header[:4]]
        link = struct.unpack_from(endian + 'I', header, 20)[0]
        if link not in {1, 101, 113, 228, 276}:
            raise ValueError(f'Unsupported PCAP link type: {link}')
        while True:
            record_header = source.read(16)
            if not record_header:
                break
            if len(record_header) != 16:
                raise ValueError('Truncated PCAP record header')
            seconds, fraction, captured, original = struct.unpack(endian + 'IIII', record_header)
            if captured > 1048576 or captured > original:
                raise ValueError('Invalid or excessive PCAP record length')
            frame = source.read(captured)
            if len(frame) != captured:
                raise ValueError('Truncated PCAP record body')
            frames += 1
            if frames > maximum_records:
                raise ValueError('Capture exceeds the 500000-frame limit; filter the ePDG traffic first')
            when = seconds + fraction / fraction_scale
            first = when if first is None else first
            last = when
            offset = {1: 14, 101: 0, 113: 16, 228: 0, 276: 20}[link]
            if link == 1:
                if len(frame) < 14:
                    skipped['short_link_header'] += 1
                    continue
                ether_type = int.from_bytes(frame[12:14], 'big')
                for unused in range(4):
                    if ether_type not in {0x8100, 0x88a8}:
                        break
                    if len(frame) < offset + 4:
                        break
                    ether_type = int.from_bytes(frame[offset+2:offset+4], 'big')
                    offset += 4
                if ether_type != 0x0800:
                    skipped['non_ipv4'] += 1
                    continue
            packet = frame[offset:]
            if len(packet) < 20 or packet[0] >> 4 != 4:
                skipped['non_ipv4_or_short_header'] += 1
                continue
            ihl = (packet[0] & 15) * 4
            length = int.from_bytes(packet[2:4], 'big')
            if ihl < 20 or length < ihl or len(packet) < length:
                skipped['truncated_ip'] += 1
                continue
            src = str(ipaddress.ip_address(packet[12:16]))
            dst = str(ipaddress.ip_address(packet[16:20]))
            if src == local_ip and dst in peers:
                direction, peer = 'outgoing', dst
            elif dst == local_ip and src in peers:
                direction, peer = 'incoming', src
            else:
                continue
            fragment = int.from_bytes(packet[6:8], 'big')
            if fragment & 0x3fff:
                skipped['carrier_ip_fragments_not_reassembled'] += 1
                continue
            if packet[9] != 17 or length < ihl + 8:
                skipped['carrier_non_udp'] += 1
                continue
            sport, dport, udp_length, checksum = struct.unpack_from('!HHHH', packet, ihl)
            service_port = dport if direction == 'outgoing' else sport
            if service_port not in {500, 4500}:
                continue
            if udp_length < 8 or ihl + udp_length != length:
                skipped['carrier_invalid_udp_length'] += 1
                continue
            body = packet[ihl+8:ihl+udp_length]
            kind, spi, sequence = 'ike', None, None
            if service_port == 4500:
                if body == b'\xff':
                    kind = 'nat_keepalive'
                elif body[:4] == b'\0\0\0\0':
                    kind = 'ike'
                elif len(body) >= 8:
                    kind, spi, sequence = 'esp', body[:4].hex(), int.from_bytes(body[4:8], 'big')
                else:
                    kind = 'unclassified_udp4500'
            records.append({'time': when, 'peer': peer, 'service_port': service_port,
                            'direction': direction, 'kind': kind, 'ip_bytes': length,
                            'payload_sha256': hashlib.sha256(body).hexdigest(),
                            'spi': spi, 'sequence': sequence})
    if first is None:
        raise ValueError('Empty capture; no packet comparison is possible')
    return {'frames': frames, 'first_epoch': first, 'last_epoch': last,
            'skipped': dict(skipped), 'records': records}


def compare(lan_path, wan_path, phone_ip, wan_ip, snapshot, clock_budget_ms=250):
    if not 1 <= clock_budget_ms <= 5000:
        raise ValueError('Clock budget must be between 1 and 5000 ms')
    peers = all_addresses(snapshot)
    lan = read_capture(lan_path, phone_ip, peers)
    wan = read_capture(wan_path, wan_ip, peers)
    begin = max(lan['first_epoch'], wan['first_epoch'])
    end = min(lan['last_epoch'], wan['last_epoch'])
    if end <= begin:
        raise ValueError('Captures do not overlap in time')
    budget = clock_budget_ms / 1000
    groups = []
    for capture in (lan, wan):
        group = defaultdict(list)
        for row in capture['records']:
            key = (row['direction'], row['peer'], row['service_port'], row['payload_sha256'])
            group[key].append(row['time'])
        groups.append(group)
    unmatched_lan, unmatched_wan, edges, matched = 0, 0, 0, 0
    for key in groups[0].keys() | groups[1].keys():
        left, right = sorted(groups[0][key]), sorted(groups[1][key])
        i = j = 0
        while i < len(left) or j < len(right):
            if i < len(left) and j < len(right) and abs(left[i] - right[j]) <= budget:
                matched += 1; i += 1; j += 1
                continue
            which = 0 if j >= len(right) or (i < len(left) and left[i] < right[j]) else 1
            when = left[i] if which == 0 else right[j]
            if begin + budget <= when <= end - budget:
                if which == 0: unmatched_lan += 1
                else: unmatched_wan += 1
            else:
                edges += 1
            if which == 0: i += 1
            else: j += 1
    captures = []
    for name, capture in (('LAN', lan), ('WAN', wan)):
        sequences = defaultdict(set)
        for row in capture['records']:
            if row['spi'] is not None:
                sequences[(row['direction'], row['peer'], row['spi'])].add(row['sequence'])
        captures.append({'side': name, 'frames': capture['frames'],
                         'carrier_datagrams': len(capture['records']),
                         'kinds': dict(Counter(r['kind'] for r in capture['records'])),
                         'skipped': capture['skipped'], 'esp_sequences': [
                             {'direction': k[0], 'peer': k[1], 'spi': k[2],
                              'unique_packets': len(v), 'first': min(v), 'last': max(v),
                              'missing_within_observed_span': max(v)-min(v)+1-len(v)}
                             for k, v in sorted(sequences.items())]})
    return {'schema_version': 1, 'captures': captures, 'matched_payloads': matched,
            'unmatched_lan_inside_common_window': unmatched_lan,
            'unmatched_wan_inside_common_window': unmatched_wan,
            'unmatched_near_capture_edges': edges, 'clock_budget_ms': clock_budget_ms,
            'limitations': ['Metadata only; no ESP/SIP/RTP decryption and no audio decoding.',
                            'IPv4 only; fragmented/truncated/unsupported packets are reported as skipped.',
                            'Interior mismatches can indicate forwarding loss, capture loss, or clock skew; they are not a root cause by themselves.',
                            'Zero mismatches or ESP sequence gaps is not proof of a completed Wi-Fi voice call.',
                            'Check tcpdump kernel-drop counters, clock synchronization, capture scope, and hardware offload separately.']}
