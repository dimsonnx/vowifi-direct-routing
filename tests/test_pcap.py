import ipaddress
from pathlib import Path
import struct
import tempfile
import unittest

from vowifi.discovery import load_snapshot
from vowifi.pcap import compare, read_capture

PHONE = '192.0.2.20'
WAN = '198.51.100.2'
PEER = '31.173.34.209'


def frame(source, destination, body, sport=59000, dport=4500, fragment=0):
    udp = struct.pack('!HHHH', sport, dport, 8+len(body), 0) + body
    packet = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20+len(udp), 1, fragment, 64, 17, 0,
                         ipaddress.ip_address(source).packed, ipaddress.ip_address(destination).packed) + udp
    return b'\0' * 12 + b'\x08\x00' + packet


def write_capture(path, rows, link=1):
    data = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, link)
    for timestamp, packet in rows:
        seconds = int(timestamp)
        data += struct.pack('<IIII', seconds, int(round((timestamp-seconds)*1e6)), len(packet), len(packet)) + packet
    path.write_bytes(data)


class PcapTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.snapshot = load_snapshot(Path(__file__).resolve().parents[1] / 'examples/operator-snapshot-2026-11-28.json')

    def captures(self, lan_rows, wan_rows):
        # Unrelated boundary frames establish the known capture window.
        dummy = frame('192.0.2.99', '198.51.100.99', b'other', dport=53)
        paths = [self.directory / 'lan.pcap', self.directory / 'wan.pcap']
        for path, rows in zip(paths, [lan_rows, wan_rows]):
            write_capture(path, [(1000.0, dummy), *[(1000+t, p) for t, p in rows], (1010.0, dummy)])
        return paths

    def compare(self, left, right):
        a, b = self.captures(left, right)
        return compare(a, b, PHONE, WAN, self.snapshot)

    def test_nat_headers_and_phone_port_change_do_not_look_like_payload_loss(self):
        body = struct.pack('!II', 0x11111111, 1) + b'synthetic-ciphertext'
        result = self.compare([(1, frame(PHONE, PEER, body))],
                              [(1.003, frame(WAN, PEER, body, sport=61000))])
        self.assertEqual(result['matched_payloads'], 1)
        self.assertEqual(result['unmatched_lan_inside_common_window'], 0)

    def test_missing_interior_datagram_is_reported(self):
        packets = [struct.pack('!II', 0x11111111, n) + b'synthetic' for n in [1, 2, 3]]
        result = self.compare([(n, frame(PHONE, PEER, p)) for n, p in enumerate(packets, 1)],
                              [(1.003, frame(WAN, PEER, packets[0])), (3.003, frame(WAN, PEER, packets[2]))])
        self.assertEqual(result['matched_payloads'], 2)
        self.assertEqual(result['unmatched_lan_inside_common_window'], 1)
        self.assertEqual(result['captures'][1]['esp_sequences'][0]['missing_within_observed_span'], 1)

    def test_capture_edge_is_not_called_forwarding_loss(self):
        body = struct.pack('!II', 0x11111111, 1) + b'synthetic'
        result = self.compare([(0.01, frame(PHONE, PEER, body))], [])
        self.assertEqual(result['unmatched_lan_inside_common_window'], 0)
        self.assertEqual(result['unmatched_near_capture_edges'], 1)

    def test_duplicate_nat_keepalives_are_compared_by_count_and_direction(self):
        outgoing = frame(PHONE, PEER, b'\xff')
        nat_outgoing = frame(WAN, PEER, b'\xff')
        result = self.compare([(1, outgoing), (2, outgoing)], [(1.01, nat_outgoing)])
        self.assertEqual(result['matched_payloads'], 1)
        self.assertEqual(result['unmatched_lan_inside_common_window'], 1)
        self.assertEqual(result['captures'][0]['kinds']['nat_keepalive'], 2)

    def test_incoming_and_outgoing_are_not_merged(self):
        body = b'\xff'
        result = self.compare([(1, frame(PHONE, PEER, body))],
                              [(1, frame(PEER, WAN, body, sport=4500, dport=59000))])
        self.assertEqual(result['matched_payloads'], 0)
        self.assertEqual(result['unmatched_lan_inside_common_window'], 1)
        self.assertEqual(result['unmatched_wan_inside_common_window'], 1)

    def test_fragmented_datagrams_are_not_claimed_to_be_compared(self):
        result = self.compare([(1, frame(PHONE, PEER, b'synthetic', fragment=0x2000))], [])
        self.assertEqual(result['matched_payloads'], 0)
        self.assertEqual(result['captures'][0]['skipped']['carrier_ip_fragments_not_reassembled'], 1)

    def test_pcapng_and_truncation_are_rejected(self):
        p = self.directory / 'invalid.pcap'
        p.write_bytes(b'\x0a\x0d\x0d\x0a' + b'\0' * 20)
        with self.assertRaises(ValueError): read_capture(p, PHONE, [PEER])
        write_capture(p, [(1000, frame(PHONE, PEER, b'synthetic'))])
        p.write_bytes(p.read_bytes()[:-1])
        with self.assertRaises(ValueError): read_capture(p, PHONE, [PEER])

    def test_empty_or_disjoint_windows_are_rejected(self):
        a = self.directory / 'a.pcap'; b = self.directory / 'b.pcap'
        write_capture(a, [])
        with self.assertRaises(ValueError): read_capture(a, PHONE, [PEER])
        dummy = frame(PHONE, PEER, b'\xff')
        write_capture(a, [(1000, dummy), (1001, dummy)])
        write_capture(b, [(2000, dummy), (2001, dummy)])
        with self.assertRaises(ValueError): compare(a, b, PHONE, WAN, self.snapshot)


if __name__ == '__main__': unittest.main()
