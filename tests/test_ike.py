import socket
import struct
import unittest

from vowifi.ike import make_request, parse_reply, payload, probe

SPI = b'\x11' * 8


def response(spi, port, notify=14):
    body = payload(0, struct.pack('!BBH', 0, 0, notify))
    header = struct.pack('!8s8sBBBBII', spi, b'\x22' * 8, 41, 0x20, 34, 0x20, 0, 28+len(body))
    return (b'\0' * 4 if port == 4500 else b'') + header + body


class FakeSocket:
    def __init__(self, *args): self.sent = []; self.port = 500
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def settimeout(self, value): pass
    def connect(self, peer): self.port = peer[1]
    def getsockname(self): return '192.0.2.20', 59000
    def send(self, data): self.sent.append(data)
    def recv(self, size):
        offset = 4 if self.port == 4500 else 0
        return response(self.sent[-1][offset:offset+8], self.port)


class TimeoutSocket(FakeSocket):
    def recv(self, size): raise socket.timeout()


class IkeTests(unittest.TestCase):
    def test_request_is_only_unauthenticated_sa_init(self):
        request, spi = make_request('31.173.34.209', 500, '192.0.2.20', 59000, SPI)
        header = struct.unpack('!8s8sBBBBII', request[:28])
        self.assertEqual(header[0], SPI); self.assertEqual(header[4], 34)
        self.assertEqual(header[6], 0); self.assertEqual(header[7], len(request))
        self.assertEqual(header[1], b'\0' * 8)
        # No identity/authentication payload is present in this exchange.
        types = []; kind = header[2]; position = 28
        while kind:
            types.append(kind); kind, unused, length = struct.unpack('!BBH', request[position:position+4]); position += length
        self.assertEqual(types, [33, 34, 40, 41, 41, 41])

    def test_nat_t_has_non_esp_marker(self):
        request, spi = make_request('31.173.34.209', 4500, '192.0.2.20', 59000, SPI)
        self.assertEqual(request[:4], b'\0' * 4)
        self.assertEqual(request[4:12], SPI)

    def test_no_proposal_chosen_is_a_reply_not_successful_sim_registration(self):
        for port in (500, 4500):
            data = parse_reply(response(SPI, port), SPI, port)
            self.assertTrue(data['matching_sa_init_reply']); self.assertTrue(data['no_proposal_chosen'])
            self.assertIn('untested', data['meaning'])

    def test_wrong_spi_malformed_length_and_non_ike_udp_are_rejected(self):
        for data, port in [(response(b'\x33' * 8, 500), 500),
                           (response(SPI, 500)[:-1], 500), (b'\xff', 4500)]:
            with self.assertRaises(ValueError): parse_reply(data, SPI, port)

    def test_probe_preserves_error_reply_and_limits_timeouts(self):
        for port in (500, 4500):
            result = probe('31.173.34.209', port, socket_factory=FakeSocket)
            self.assertTrue(result['no_proposal_chosen'])
        fake = TimeoutSocket()
        result = probe('31.173.34.209', 500, socket_factory=lambda *args: fake)
        self.assertFalse(result['matching_sa_init_reply']); self.assertEqual(len(fake.sent), 2)


if __name__ == '__main__': unittest.main()
