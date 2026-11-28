"""Bounded, unauthenticated IKEv2 SA_INIT reachability probe.

No SIM authentication, IKE_AUTH, account identifiers or call placement.
An IKE error notification is reachability evidence, not successful negotiation.
"""
import hashlib
import os
import socket
import struct
import time

# RFC 3526 MODP group 14, public constant (2048 bits).
MODP14 = int(''.join('''
FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
15728E5A 8AACAA68 FFFFFFFF FFFFFFFF
'''.split()), 16)


def payload(next_type, body):
    return struct.pack('!BBH', next_type, 0, len(body)+4) + body


def transform(more, kind, identifier, attribute=b''):
    return struct.pack('!BBHBBH', 3 if more else 0, 0, len(attribute)+8, kind, 0, identifier) + attribute


def proposal(number, more, keybits, prf, integrity):
    transforms = (transform(True, 1, 12, struct.pack('!HH', 0x800e, keybits)) +
                  transform(True, 2, prf) + transform(True, 3, integrity) + transform(False, 4, 14))
    return struct.pack('!BBHBBBB', 2 if more else 0, 0, len(transforms)+8, number, 1, 0, 4) + transforms


def make_request(peer, port, local_ip, local_port, spi=None):
    spi = spi or os.urandom(8)
    responder = b'\0' * 8
    def nat_hash(address, service):
        return hashlib.sha1(spi + responder + socket.inet_aton(address) + struct.pack('!H', service)).digest()
    def notify(kind, body=b''):
        return struct.pack('!BBH', 0, 0, kind) + body
    sa = proposal(1, True, 256, 5, 12) + proposal(2, False, 128, 2, 2)
    ke = struct.pack('!HH', 14, 0) + pow(2, int.from_bytes(os.urandom(32), 'big'), MODP14).to_bytes(256, 'big')
    body = (payload(34, sa) + payload(40, ke) + payload(41, os.urandom(32)) +
            payload(41, notify(16388, nat_hash(local_ip, local_port))) +
            payload(41, notify(16389, nat_hash(peer, port))) + payload(0, notify(16430)))
    packet = struct.pack('!8s8sBBBBII', spi, responder, 33, 0x20, 34, 8, 0, 28+len(body)) + body
    return (b'\0' * 4 + packet if port == 4500 else packet), spi


def parse_reply(data, spi, port):
    if port == 4500:
        if data[:4] != b'\0' * 4:
            raise ValueError('UDP 4500 packet is not an IKE non-ESP-marked reply')
        data = data[4:]
    if len(data) < 28:
        raise ValueError('Short IKE header')
    initiator, responder, next_type, version, exchange, flags, message, length = struct.unpack('!8s8sBBBBII', data[:28])
    if initiator != spi or version != 0x20 or exchange != 34 or message != 0 or not flags & 0x20 or length != len(data):
        raise ValueError('Not a matching IKEv2 SA_INIT response')
    notifications = []
    offset = 28
    while next_type:
        if offset + 4 > len(data): raise ValueError('Truncated IKE payload header')
        kind = next_type
        next_type, unused, size = struct.unpack('!BBH', data[offset:offset+4])
        if size < 4 or offset+size > len(data): raise ValueError('Invalid IKE payload length')
        body = data[offset+4:offset+size]
        if kind == 41:
            if len(body) < 4: raise ValueError('Short IKE notification')
            notifications.append(struct.unpack('!BBH', body[:4])[2])
        offset += size
    return {'matching_sa_init_reply': True, 'notify_codes': notifications,
            'no_proposal_chosen': 14 in notifications, 'reply_bytes': len(data),
            'meaning': 'IKE endpoint replied; SIM registration and voice calling are untested'}


def probe(address, port, timeout_seconds=2, socket_factory=socket.socket):
    if port not in {500, 4500} or not 0.1 <= timeout_seconds <= 5:
        raise ValueError('Only UDP 500/4500 and a bounded timeout are supported')
    result = {'destination': address, 'port': port, 'attempt_limit': 2}
    start = time.monotonic()
    try:
        with socket_factory(socket.AF_INET, socket.SOCK_DGRAM) as connection:
            connection.settimeout(timeout_seconds)
            connection.connect((address, port))
            local_ip, local_port = connection.getsockname()
            request, spi = make_request(address, port, local_ip, local_port)
            for attempt in range(2):
                connection.send(request)
                try:
                    data = connection.recv(8192)
                except socket.timeout:
                    continue
                result.update(parse_reply(data, spi, port))
                result['elapsed_ms'] = round((time.monotonic()-start)*1000, 3)
                break
            else:
                result['matching_sa_init_reply'] = False
                result['meaning'] = 'No matching reply observed; UDP filtering/proxy interception is not distinguished'
    except (OSError, ValueError) as error:
        result.update(matching_sa_init_reply=False, error=str(error))
    return result
