import copy
import json
from pathlib import Path
import socket
import tempfile
import unittest

from vowifi.bundle import generate, normalize_options
from vowifi.carriers import discovery_name
from vowifi.discovery import all_addresses, load_snapshot, public_ipv4, resolve, validate_snapshot

SNAPSHOT = Path(__file__).resolve().parents[1] / 'examples/operator-snapshot-2026-11-28.json'


class DiscoveryTests(unittest.TestCase):
    def test_historical_snapshot_is_bounded_and_deduplicated(self):
        data = load_snapshot(SNAPSHOT)
        self.assertEqual(len(all_addresses(data)), 9)
        data['carriers'][0]['ipv4'] *= 2
        self.assertEqual(len(all_addresses(validate_snapshot(data))), 9)

    def test_no_loopback_private_multicast_or_documentation_destinations(self):
        for address in ['127.0.0.1', '10.0.0.1', '100.64.0.1', '224.0.0.1',
                        '0.0.0.0', '192.0.2.1', '255.255.255.255', '::1', '2a00:1fa4::1']:
            with self.subTest(address=address), self.assertRaises(ValueError):
                public_ipv4(address)

    def test_dns_failure_does_not_generate_fake_addresses(self):
        def unavailable(*args): raise socket.gaierror('synthetic DNS failure')
        with self.assertRaisesRegex(ValueError, 'DNS failed'):
            resolve(['megafon'], unavailable)

    def test_malicious_loopback_dns_answer_is_rejected(self):
        def loopback(*args): return [(socket.AF_INET, socket.SOCK_DGRAM, 17, '', ('127.0.0.1', 4500))]
        with self.assertRaises(ValueError): resolve(['megafon'], loopback)

    def test_all_dns_answers_are_retained(self):
        def two(*args):
            return [(2, 2, 17, '', (ip, 4500)) for ip in ['85.26.231.145', '31.173.34.209', '85.26.231.145']]
        self.assertEqual(len(resolve(['megafon'], two)['carriers'][0]['ipv4']), 2)

    def test_wrong_operator_domain_and_unknown_mvno_are_rejected(self):
        for field, value in [('fqdn', 'example.invalid'), ('id', 't-mobile')]:
            data = load_snapshot(SNAPSHOT)
            data['carriers'][0][field] = value
            with self.assertRaises(ValueError): validate_snapshot(data)

    def test_oversized_snapshot_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / 'big.json'; p.write_text(' ' * 65537)
            with self.assertRaises(ValueError): load_snapshot(p)

    def test_command_injection_is_not_a_router_setting(self):
        for settings in [{'wan_device': 'eth0;reboot'}, {'ndms_interface': 'ISP\nno ip route'},
                         {'gateway': '1.1.1.1;id'}, {'state_root': '/tmp/../../etc'},
                         {'xkeen': '/tmp/$(id)'}, {'tproxy_chains': ['PREROUTING']}]:
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                normalize_options('linux', {'gateway': '198.51.100.1', **settings})

    def test_generated_plan_is_immutable(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'plan'
            generate(load_snapshot(SNAPSHOT), 'linux', output, gateway='198.51.100.1')
            before = (output / 'manifest.json').read_bytes()
            with self.assertRaises(FileExistsError):
                generate(load_snapshot(SNAPSHOT), 'linux', output, gateway='198.51.100.2')
            self.assertEqual(before, (output / 'manifest.json').read_bytes())

    def test_gateway_rejects_non_unicast_but_allows_private_upstream(self):
        for gateway in ['255.255.255.255', '240.0.0.1', '224.0.0.1', '127.0.0.1', '0.0.0.0', '::1']:
            with self.subTest(gateway=gateway), self.assertRaises(ValueError):
                normalize_options('linux', {'gateway': gateway})
        self.assertEqual(normalize_options('linux', {'gateway': '10.0.0.1'})['GATEWAY'], '10.0.0.1')

    def test_routeros_generated_from_same_public_targets(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'plan'
            data = generate(load_snapshot(SNAPSHOT), 'mikrotik', output,
                            gateway='198.51.100.1', wan_device='ether1')
            script = (output / 'apply.rsc').read_text()
            self.assertIn('198.51.100.1%ether1', script)
            self.assertIn('on-error=', script)
            self.assertIn('mangle routing marks', script.lower())
            self.assertEqual(data['address_count'], 9)


if __name__ == '__main__': unittest.main()
