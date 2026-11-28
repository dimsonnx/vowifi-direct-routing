import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from vowifi.bundle import generate
from vowifi.discovery import load_snapshot

ROOT = Path(__file__).resolve().parents[1]


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.bin = self.directory / 'bin'; self.bin.mkdir()
        mock = ROOT / 'tests/router_mock.py'
        mock.chmod(0o755)
        for utility in ['id', 'timeout', 'ndmc', 'xkeen', 'ip', 'iptables', 'uci', 'pbr-init']:
            (self.bin / utility).symlink_to(mock)
        self.exclusion = self.directory / 'ip_exclude.lst'
        self.original = '# Unrelated existing content\n1.1.1.1/32\n'
        self.exclusion.write_text(self.original)
        self.state_path = self.directory / 'mock.json'
        self.initial = {'routes': {}, 'rules': [], 'firewall': [], 'configuration_saves': 0,
                        'proxy_restarts': 0, 'proxy_ips': ['1.1.1.1/32'], 'failures': {},
                        'uci': {'pbr.config.enabled': '1', 'network.wan': 'interface',
                                'pbr.foreign': 'policy', 'pbr.foreign.name': 'Unrelated VPN'},
                        'uci_pending': [], 'uci_committed': {}, 'pbr_restarts': 0, 'pbr_ok': True}
        self.initial['uci_committed'] = dict(self.initial['uci'])
        self.save(self.initial)
        self.environment = dict(os.environ, MOCK_STATE=str(self.state_path),
                                MOCK_EXCLUSION=str(self.exclusion),
                                PATH=str(self.bin) + os.pathsep + os.environ['PATH'])

    def save(self, value): self.state_path.write_text(json.dumps(value))
    def state(self): return json.loads(self.state_path.read_text())

    def plan(self, platform='keenetic-xkeen'):
        snapshot = load_snapshot(ROOT / 'examples/operator-snapshot-2026-11-28.json')
        snapshot['carriers'] = [c for c in snapshot['carriers'] if c['id'] == 'megafon']
        self.output = self.directory / 'plan'
        return generate(snapshot, platform, self.output, gateway='198.51.100.1',
                        wan_device='eth3', ndms_interface='ISP', state_root=str(self.directory / 'state'),
                        ndmc=str(self.bin / 'ndmc'), xkeen=str(self.bin / 'xkeen'),
                        xkeen_exclude=str(self.exclusion), pbr_service=str(self.bin / 'pbr-init'),
                        tproxy_chains=['mihomo'] if platform == 'linux' else [])

    def run_script(self, action, apply=True, success=True):
        command = ['/bin/sh', str(self.output / (action + '.sh'))] + (['--apply'] if apply else [])
        result = subprocess.run(command, env=self.environment, text=True, capture_output=True, timeout=20)
        if success:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def test_preview_makes_no_router_changes_or_state_directory(self):
        self.plan(); before = self.state_path.read_bytes()
        self.run_script('apply', apply=False)
        self.assertEqual(before, self.state_path.read_bytes())
        self.assertFalse((self.directory / 'state').exists())
        self.assertEqual(self.exclusion.read_text(), self.original)

    def test_keenetic_apply_repeat_and_scoped_rollback(self):
        self.plan(); self.run_script('apply')
        applied = self.state()
        self.assertEqual(len(applied['routes']), 2)
        self.assertEqual(applied['proxy_restarts'], 1)
        self.run_script('apply')
        self.assertEqual(self.state()['proxy_restarts'], 1)
        self.run_script('rollback'); self.run_script('rollback')
        self.assertEqual(self.state()['routes'], {})
        self.assertEqual(self.exclusion.read_text(), self.original)

    def test_preexisting_route_and_exclusion_survive(self):
        initial = self.state()
        initial['routes']['31.173.34.209'] = {'gateway': '198.51.100.1', 'interface': 'ISP', 'comment': '!foreign'}
        initial['proxy_ips'].append('31.173.34.209/32'); self.save(initial)
        self.exclusion.write_text(self.original + '31.173.34.209/32\n')
        before = self.exclusion.read_bytes()
        self.plan(); self.run_script('apply'); self.run_script('rollback')
        self.assertEqual(self.state()['routes'], initial['routes'])
        self.assertEqual(self.exclusion.read_bytes(), before)

    def test_reapply_after_rollback_archives_state_and_is_reversible(self):
        self.plan(); self.run_script('apply'); self.run_script('rollback')
        self.run_script('apply')
        self.assertEqual(len(self.state()['routes']), 2)
        self.assertEqual(len(list((self.directory / 'state').glob('*.previous.*'))), 1)
        self.run_script('rollback')
        self.assertEqual(self.state()['routes'], {})
        self.assertEqual(self.exclusion.read_text(), self.original)

    def test_rollback_after_preflight_conflict_does_not_touch_foreign_route(self):
        initial = self.state(); initial['routes']['31.173.34.209'] = {'gateway': '203.0.113.1', 'interface': 'VPN'}; self.save(initial)
        self.plan(); self.run_script('apply', success=False)
        before = self.state_path.read_bytes()
        self.run_script('rollback')
        self.assertEqual(self.state_path.read_bytes(), before)
        self.assertEqual(self.exclusion.read_text(), self.original)

    def test_conflicting_route_aborts_before_network_mutations(self):
        initial = self.state(); initial['routes']['31.173.34.209'] = {'gateway': '203.0.113.1', 'interface': 'VPN'}; self.save(initial)
        self.plan(); self.run_script('apply', success=False)
        self.assertEqual(self.state()['routes'], initial['routes'])
        self.assertEqual(self.state()['proxy_restarts'], 0)
        self.assertEqual(self.exclusion.read_text(), self.original)

    def test_midway_ndms_failure_rolls_back_created_routes(self):
        initial = self.state(); initial['failures']['route:85.26.231.145'] = True; self.save(initial)
        self.plan(); self.run_script('apply', success=False)
        self.assertEqual(self.state()['routes'], {})
        self.assertEqual(self.exclusion.read_text(), self.original)

    def test_proxy_restart_failure_restores_original_file_and_routes(self):
        initial = self.state(); initial['failures']['proxy_restart'] = True; self.save(initial)
        self.plan(); self.run_script('apply', success=False)
        self.assertEqual(self.state()['routes'], {})
        self.assertEqual(self.exclusion.read_text(), self.original)

    def test_unrelated_later_exclusion_is_preserved(self):
        self.plan(); self.run_script('apply')
        with self.exclusion.open('a') as target: target.write('8.8.8.8/32\n')
        self.run_script('rollback')
        restored = self.exclusion.read_text()
        self.assertIn('8.8.8.8/32', restored)
        self.assertIn('1.1.1.1/32', restored)
        self.assertNotIn('85.26.231.145/32', restored)
        self.assertNotIn('31.173.34.209/32', restored)

    def test_edited_managed_block_refuses_destructive_rollback(self):
        self.plan(); self.run_script('apply')
        self.exclusion.write_text(self.exclusion.read_text().replace('85.26.231.145/32', '8.8.4.4/32'))
        before = self.state()['routes']
        self.run_script('rollback', success=False)
        self.assertEqual(self.state()['routes'], before)
        self.assertIn('8.8.4.4/32', self.exclusion.read_text())

    def test_linux_apply_and_rollback_restore_unrelated_state(self):
        self.plan('linux'); self.run_script('apply')
        self.assertEqual(len(self.state()['routes']), 2)
        self.assertEqual(len(self.state()['rules']), 2)
        self.assertEqual(len(self.state()['firewall']), 2)
        self.run_script('apply'); self.run_script('rollback')
        for key in ['routes', 'rules', 'firewall']: self.assertFalse(self.state()[key])

    def test_linux_priority_collision_does_not_override_foreign_rule(self):
        initial = self.state(); initial['rules'] = [{'priority': '1000', 'address': '1.1.1.1/32'}]; self.save(initial)
        self.plan('linux'); self.run_script('apply', success=False)
        self.assertEqual(self.state()['rules'], initial['rules'])
        self.assertFalse(self.state()['routes'])

    def test_linux_midway_rule_failure_rolls_back_partial_work(self):
        initial = self.state(); initial['failures']['rule:85.26.231.145/32'] = True; self.save(initial)
        self.plan('linux'); self.run_script('apply', success=False)
        for key in ['routes', 'rules', 'firewall']: self.assertFalse(self.state()[key])

    def test_openwrt_owns_one_policy_and_preserves_foreign_policy(self):
        self.plan('openwrt'); self.run_script('apply')
        self.assertEqual(self.state()['pbr_restarts'], 1)
        self.assertEqual(sum(v == 'policy' for v in self.state()['uci'].values()), 2)
        self.run_script('apply'); self.assertEqual(self.state()['pbr_restarts'], 1)
        self.run_script('rollback')
        self.assertEqual(self.state()['uci'], self.initial['uci'])

    def test_openwrt_pending_foreign_edit_is_not_committed(self):
        initial = self.state(); initial['uci_pending'] = ["pbr.foreign.name='Edited elsewhere'"]; self.save(initial)
        self.plan('openwrt'); self.run_script('apply', success=False)
        self.assertEqual(self.state()['uci_pending'], initial['uci_pending'])
        self.assertEqual(self.state()['pbr_restarts'], 0)

    def test_openwrt_restart_failure_removes_owned_policy(self):
        initial = self.state(); initial['failures']['pbr_restart'] = True; self.save(initial)
        self.plan('openwrt'); self.run_script('apply', success=False)
        self.assertEqual(self.state()['uci'], self.initial['uci'])

    def test_generated_posix_shell_parses_for_all_sh_backends(self):
        for platform in ['keenetic-xkeen', 'openwrt', 'linux']:
            if hasattr(self, 'output'):
                import shutil
                shutil.rmtree(self.output)
            self.plan(platform)
            for file in self.output.glob('*.sh'):
                result = subprocess.run(['/bin/sh', '-n', str(file)], text=True, capture_output=True)
                self.assertEqual(result.returncode, 0, str(file) + result.stderr)


if __name__ == '__main__': unittest.main()
