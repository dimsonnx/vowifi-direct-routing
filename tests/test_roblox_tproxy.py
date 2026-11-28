"""Regression coverage for route-copy conflicts, not physical router emulation."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

path = Path(__file__).resolve().parents[1] / 'scripts/patch_roblox_tproxy.py'
spec = importlib.util.spec_from_file_location('roblox_patch', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

SOURCE = '''#!/bin/sh
copy_routes() {
    ip -$ip_version route show table $source_table | while read -r route_line; do
        case "$route_line" in
            default*|unreachable*|blackhole*)
                continue
                ;;
            *)
                ip -$ip_version route add table $table_id $route_line
                ;;
        esac
    done
}
'''


class RobloxTProxyTests(unittest.TestCase):
    def test_skip_roblox_but_preserve_other_routes(self):
        fixed = module.patch(SOURCE)
        program = '''
ip() {
    case "$*" in
        *'route show'*) printf '%s\\n' 'default via 198.51.100.1' '128.116.0.0/16 dev wg0' '198.51.100.0/24 dev eth0';;
        *'route add'*) printf '%s\\n' "$*";;
    esac
}
ip_version=4; source_table=main; table_id=111
copy_routes
'''
        before = subprocess.run(['sh'], input=SOURCE + program, text=True,
                                capture_output=True, check=True).stdout
        after = subprocess.run(['sh'], input=fixed + program, text=True,
                               capture_output=True, check=True).stdout
        self.assertIn('128.116.0.0/16', before)
        self.assertNotIn('128.116.0.0/16', after)
        self.assertIn('198.51.100.0/24', after)
        self.assertNotIn('default', after)

    def test_idempotent_and_shell_syntax(self):
        fixed = module.patch(SOURCE)
        self.assertEqual(module.patch(fixed), fixed)
        subprocess.run(['sh', '-n'], input=fixed, text=True, check=True)

    def test_unknown_duplicate_or_foreign_edit_refused(self):
        for source in [SOURCE * 2, SOURCE.replace('case "$route_line" in', 'case "$other" in'),
                       SOURCE.replace('continue', 'echo modified'),
                       SOURCE.replace('route add table $table_id $route_line', 'echo modified'),
                       SOURCE.replace(module.ORIGINAL, module.FIXED), SOURCE + '\x00',
                       module.patch(SOURCE).replace('continue', 'echo foreign-edit')]:
            with self.subTest(source=source):
                with self.assertRaises(ValueError):
                    module.patch(source)

    def test_crlf_preserved(self):
        fixed = module.patch(SOURCE.replace('\n', '\r\n'))
        self.assertNotIn('\n', fixed.replace('\r\n', ''))
        self.assertEqual(module.patch(fixed), fixed)

    def test_cli_never_overwrites_and_refuses_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'source.sh'
            target = Path(directory) / 'fixed.sh'
            source.write_text(SOURCE)
            self.assertEqual(module.main([str(source), str(target)]), 0)
            self.assertEqual(source.read_text(), SOURCE)
            original_target = target.read_bytes()
            self.assertEqual(module.main([str(source), str(target)]), 1)
            self.assertEqual(target.read_bytes(), original_target)
            link = Path(directory) / 'link.sh'
            link.symlink_to(source)
            self.assertEqual(module.main([str(link), str(Path(directory) / 'unused.sh')]), 1)


if __name__ == '__main__':
    unittest.main()
