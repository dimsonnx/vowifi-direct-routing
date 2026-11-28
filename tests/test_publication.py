"""The publication boundary must never recursively adopt private working files."""
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import check_publication as publication


class PublicationTests(unittest.TestCase):
    def test_allowlist_is_root_relative_not_a_suffix_match(self):
        for path in ['README.md', 'docs/CASE-STUDY.md', 'vowifi/templates/common.sh', '.github/workflows/ci.yml']:
            self.assertTrue(publication.allowed(path), path)
        for path in ['private/docs/secrets.md', 'dist/project/vowifi/main.py', 'plans/plan.conf',
                     'reports/call.pcap', 'docs/../private/secret.md', '/docs/secret.md', '.git/config']:
            self.assertFalse(publication.allowed(path), path)

    def test_nested_private_sources_are_excluded_from_archives(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'README.md').write_text('Public example')
            (root / 'private/docs').mkdir(parents=True)
            (root / 'private/docs/secret.md').write_text('Synthetic private material')
            with patch.object(publication, 'ROOT', root):
                self.assertEqual([p.relative_to(root).as_posix() for p in publication.public_files()], ['README.md'])

    def test_allowlisted_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'private.txt').write_text('Synthetic private material')
            (root / 'README.md').symlink_to(root / 'private.txt')
            with patch.object(publication, 'ROOT', root), self.assertRaisesRegex(ValueError, 'symlink'):
                publication.public_files()


if __name__ == '__main__': unittest.main()
