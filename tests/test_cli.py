import os
from pathlib import Path
import tempfile
import unittest

from vowifi.__main__ import write_private_json


class PrivateOutputTests(unittest.TestCase):
    def test_private_from_creation_and_never_overwrites_existing_report(self):
        with tempfile.TemporaryDirectory() as temp:
            report = Path(temp) / 'reports/result.json'
            previous = os.umask(0)
            try:
                write_private_json(report, {'synthetic': True})
            finally:
                os.umask(previous)
            self.assertEqual(report.stat().st_mode & 0o777, 0o600)
            self.assertEqual(report.parent.stat().st_mode & 0o777, 0o700)
            before = report.read_bytes()
            with self.assertRaises(FileExistsError):
                write_private_json(report, {'replace': True})
            self.assertEqual(report.read_bytes(), before)


if __name__ == '__main__': unittest.main()
