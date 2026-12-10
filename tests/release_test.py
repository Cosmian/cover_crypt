# -*- coding: utf-8 -*-
"""Test CoverCrypt release version and registry checks."""

import importlib.util
import io
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / '.github/scripts/release/version.py'
SPEC = importlib.util.spec_from_file_location('release_version', SCRIPT)
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        previous = Path.cwd()
        self.addCleanup(os.chdir, previous)
        os.chdir(self.temp.name)
        Path('Cargo.toml').write_text(
            '[package]\nname = "cosmian_cover_crypt"\nversion = "16.0.1"\n'
        )
        Path('CHANGELOG.md').write_text('## [16.0.2] - 2026-01-01\n')

    def run_release(self, mode, **environment):
        defaults = {'OLD_VERSION': '16.0.1', 'NEW_VERSION': '16.0.2'}
        with patch.dict(os.environ, defaults | environment), patch.object(
            sys, 'argv', [str(SCRIPT), mode]
        ):
            release.main()

    def test_prepare_updates_only_the_package_version(self):
        self.run_release('prepare')
        self.assertIn('version = "16.0.2"', Path('Cargo.toml').read_text())

    def test_prepare_rejects_mismatched_and_malformed_versions(self):
        for old in ('16.0.0', '16.0.1;echo bad', ''):
            with self.subTest(old=old), self.assertRaises(SystemExit):
                self.run_release('prepare', OLD_VERSION=old)
        self.assertIn('version = "16.0.1"', Path('Cargo.toml').read_text())

    def test_verify_requires_release_notes(self):
        self.run_release('prepare')
        Path('CHANGELOG.md').write_text('## [16.0.20] - 2026-01-01\n')
        with self.assertRaisesRegex(SystemExit, 'release notes'):
            self.run_release('verify')

    def test_verify_rejects_published_version(self):
        self.run_release('prepare')
        body = io.BytesIO(b'{"vers":"16.0.2","yanked":true}\n')
        with patch.object(release.urllib.request, 'urlopen', return_value=body):
            with self.assertRaisesRegex(SystemExit, 'already exists'):
                self.run_release('verify')

    def test_verify_accepts_new_version_and_fails_closed_on_network_error(self):
        self.run_release('prepare')
        body = io.BytesIO(b'{"vers":"16.0.1"}\n')
        with patch.object(release.urllib.request, 'urlopen', return_value=body):
            self.run_release('verify')
        with patch.object(
            release.urllib.request,
            'urlopen',
            side_effect=urllib.error.URLError('offline'),
        ):
            with self.assertRaises(urllib.error.URLError):
                self.run_release('verify')


if __name__ == '__main__':
    unittest.main()
