# -*- coding: utf-8 -*-
"""Prepare and validate the CoverCrypt release version."""

import json
import os
import re
import sys
import tomllib
import urllib.request
from pathlib import Path

VERSION = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)')


def main():
    old = os.environ['OLD_VERSION']
    new = os.environ['NEW_VERSION']
    if not VERSION.fullmatch(old) or not VERSION.fullmatch(new):
        raise SystemExit('Invalid release version')
    manifest = Path('Cargo.toml')
    text = manifest.read_text()
    package = tomllib.loads(text)['package']
    current = package['version']
    if package['name'] != 'cosmian_cover_crypt':
        raise SystemExit('Unexpected package name')
    if sys.argv[1:] == ['prepare']:
        if current != old:
            raise SystemExit(f'Current version is {current}, not {old}')
        if tuple(map(int, new.split('.'))) < tuple(map(int, old.split('.'))):
            raise SystemExit(f'Release version {new} is older than {old}')
        if old != new:
            pattern = rf'(?m)^(version\s*=\s*"){re.escape(old)}(".*)$'
            updated, count = re.subn(pattern, rf'\g<1>{new}\g<2>', text, count=1)
            if count != 1 or tomllib.loads(updated)['package']['version'] != new:
                raise SystemExit('Could not update package version')
            manifest.write_text(updated)
    elif sys.argv[1:] == ['verify']:
        if current != new:
            raise SystemExit(f'Current version is {current}, not {new}')
        if not any(
            line.startswith(f'## [{new}]')
            for line in Path('CHANGELOG.md').read_text().splitlines()
        ):
            raise SystemExit(f'Add the {new} release notes to CHANGELOG.md first')
        with urllib.request.urlopen(
            'https://index.crates.io/co/sm/cosmian_cover_crypt', timeout=30
        ) as response:
            if any(json.loads(line)['vers'] == new for line in response):
                raise SystemExit(
                    f'cosmian_cover_crypt {new} already exists on crates.io'
                )
    else:
        raise SystemExit('Expected prepare or verify')


if __name__ == '__main__':
    main()
