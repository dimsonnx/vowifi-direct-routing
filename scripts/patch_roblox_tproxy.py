#!/usr/bin/env python3
"""Prepare the observed XKeen TProxy fix offline; never connect to a router.

Keep the Roblox prefix out of the block that copies normal routes into the
local-delivery table. This is deliberately a narrow fix for one observed
script layout, rather than a replacement firewall or a universal installer.
"""
import argparse
from pathlib import Path
import re
import sys

ORIGINAL = 'default*|unreachable*|blackhole*)'
FIXED = 'default*|unreachable*|blackhole*|128.116.0.0/16*)'
COMMENT = '# Keep Roblox UDP local for TProxy.'


def patch(source):
    """Refuse ambiguous/unknown input and preserve every unrelated byte."""
    if '\x00' in source or len(source.encode('utf-8')) > 1024 * 1024:
        raise ValueError('Expected a small UTF-8 shell script')
    original = list(re.finditer(r'(?m)^([ \t]*)' + re.escape(ORIGINAL) + r'\r?$', source))
    fixed = list(re.finditer(r'(?m)^([ \t]*)' + re.escape(FIXED) + r'\r?$', source))
    already_fixed = len(fixed) == 1 and not original and source.count(COMMENT) == 1
    if not already_fixed and (len(original) != 1 or fixed or COMMENT in source):
        raise ValueError('Unknown or ambiguous script layout; inspect manually')
    match = fixed[0] if already_fixed else original[0]
    before = source[max(0, match.start() - 800):match.start()]
    after = source[match.end():match.end() + 800]
    # Verify that this case belongs to the route-copy loop, not another case.
    if not all(item in before for item in ('route show table $source_table',
                                          'read -r route_line', 'case "$route_line" in')):
        raise ValueError('Expected route-copy loop before the case pattern')
    if not re.match(r'\r?\n[ \t]*continue\r?\n[ \t]*;;', after):
        raise ValueError('Expected continue branch')
    if 'route add table $table_id $route_line' not in after or '\n' not in source:
        raise ValueError('Expected route-copy command after the case pattern')
    if already_fixed:
        return source
    indent = match.group(1)
    newline = '\r\n' if match.group(0).endswith('\r') else '\n'
    replacement = indent + COMMENT + newline + indent + FIXED
    if newline == '\r\n':
        replacement += '\r'  # Leave the existing final LF outside the match.
    return source[:match.start()] + replacement + source[match.end():]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path, help='Private copy of router proxy.sh')
    parser.add_argument('output', type=Path, help='New patched file; must not exist')
    args = parser.parse_args(argv)
    try:
        if args.input.is_symlink() or args.output.is_symlink():
            raise ValueError('Symbolic links are not accepted')
        source = args.input.read_bytes().decode('utf-8')
        result = patch(source)
        # Exclusive creation prevents overwriting source, backups or another plan.
        with args.output.open('xb') as stream:
            stream.write(result.encode('utf-8'))
        args.output.chmod(0o600)
        print('Prepared offline; run sh -n and review the diff before installation.')
        return 0
    except (OSError, UnicodeError, ValueError) as error:
        print('ERROR: ' + str(error), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
