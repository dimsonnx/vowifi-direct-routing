#!/usr/bin/env python3
"""Build deterministic, dependency-free source ZIP/TGZ from the allowlist."""
import ast
import gzip
import hashlib
import io
from pathlib import Path
import re
import tarfile
import zipfile

from check_publication import ROOT, check


def build():
    files = check()
    # Read a literal version rather than import arbitrary package initialization.
    parsed = ast.parse((ROOT / 'vowifi/__init__.py').read_text())
    versions = [ast.literal_eval(node.value) for node in parsed.body
                if isinstance(node, ast.Assign)
                and any(isinstance(target, ast.Name) and target.id == '__version__'
                        for target in node.targets)]
    if len(versions) != 1 or not isinstance(versions[0], str) or not re.fullmatch(r'\d+\.\d+\.\d+', versions[0]):
        raise ValueError('Expected one literal release version')
    version = versions[0]
    folder = 'vowifi-direct-routing-' + version
    dist = ROOT / 'dist'; dist.mkdir(exist_ok=True)
    zip_path = dist / (folder + '.zip')
    tar_path = dist / (folder + '.tar.gz')
    with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in files:
            relative = path.relative_to(ROOT).as_posix()
            info = zipfile.ZipInfo(folder + '/' + relative, date_time=(1980, 1, 1, 0, 0, 0))
            mode = 0o755 if relative.startswith('scripts/') or relative == 'tests/router_mock.py' else 0o644
            info.external_attr = (0o100000 | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, path.read_bytes(), compresslevel=9)
    with tar_path.open('wb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode='w') as archive:
            for path in files:
                relative = path.relative_to(ROOT).as_posix()
                data = path.read_bytes()
                item = tarfile.TarInfo(folder + '/' + relative)
                item.size = len(data); item.mtime = 0; item.uid = item.gid = 0
                item.uname = item.gname = ''
                item.mode = 0o755 if relative.startswith('scripts/') or relative == 'tests/router_mock.py' else 0o644
                archive.addfile(item, io.BytesIO(data))
    with zipfile.ZipFile(zip_path) as archive:
        if archive.testzip() is not None:
            raise ValueError('ZIP verification failed')
    sums = ''.join(hashlib.sha256(path.read_bytes()).hexdigest() + '  ' + path.name + '\n'
                   for path in (zip_path, tar_path))
    (dist / 'SHA256SUMS').write_text(sums, encoding='ascii')
    print(sums, end='')
    print(f'Built {len(files)} allowlisted source files; private plans/logs/captures are excluded.')


if __name__ == '__main__':
    build()
