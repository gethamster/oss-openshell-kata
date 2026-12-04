#!/usr/bin/env python3
"""Package retained Kata executables without invoking a compiler."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
import tarfile
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib


# The guest helper is copied into guest and enforcement images whose C library is
# unknown, and runtime/linux_node.py refuses a node whose helper has an interpreter.
ELF_MACHINES = {'linux-amd64': 0x3e, 'linux-arm64': 0xb7}
PT_INTERP = 3


def static_elf(path, platform):
    """True when PATH is a 64-bit little-endian ELF for PLATFORM with no program interpreter."""
    data = path.read_bytes()
    if data[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<H', data, 18)[0] != ELF_MACHINES[platform]:
        return False
    offset, size, count = struct.unpack_from('<Q', data, 32)[0], *struct.unpack_from('<HH', data, 54)
    return all(struct.unpack_from('<I', data, offset + index * size)[0] != PT_INTERP for index in range(count))


def package(target, platform, output, workspace_helper=None):
    if platform not in {'darwin-arm64', 'linux-amd64', 'linux-arm64'}:
        raise ValueError('Unsupported native platform')
    metadata = tomllib.loads(Path('Cargo.toml').read_text())['package']
    names = [metadata['name'], *sorted(path.stem for path in Path('src/bin').glob('*.rs'))]
    binaries = [target / name for name in names]
    if platform in ELF_MACHINES:
        if workspace_helper is None or not static_elf(workspace_helper, platform):
            raise ValueError('Linux packages require a statically linked kata-workspace')
        binaries[names.index('kata-workspace')] = workspace_helper
    if any(not path.is_file() or path.is_symlink() for path in binaries):
        raise ValueError('All retained Kata executables are required')
    output.mkdir(parents=True, exist_ok=True)
    archive = output / ('openshell-kata-' + platform + '.tar.gz')
    with archive.open('xb') as raw, gzip.GzipFile(fileobj=raw, mode='wb', filename='', mtime=0) as compressed, tarfile.open(fileobj=compressed, mode='w') as bundle:
        for name, source, mode in [('bin/' + name, path, 0o755) for name, path in zip(names, binaries)] + [('LICENSE', Path('LICENSE'), 0o644)]:
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = source.stat().st_size, mode, 0
            with source.open('rb') as content:
                bundle.addfile(info, content)
    checksum = hashlib.sha256()
    with archive.open('rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''):
            checksum.update(block)
    digest = checksum.hexdigest()
    (output / (archive.name + '.sha256')).write_text(digest + '  ' + archive.name + '\n')
    (output / 'component.json').write_text(json.dumps({'schema_version': 1, 'component': 'openshell-kata', 'version': metadata['version'], 'platform': platform, 'archive': archive.name, 'sha256': digest, 'bytes': archive.stat().st_size}, sort_keys=True) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target-dir', type=Path, required=True)
    parser.add_argument('--platform', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--workspace-helper', type=Path, help='static kata-workspace for a Linux platform')
    args = parser.parse_args()
    package(args.target_dir, args.platform, args.output, args.workspace_helper)
