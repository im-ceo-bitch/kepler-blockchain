#!/usr/bin/env python3
"""Separate, zero-supply, loopback-only names devnet. Never modifies a live network."""
import argparse
import json
from pathlib import Path
import identity_lab as lab


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='action', required=True)
    init = sub.add_parser('init')
    init.add_argument('directory', type=Path)
    init.add_argument('--base-port', type=int, default=29400)
    for action in ('check', 'run'):
        cmd = sub.add_parser(action)
        cmd.add_argument('directory', type=Path)
        if action == 'run':
            cmd.add_argument('--binary', type=Path, default=Path('target/release/spider-validator'))
            cmd.add_argument('--gateway-binary', type=Path)
    a = p.parse_args()
    if a.action == 'init':
        lab.init(a.directory, a.base_port, chain=lab.NAMES_CHAIN)
    elif a.action == 'check':
        directory = lab.assert_instance_dir(a.directory)
        public = json.loads((directory / 'network.json').read_text())
        if public['chain_id'] != lab.NAMES_CHAIN or not 1024 <= public['base_port'] <= 65505:
            raise ValueError('wrong names lab')
        lab.validate_names_instance(directory, public)
        print('Names manifest and private validator bindings checked; no live finality verified.')
    else:
        lab.run(a.directory, a.binary, a.gateway_binary, chain=lab.NAMES_CHAIN)


if __name__ == '__main__':
    main()
