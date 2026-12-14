#!/usr/bin/env python3
"""Decrypt and validate a cold backup in isolated staging, never over a live server."""
import argparse
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import tarfile
import tempfile

ROOTS=('etc/spider-cloud','var/lib/spider-cloud')

def extract(stream, dest, max_bytes):
    names=set(); total=0
    with tarfile.open(fileobj=stream,mode='r|') as tar:
        for item in tar:
            name=item.name.rstrip('/')
            path=PurePosixPath(name)
            if path.is_absolute() or str(path)!=name or any(x in ('..','.') for x in path.parts) or not any(name==root or name.startswith(root+'/') for root in ROOTS) or name in names or len(names)>=100000:
                raise ValueError('unsafe backup path or duplicate')
            names.add(name)
            target=dest/name
            if item.isdir():
                target.mkdir(parents=True,exist_ok=True,mode=0o700)
            elif item.isfile() and item.type in (tarfile.REGTYPE,tarfile.AREGTYPE) and item.size>=0:
                total+=item.size
                if total>max_bytes: raise ValueError('backup size limit exceeded')
                target.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
                with target.open('xb') as out, tar.extractfile(item) as source:
                    shutil.copyfileobj(source,out,1024*1024)
                if target.stat().st_size!=item.size: raise ValueError('truncated file')
            else: raise ValueError('links and special files forbidden')
    if not all(root in names and (dest/root).is_dir() for root in ROOTS): raise ValueError('required backup roots absent')


def restore(archive, keyring, output, max_bytes):
    if output.exists() or output.is_symlink() or not output.parent.is_dir(): raise ValueError('new recovery directory required')
    if not stat.S_ISREG(archive.lstat().st_mode): raise ValueError('regular encrypted archive required')
    output=output.resolve(strict=False)
    if any(output==Path('/'+root) or Path('/'+root) in output.parents for root in ROOTS): raise ValueError('never recover into live tree')
    # Decrypted data exists only in temporary private staging on the operator's encrypted disk.
    with tempfile.TemporaryDirectory(prefix='.spider-restore-',dir=output.parent) as tmp:
        tree=Path(tmp)/'tree'; tree.mkdir(mode=0o700)
        with subprocess.Popen(['gpg','--homedir',str(keyring),'--decrypt',str(archive)],stdout=subprocess.PIPE) as p:
            try:
                extract(p.stdout,tree,max_bytes)
                while p.stdout.read(1024*1024): pass  # consume through final OpenPGP integrity verification
                if p.wait()!=0: raise ValueError('GPG decryption/integrity check failed')
            except BaseException:
                p.kill(); p.wait(); raise
        if output.exists() or output.is_symlink(): raise ValueError('output appeared during recovery')
        os.rename(tree,output)
    print('Recovery extracted in private staging; verify state and ownership before BLOCK 04. No live files changed.')


def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--archive',required=True,type=Path); p.add_argument('--keyring',required=True,type=Path); p.add_argument('--output',required=True,type=Path); p.add_argument('--max-gib',type=int,default=50)
    a=p.parse_args()
    try:
        if not 1<=a.max_gib<=1024: raise ValueError('invalid size limit')
        restore(a.archive,a.keyring,a.output,a.max_gib*1024**3)
    except (OSError,ValueError,tarfile.TarError) as e: p.exit(1,'BLOCKED: '+str(e)+'\n')
if __name__=='__main__': main()
