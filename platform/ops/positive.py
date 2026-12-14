"""Local handoff from an independently approved DNS-only aggregation rule."""
import os
import sys
import tempfile
from pathlib import Path

def reduce_batch(values, approved):
    if len(values)>4096 or not values.isascii():
        raise ValueError()
    items=set(values.splitlines())
    if not items.issubset(approved):
        raise ValueError()
    return ''.join(v+'\n' for v in sorted(items))

if __name__=='__main__':
    try:
        hosts=Path('/opt/observatory24-source/indicators.txt').read_text().splitlines()
        data=reduce_batch(sys.stdin.read(4097),hosts)
        directory=Path('/var/lib/obs-source')
        with tempfile.NamedTemporaryFile('w',dir=directory,delete=False) as f:
            f.write(data)
        os.chmod(f.name,0o640)
        os.replace(f.name,directory/'domains')
    except Exception:
        sys.exit('Only approved positive DNS indicators are accepted')
