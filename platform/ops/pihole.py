from contextlib import closing
"""Resolver-local, read-only projection of completed UTC windows. No raw query output."""
import os
import sqlite3
import sys
import time
from pathlib import Path
from tempfile import NamedTemporaryFile

def project(db, hosts, end):
    if len(hosts) > 16 or not db.is_file() or db.is_symlink():
        raise ValueError()
    stop = time.monotonic() + 3
    with closing(sqlite3.connect(db.resolve().as_uri() + '?mode=ro', uri=True, timeout=1)) as conn:
        conn.execute('PRAGMA query_only=ON')
        conn.set_progress_handler(lambda: int(time.monotonic() > stop), 1000)
        query = ('SELECT DISTINCT domain FROM queries WHERE timestamp >= ? AND timestamp < ? '
                 'AND domain COLLATE BINARY IN (' + ','.join('?' for _ in hosts) + ') LIMIT 16')
        return sorted(row[0] for row in conn.execute(query, (end-300, end, *hosts)) if row[0] in hosts)

def publish(db, directory, hosts, now):
    end = (int(now)//300 - 1)*300
    target = directory / 'domains'
    if target.exists() and target.stat().st_mtime >= end:
        return
    selected = project(db, hosts, end)
    with NamedTemporaryFile('w', dir=directory, delete=False) as out:
        out.write(''.join(host+'\n' for host in selected))
    os.chmod(out.name, 0o640)
    os.utime(out.name, (end,end))
    os.replace(out.name,target)

if __name__ == '__main__':
    try:
        hosts = Path(__file__).with_name('indicators.txt').read_text().splitlines()
        publish(Path('/etc/pihole/pihole-FTL.db'),Path('/var/lib/obs-source'),hosts,time.time())
    except Exception:
        sys.exit('Resolver projection unavailable')
