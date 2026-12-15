import sqlite3
import tempfile
from pathlib import Path
from pihole import publish, project

import sys
from positive import reduce_batch

if not __debug__ or sys.argv[1:] not in ([], ["resolver"], ["handoff"]):
    raise SystemExit(2)
hosts = ["chatgpt.com", "claude.ai"]

def resolver():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        db = root/'fixture.db'
        with sqlite3.connect(db) as c:
            c.execute('CREATE TABLE queries(domain TEXT,timestamp INTEGER,client TEXT)')
            for host,stamp in [('chatgpt.com',601),('chatgpt.com',609),('chatgpt.com.bad',610),('example.org',620),('claude.ai',900)]:
                c.execute('INSERT INTO queries VALUES (?,?,?)',(host,stamp,'PRIVATE'))
        c.close()
        assert project(db,hosts,900)==['chatgpt.com']
        publish(db,root,hosts,1201)
        assert (root/'domains').read_text()=='chatgpt.com\n'
        assert project(db,hosts,1500)==[]
        print('I01 synthetic SQLite projection verified')

def handoff():
    assert reduce_batch('chatgpt.com\nchatgpt.com\n', hosts)=='chatgpt.com\n'
    for bad in ['chatgpt.com.example','192.0.2.1','{"agent":"SENSITIVE"}','chatgpt.com/private','a'*4097]:
        try:
            reduce_batch(bad, hosts)
        except ValueError:
            continue
        raise AssertionError('unexpected acceptance')
    print('I02/I03 minimal handoff verified')

if sys.argv[1:] != ["handoff"]:
    resolver()
if sys.argv[1:] != ["resolver"]:
    handoff()
