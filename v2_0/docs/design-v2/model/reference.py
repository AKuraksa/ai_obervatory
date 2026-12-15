"""Offline design model. No real sensors, HTTP, cryptography, databases or signing keys."""
import hashlib
import hmac
import json
from collections import Counter

WEB = {1, 2, 3, 4, 5, 6}
NATIVE = {11, 12, 13, 14, 15, 16, 17, 18}
K = 5
MAX_BYTES = 16384
MAX_ROWS = 100
MAX_COUNTER = 1000
MAX_SEQ = 9007199254740991
AGE = 8
ZERO = (0, 0, 0)


class Invalid(ValueError):
    pass


def check(ok):
    if not ok:
        raise Invalid("invalid")


def integer(x):
    return type(x) is int


def allowed(scope, cell):
    if len(cell) != 5 or not all(integer(x) for x in cell):
        return False
    service, metric, detail, size, state = cell
    if scope == "browser" and service in WEB:
        if metric in (1, 2):
            return (detail, size, state) == ZERO
        if metric == 3:
            return 1 <= detail <= 6 and size == 0 and 1 <= state <= 5
        if metric in (4, 5, 6, 7):
            return 1 <= detail <= 12 and 1 <= size <= 6 and state == 0
    if scope == "native" and (detail, size, state) == ZERO:
        return ((service in NATIVE and metric in (10, 11))
                or (service in (21, 22, 23) and metric == 12)
                or (service in (31, 32, 33, 34) and metric == 13))
    return False


def encode(day, sequence, rows):
    return json.dumps([4, 1, day, sequence, rows], separators=(",", ":")).encode("ascii")


def validate(raw, scope, today):
    check(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES)
    check(not raw.translate(None, b"[],0123456789") and b"[[[" not in raw)
    # Bound nesting before allocating a tree. The longest legal number is 16 digits.
    depth = digits = 0
    for v in raw:
        depth += int(v == 91) - int(v == 93)
        digits = digits + 1 if 48 <= v <= 57 else 0
        check(0 <= depth <= 3 and digits <= 16)
    try:
        x = json.loads(raw)
    except ValueError:
        raise Invalid("invalid") from None
    check(type(x) is list and len(x) == 5)
    version, registry, day, seq, rows = x
    check(version == 4 and registry == 1 and integer(day) and integer(seq))
    check(0 <= day <= today and today - day <= AGE and 1 <= seq <= MAX_SEQ)
    check(type(rows) is list and 1 <= len(rows) <= MAX_ROWS)
    previous = None
    for r in rows:
        check(type(r) is list and len(r) == 6 and all(integer(i) for i in r))
        cell = tuple(r[:5])
        check(allowed(scope, cell) and 1 <= r[5] <= MAX_COUNTER)
        check(previous is None or previous < cell)
        previous = cell
    check(encode(day, seq, rows) == raw)
    return day, seq, rows


class Sender:
    """Single frozen frame, with a second accumulating map. No real persistence."""
    def __init__(self, scope):
        self.scope = scope
        self.active = True
        self.seq = 0
        self.pending = Counter()
        self.frame = None
        self.loss = 0

    def add(self, day, cell):
        if not self.active:
            return
        check(allowed(self.scope, cell))
        idx = (day, cell)
        if self.pending[idx] >= MAX_COUNTER:
            self.loss += 1
        else:
            self.pending[idx] += 1

    def freeze(self, today):
        if not self.active:
            return None
        if self.frame and self.frame[0] < today - AGE:
            self.loss += self.frame[2]
            self.frame = None
        for idx in list(self.pending):
            if idx[0] < today - AGE:
                self.loss += self.pending.pop(idx)
        if self.frame is None and self.pending:
            day = min(self.pending)[0]
            keys = sorted(k for k in self.pending if k[0] == day)[:MAX_ROWS]
            rows = [[*k[1], self.pending[k]] for k in keys]
            raw = encode(day, self.seq + 1, rows)
            validate(raw, self.scope, today)
            self.seq += 1
            self.frame = day, raw, sum(r[-1] for r in rows)
            for k in keys:
                del self.pending[k]
        return self.frame[1] if self.frame else None

    def ack(self, sent, status, authenticated=True, empty=True):
        if (self.frame and self.frame[1] == sent and status == 204
                and authenticated and empty):
            self.frame = None

    def withdraw(self):
        self.active = False
        self.pending.clear()
        self.frame = None


class Store:
    """Assumes an authenticated installation, one tenant and serialized commits.
    Synthetic HMAC key is a public test fixture. Never use as a credential.
    """
    def __init__(self):
        self.head = {}
        self.revoked = set()
        self.totals = Counter()
        self.witness = {}
        self.eligible = set()

    def commit(self, identity, scope, raw, today, crash=False):
        check(identity not in self.revoked)
        day, seq, rows = validate(raw, scope, today)
        high, last = self.head.get(identity, (0, None))
        digest = hashlib.sha256(raw).digest()
        check(seq > high or (seq == high and last == digest))
        if seq == high:
            return 204
        if crash:
            raise OSError("no commit")
        for r in rows:
            cell = (day, scope, *r[:5])
            self.totals[cell] += r[-1]
            if cell not in self.eligible:
                tokens = self.witness.setdefault(cell, set())
                tokens.add(hmac.digest(b"public-test-only", json.dumps([cell, identity]).encode(), "sha256"))
                if len(tokens) == K:
                    self.eligible.add(cell)
                    del self.witness[cell]
        self.head[identity] = (seq, digest)
        return 204

    def publication(self, today):
        # No partial totals. Only closed cells exist in the reporting projection.
        return {k: self.totals[k] for k in self.eligible if AGE < today-k[0] < 30}

