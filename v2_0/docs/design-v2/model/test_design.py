"""Pure, synthetic counterexamples and invariants. Does not execute a product."""
import copy
import unittest
from reference import Invalid, Store, Sender, encode, validate, MAX_SEQ

DAY = 20000
VISIT = (1, 1, 0, 0, 0)
CLICK = (1, 2, 0, 0, 0)
APP = (11, 11, 0, 0, 0)


def msg(count=1, seq=1, day=DAY, cell=VISIT):
    return encode(day, seq, [[*cell, count]])


class Contract(unittest.TestCase):
    def bad(self, *raw):
        for r in raw:
            with self.subTest(payload_length=len(r)):
                with self.assertRaises(Invalid):
                    validate(r, "browser", DAY)

    def test_roundtrip(self):
        for c in (VISIT, CLICK, (2, 3, 5, 0, 4), (5, 7, 12, 6, 0)):
            self.assertEqual(validate(msg(cell=c), "browser", DAY)[2][0], [*c, 1])

    def test_unknown_and_personal_fields(self):
        self.bad(*(msg()[:-1] + b',{"' + name + b'":"SYNTHETIC"}]' for name in
                   (b"hostname", b"email", b"path", b"name", b"url", b"prompt",
                    b"response", b"clipboard", b"user", b"time", b"error", b"hash")))

    def test_registry_scope(self):
        self.bad(msg(cell=APP), msg(cell=(7, 1, 0, 0, 0)), msg().replace(b"[4,1,", b"[4,2,"))
        with self.assertRaises(Invalid):
            validate(msg(), "native", DAY)
        self.assertEqual(validate(msg(cell=APP), "native", DAY)[1], 1)

    def test_semantics(self):
        self.bad(*(msg(cell=c) for c in ((1, 8, 0, 0, 0), (1, 3, 0, 0, 1),
                 (2, 3, 1, 0, 6), (1, 4, 1, 0, 0), (1, 1, 0, 0, 1), (1, 7, 2, 2, 3))))

    def test_numeric_limits(self):
        self.bad(msg(True), msg(1.0), msg(0), msg(1001), msg(-5),
                 msg(seq=0), msg(seq=MAX_SEQ + 1), msg(day=DAY+1), msg(day=DAY-9))
        validate(msg(1000, MAX_SEQ, DAY-8), "browser", DAY)

    def test_parser(self):
        self.bad(msg()+b" ", b'{"a":1,"a":2}', b"", b"[", b"[]"*9000,
                 b"["*5000 + b"]"*5000, msg()[:-1], msg()+msg(), b"\x00", b"1"*9999)

    def test_duplicate_order_and_size(self):
        self.bad(*(encode(DAY, 1, rows) for rows in
                   ([], [[*CLICK, 1], [*VISIT, 1]], [[*CLICK, 1]]*2, [[*CLICK, 1]]*101)))


class Delivery(unittest.TestCase):
    def setUp(self):
        self.db = Store()
        self.a = Sender("browser")
        self.a.add(DAY, VISIT)
        self.raw = self.a.freeze(DAY)

    def accept(self, raw, principal="key1", crash=False):
        return self.db.commit(principal, "browser", raw, DAY, crash)

    def test_commit_failure(self):
        with self.assertRaises(OSError):
            self.accept(self.raw, crash=True)
        self.assertFalse(self.db.totals or self.db.head)
        self.assertEqual(self.raw, self.a.freeze(DAY))

    def test_ambiguous_ack_and_reload(self):
        self.accept(self.raw)
        b = copy.deepcopy(self.a)
        self.assertEqual(self.accept(b.freeze(DAY)), 204)
        self.assertEqual(sum(self.db.totals.values()), 1)

    def test_untrusted_or_non_commit_response(self):
        for code in (200, 201, 202, 301, 307, 400, 401, 403, 429, 500, 503):
            self.a.ack(self.raw, code)
        self.a.ack(self.raw, 204, authenticated=False)
        self.a.ack(self.raw, 204, empty=False)
        self.assertEqual(self.a.freeze(DAY), self.raw)

    def test_reuse_with_changed_bytes(self):
        self.accept(self.raw)
        with self.assertRaises(Invalid):
            self.accept(msg(2))
        self.assertEqual(sum(self.db.totals.values()), 1)

    def test_inflight_and_late_ack(self):
        self.a.add(DAY, VISIT)
        self.assertEqual(self.raw, self.a.freeze(DAY))
        self.a.ack(self.raw, self.accept(self.raw))
        next_frame = self.a.freeze(DAY)
        self.a.ack(self.raw, 204)
        self.assertEqual(self.a.freeze(DAY), next_frame)
        self.assertEqual(self.accept(next_frame), 204)
        self.assertEqual(sum(self.db.totals.values()), 2)
        with self.assertRaises(Invalid):
            self.accept(self.raw)

    def test_gap_after_expiry(self):
        self.a.add(DAY+9, CLICK)
        next_frame = self.a.freeze(DAY+9)
        self.assertEqual(self.a.loss, 1)
        self.assertEqual(validate(next_frame, "browser", DAY+9)[1], 2)
        self.db.commit("key1", "browser", next_frame, DAY+9)
        with self.assertRaises(Invalid):
            self.db.commit("key1", "browser", self.raw, DAY+9)

    def test_revoked_after_commit(self):
        self.accept(self.raw)
        self.db.revoked.add("key1")
        with self.assertRaises(Invalid):
            self.accept(self.raw)
        with self.assertRaises(Invalid):
            self.accept(msg(seq=2))

    def test_withdrawal(self):
        self.a.add(DAY, CLICK)
        self.a.withdraw()
        self.a.add(DAY, VISIT)
        self.assertFalse(self.a.pending)
        self.assertIsNone(self.a.freeze(DAY))

    def test_cap_disclosed(self):
        for _ in range(1001):
            self.a.add(DAY, CLICK)
        self.assertEqual(self.a.loss, 1)

    def test_privacy_threshold_and_window(self):
        for i in range(4):
            self.accept(msg(7), str(i))
        self.accept(msg(5, 2), "0")
        self.assertEqual(self.db.publication(DAY+10), {})
        self.accept(msg(8), "4")
        self.assertFalse(self.db.witness)
        self.accept(msg(1, 2, cell=CLICK), "4")
        self.assertEqual(self.db.publication(DAY+8), {})
        self.assertEqual(list(self.db.publication(DAY+9).values()), [41])
        self.assertEqual(self.db.publication(DAY+30), {})

    def test_seven_days_reconnect(self):
        a = Sender("browser")
        for day in range(DAY, DAY+7):
            for _ in range(100):
                a.add(day, VISIT)
        while (raw := a.freeze(DAY+8)):
            self.db.commit("key1", "browser", raw, DAY+8)
            a.ack(raw, self.db.commit("key1", "browser", raw, DAY+8))
        self.assertEqual(sum(self.db.totals.values()), 700)
        self.assertEqual(a.seq, 7)
        self.assertEqual(a.loss, 0)


if __name__ == "__main__":
    unittest.main()

