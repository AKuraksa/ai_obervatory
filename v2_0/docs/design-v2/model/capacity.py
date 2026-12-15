"""Offline arithmetic plus an illustrative deterministic first-contact jitter simulation.
No sockets, no live database, no claim of measured service capacity.
"""
import math
import random
from collections import Counter

FLEET = (500, 5000, 10000, 50000, 100000)
DAYS = (100, 1000)
HOURS = (1, 12, 24, 72, 168)
WINDOW = 600
GOAL = 900


def calc(n, rate, h):
    # Uniform workload per key, rounded up per key. A frozen older frame,
    # retransmissions and ordinary telemetry are separate costs.
    per_key = math.ceil(rate*h/24)
    dates = math.ceil(h/24) + 1
    # Lower reference: all observations collapse into one cell per touched UTC date.
    # Workload bound: all distinct, no earlier frame and no newly frozen frames
    # during the outage. Each additional date costs at most one split.
    compact = n * min(per_key, dates)
    wide = n * min(per_key, math.ceil(per_key/100)+dates-1)
    return (n, rate, h, n*per_key, dates, compact, wide,
            f"{n/WINDOW:.2f}", f"{wide/GOAL:.2f}", f"{n*rate/86400:.2f}")


def first_attempt(n):
    rng = random.Random(4200+n)
    sec = Counter(rng.randrange(WINDOW) for _ in range(n))
    xs = sorted(sec[i] for i in range(WINDOW))
    return n, f"{n/WINDOW:.2f}", xs[math.ceil(0.99*WINDOW)-1], max(xs)


if __name__ == "__main__":
    print("Planning envelope | 100 cells per request | no retries or previous backlog")
    print("keys,observations_per_day_per_key,hours,raw_rounded,max_dates,compact_max_frames,wide_upper_frames,first_per_s_600s,wide_per_s_900s,ordinary_raw_per_s")
    for n in FLEET:
        for rate in DAYS:
            for h in HOURS:
                print(*calc(n, rate, h), sep=",")
    print("Seeded independent first attempts only. Per-second buckets, not hardware results.")
    print("keys,mean,p99,max")
    for n in FLEET:
        print(*first_attempt(n), sep=",")
    assert calc(100000,100,12)[3:7] == (5000000,2,200000,200000)
    assert calc(100000,1000,168)[6] == 7700000
    assert calc(500,100,12)[3] == 25000

