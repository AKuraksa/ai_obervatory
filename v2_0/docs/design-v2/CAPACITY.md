# Reconnect planning envelope

## Count keys, frames, rows and commits separately

One managed Windows installation and two independent browser profiles consume three keys. Each key has its own queue. Size the fleet by active keys, then identify the busiest NAT gateway, correlated restart domain and number of overlapping modules. Example values below are arithmetic, not throughput measurements.

For K keys, r increments per key per day, H offline hours, W seconds of spread and T seconds to clear, raw backlog B = K × r × H / 24. A raw-event service needs at least B/T plus K × r / 86400 continuing arrivals per second. Actual device and server work also depends on the number of different cells, date boundaries, pre-existing frozen frames, authentication, retries, disk latency and skew. The load driver must vary each independently.

At 100 increments per key per day and a 12-hour outage, 50 increments per key fit one frame within a UTC date. A midnight split can double the number of frames. A frozen frame from before the outage can add one further request per key. A 15-minute window includes the spread, in-flight work, subsequent frames and retries. The first-attempt average is not the peak.

| Keys | Raw backlog | Raw backlog / 900 s | First attempts / s over 600 s | Frames before retries if one to two dates |
| ---: | ---: | ---: | ---: | ---: |
| 500 | 25,000 | 27.78 | 0.83 | 500–1,000 |
| 5,000 | 250,000 | 277.78 | 8.33 | 5,000–10,000 |
| 10,000 | 500,000 | 555.56 | 16.67 | 10,000–20,000 |
| 50,000 | 2,500,000 | 2,777.78 | 83.33 | 50,000–100,000 |
| 100,000 | 5,000,000 | 5,555.56 | 166.67 | 100,000–200,000 |

At 100,000 keys, ordinary raw increments average 115.74/s. A non-aggregating design would need about 5,671.30 raw increments/s to catch up in 900 seconds under the illustrative steady workload. With 50 equal observations in the same UTC day the proposed device emits a single cell with a count of 50. With 50 distinct cells the same one-frame design still applies 50 cell updates. Different costs remain even with equal frame counts.

A 600-second spread leaves 300 seconds for last-wave retries before a 900-second target. Independently randomized seconds in the included seeded example produced a maximum of 206 first attempts in a second for 100,000 keys. This is one synthetic draw. Model synchronized reconnects and poor randomness too. Under a two-date split with 100,000 keys, 200,000 frames over 900 seconds require an average 222.22 commits/s. If processing follows the spread, budget roughly 333.33 commits/s during 600 seconds plus ordinary operations, retries, previous frames and headroom. No additional database or cache can remove the initial TLS/CPU cost.

The included calculator covers five fleet sizes, two generation rates and five outage lengths. It rounds raw observations upward per key, takes at most ceil(H/24)+1 touched dates, and adds up to one partial frame for each additional date to ceil(observations/100). Its wide case uses a 100-row maximum, whichever limit is lower. The bound assumes no previous frozen frame, a valid generation, no new seals while in flight, no retries and no unrelated load. At 1,000 observations/day/key for 168 hours, 100,000 keys yield 700 million observations. An upper planning bound is 7.7 million frames before retries. Clearing in 900 seconds would require 8,555.56 frame commits/s. The 15-minute objective applies to the defined 12-hour reference scenario only. For the seven-day stress case record the clearing time and require recovery within the remaining retention budget with stated headroom.

Compute volume using measured serialized frame bytes + transport and signature overhead, connection occupancy, index amplification, WAL growth, replication, archive volume, backup traffic, session overhead, rewrite or checkpoint peaks, and free space for restore. A hypothetical 500-byte raw event would imply 2.5 GB decimal for five million observations before those costs. It is not a cache size estimate for this protocol.

## Select the queue at the measured bottleneck

| Path | Benefit | Cost or failure condition | Decision |
| --- | --- | --- | --- |
| Direct transactional apply | One authoritative commit for replay, threshold and aggregation. No per-key behavioral server spool. | Hot cells can serialize writers. Unavailable database retains work on clients. | First implementation, measure with ordinary reporting enabled. |
| Admission replicas + bounded pooling + sharded counters | Scales verification, handles TLS and avoids unnecessary infrastructure. | A common threshold must still be correct across shards. | Profile before choosing. Use a single logical threshold and distinct witnesses, never sum distinct counts from multiple shards. |
| Valkey or Redis | Optional cross-replica rate budgets, request collapsing, sealed snapshot cache. Streams can absorb broker-side variability in an experiment. | Loss, eviction or failover cannot be a final ACK. A durable per-key stream would recreate a behavioral trail and needs new privacy approval. | Optional. No sensitive payload cache by default. Local limits must protect the store even if the cache disappears. |
| PostgreSQL inbox or durable broker | Smooth sustained peaks if writes can be separated from publication. | Needs encrypted minimal messages, finite TTL, replay/reclaim semantics and an explicit new durable acceptance boundary. More trust and operations. | Separate experiment only after measured need. Do not deploy multiple brokers. |

First optimize the hottest measured component. Profile TLS, signature verification, receipt signing, lock waits, storage flush and publication separately. Use bounded multi-row inserts/upserts, sorted lock order and bounded group commits if safe. An optional optimization is one verifier transaction for several fully authenticated frames, aggregating identical rows once, with separate witnesses, cursor checks and receipt per frame. Isolate invalid keys, cap frame count/bytes/wait, avoid head-of-line blocking and prove revocation semantics. Keep the one-frame path as the oracle. If the hot cell remains a bottleneck, shard only counts by an internal bucket after proving global eligibility. Build the closed report as a sum over count shards. A sharded threshold cannot be inferred by summing bucket membership counts without proving disjointness.

Fairness policy reserves capacity for healthy traffic, enforces global and per-key budgets and throttles a busy site without treating an entire NAT as a single installation. Use bounded CPU pools for signatures and a bounded database pool. Stop admission on pressure before accepting uncommitted data. Retry with jitter on the device. Do not automatically switch to local disk spooling on the public edge.

## Durability and restore budget

* Reference profile uses PostgreSQL with WAL, fsync, full_page_writes and synchronous_commit on, validated storage flush behavior and monitored capacity. A durable local commit targets restart and process crashes. It does not survive loss of the only disk, restore to an earlier backup or administrator destruction.
* HA profile requires independent fault domains, appropriate synchronous standby selection, WAL flush confirmation, fencing of old primaries, monitored quorum, archived WAL and regular restore tests. No silent fallback to asynchronous protection. If the required quorum is down, preserve local pending frames. Document the exact failure set before claiming zero loss.
* Recovery starts with admission and publication fenced. Restore membership, replay cursors, counts, witnesses and publication boundary to a consistent point. Reapply later authoritative revocations from a separate trust source, expiration and deletion rules before access. If any replay state is behind accepted traffic, do not reopen blindly. Reconcile or quarantine affected generations and record the potential lost interval. Do not add old counts again. Resume under independent approval.
* Proposed standard disaster targets, subject to owner approval and measurement, are RPO ≤ 15 minutes with continuous encrypted WAL archival and RTO ≤ 2 hours on a replacement host. RPO means tolerated lost committed data in the specified disaster. A recovered queue cannot restore already acknowledged deleted frames. The HA target is RPO 0 only for the tested single-node loss with a surviving synchronous copy. Distinguish application availability, integrity and service restoration in evidence.

