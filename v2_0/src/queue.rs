//! Only explicit confirmations enter SQLite. One immutable packet per snapshot.
use crate::{Result, contract::*, protocol::*, transport};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
pub struct Queue(Connection);
pub enum Status {
    Idle,
    Waiting(u64),
    InvalidReceipt(u64),
    Delivered,
    Expired,
}
impl Queue {
    pub fn open(path: &Path, g: &Grant) -> Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch("PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;PRAGMA secure_delete=ON;PRAGMA temp_store=MEMORY;
    CREATE TABLE IF NOT EXISTS state(id INTEGER PRIMARY KEY CHECK(id=1),kid TEXT,proof TEXT,seq INTEGER,stamp INTEGER);
    CREATE TABLE IF NOT EXISTS pending(seq INTEGER PRIMARY KEY,day INTEGER,packet BLOB,due INTEGER,tries INTEGER);")?;
        db.execute(
            "INSERT OR IGNORE INTO state VALUES(1,?1,?2,0,0)",
            params![g.kid(), g.proof],
        )?;
        if !db.query_row(
            "SELECT kid=?1 AND proof=?2 FROM state",
            params![g.kid(), g.proof],
            |r| r.get::<_, bool>(0),
        )? {
            return Err("identity".into());
        }
        Ok(Self(db))
    }
    pub fn count(&self) -> Result<i64> {
        Ok(self
            .0
            .query_row("SELECT count(*) FROM pending", [], |r| r.get(0))?)
    }
    pub fn confirm(&mut self, t: &Trust, g: &Grant, k: &Key, d: u64, rows: Vec<Row>) -> Result<()> {
        let today = day() as u64;
        if !t.accepts(g, &k.public(), today)
            || d < g.first
            || d > today
            || today - d > 8
            || self.count()? >= 4096
        {
            return Err("authorization".into());
        }
        let tx = self.0.transaction()?;
        let (seq, stamp): (u64, u64) = tx.query_row("SELECT seq+1,stamp FROM state", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
        if stamp > today {
            return Err("clock".into());
        }
        let f = Frame(4, 1, d, seq, rows);
        if !batch(&f) {
            return Err("batch".into());
        }
        let p = g.seal(k, &f);
        g.verify(&p, &t.issuer, today).ok_or("seal")?;
        tx.execute(
            "INSERT INTO pending VALUES(?1,?2,?3,0,0)",
            params![seq, d, serde_json::to_vec(&p)?],
        )?;
        tx.execute("UPDATE state SET seq=?1,stamp=?2", params![seq, today])?;
        tx.commit()?;
        Ok(())
    }
    pub fn retire(&self, last: u64) -> Result<bool> {
        let today = day() as u64;
        Ok(self.0.execute(
            "DELETE FROM pending WHERE day+8<?1 OR ?2<?1",
            params![today, last],
        )? > 0)
    }
    pub fn deliver(&mut self, t: &Trust, g: &Grant, pk: &[u8]) -> Result<Status> {
        if self.retire(g.last)? {
            return Ok(Status::Expired);
        }
        self.attempt(t, g, pk, now(), |p| transport::transmit(t, p))
    }
    fn attempt(
        &mut self,
        t: &Trust,
        g: &Grant,
        pk: &[u8],
        clock: u64,
        send: impl FnOnce(&Packet) -> Result<String>,
    ) -> Result<Status> {
        let tx = self.0.transaction()?;
        let Some((seq, bytes, due, tries)) = tx
            .query_row(
                "SELECT seq,packet,due,tries FROM pending ORDER BY seq LIMIT 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, u64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, u64>(2)?,
                        r.get::<_, u32>(3)?,
                    ))
                },
            )
            .optional()?
        else {
            return Ok(Status::Idle);
        };
        let today = clock / 86400;
        let stamp: u64 = tx.query_row("SELECT stamp FROM state", [], |r| r.get(0))?;
        if stamp > today || !t.accepts(g, pk, today) {
            return Err("expired".into());
        }
        if due > clock {
            return Ok(Status::Idle);
        }
        let packet: Packet = serde_json::from_slice(&bytes)?;
        let f = g.verify(&packet, &t.issuer, today).ok_or("signature")?;
        if !batch(&f) || f.3 != seq {
            return Err("invalid snapshot".into());
        }
        let half = (3u64 << tries.min(7)).min(300);
        let delay = half + u64::from_be_bytes(random()[..8].try_into()?) % (half + 1);
        tx.execute(
            "UPDATE pending SET due=?1,tries=tries+1 WHERE seq=?2",
            params![clock + delay, seq],
        )?;
        tx.execute("UPDATE state SET stamp=?1", [today])?;
        tx.commit()?;
        let Ok(sig) = send(&packet) else {
            return Ok(Status::Waiting(delay));
        };
        if !g.confirms(&t.receipt, &f, &sig) {
            return Ok(Status::InvalidReceipt(delay));
        }
        self.0.execute(
            "DELETE FROM pending WHERE seq=?1 AND packet=?2",
            params![seq, bytes],
        )?;
        Ok(Status::Delivered)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frozen_across_restart_and_only_signed_commit_retires() {
        let d = day() as u64;
        let k = Key::load(&Key::generate());
        let issuer = Key::load(&Key::generate());
        let receipt = Key::load(&Key::generate());
        let t = Trust {
            endpoint: Endpoint {
                ip: std::net::Ipv4Addr::LOCALHOST,
                name: "127.0.0.1".into(),
                web: 443,
                ingest: 9443,
                enroll: 9444,
            },
            issuer: issuer.public(),
            receipt: receipt.public(),
            ca: vec![],
        };
        let g = Grant::issue(&issuer, &t.audience(), k.public(), 2, MASK, d, d + 1);
        let path = std::env::temp_dir().join(format!("ao-test-{}.sqlite", b(&random())));
        let mut q = Queue::open(&path, &g).unwrap();
        let rows = vec![[11, 10, 0, 0, 0, 1], [13, 11, 0, 0, 0, 1]];
        q.confirm(&t, &g, &k, d, rows).unwrap();
        let mut original = None;
        assert!(matches!(
            q.attempt(&t, &g, &k.public(), d * 86400, |p| {
                original = Some(p.clone());
                Err("offline".into())
            })
            .unwrap(),
            Status::Waiting(3..=6)
        ));
        drop(q);
        let mut q = Queue::open(&path, &g).unwrap();
        assert!(matches!(
            q.attempt(
                &t,
                &g,
                &k.public(),
                d * 86400 + 10,
                |_| Ok("invalid".into())
            )
            .unwrap(),
            Status::InvalidReceipt(6..=12)
        ));
        assert_eq!(q.count().unwrap(), 1);
        assert!(matches!(
            q.attempt(&t, &g, &k.public(), d * 86400 + 30, |p| {
                assert!(Some(p) == original.as_ref());
                Ok(g.receipt(&receipt, &g.verify(p, &t.issuer, d).unwrap()))
            })
            .unwrap(),
            Status::Delivered
        ));
        assert_eq!(q.count().unwrap(), 0);
        drop(q);
        std::fs::remove_file(path).unwrap()
    }
}
