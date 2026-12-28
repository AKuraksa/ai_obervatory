//! Daily rollups. A blank dimension represents all tools or the whole company.
//! Count distinct identities within every scope; summing children double counts them.
use chrono::{Days, NaiveDate};
use rusqlite::{params, Connection, Result};

use crate::db;

const SNAPSHOT: &str = "
WITH RECURSIVE paths(hostname,ou,rest) AS (
    SELECT hostname,'',computer_ou FROM hosts
    UNION ALL
    SELECT hostname,ou || CASE WHEN ou='' THEN '' ELSE '/' END ||
           substr(rest,1,instr(rest||'/','/')-1), substr(rest,instr(rest||'/','/')+1)
    FROM paths WHERE rest!=''
),
facts(hostname,user,tool,risk) AS (
    SELECT hostname,user,tool,NULL FROM installs
    WHERE category NOT IN ('model','host') AND date(first_seen,'unixepoch','localtime')<=?1
    UNION ALL
    SELECT hostname,user,tool,NULL FROM usage u WHERE day=?1 AND seconds>0
      AND NOT EXISTS (SELECT 1 FROM installs i WHERE i.hostname=u.hostname AND i.tool=u.tool
                      AND i.category IN ('host','model'))
    UNION ALL
    SELECT hostname,user,tool,severity FROM findings JOIN finding_states USING(hostname,user,code,detail)
    WHERE date(first_seen,'unixepoch','localtime')<=?1
      AND (active=1 OR (?2 AND date(last_seen,'unixepoch','localtime')>=?1))
      AND (state='new' OR date(changed_at,'unixepoch','localtime')>?1)
      AND mitigated_by='' AND code NOT IN (SELECT value FROM json_each(?3))
),
scopes AS (SELECT DISTINCT hostname,ou FROM paths),
expanded AS (
    SELECT f.hostname,f.user,f.tool,s.ou,f.risk FROM facts f JOIN scopes s USING(hostname)
),
rollup AS (
    SELECT * FROM expanded WHERE tool!=''
    UNION ALL SELECT hostname,user,'',ou,risk FROM expanded
    UNION ALL SELECT NULL,NULL,'','',NULL
)
INSERT INTO daily_summary(day,tool,ou,stations,users,info,low,medium,high,estimated)
SELECT ?1,tool,ou,COUNT(DISTINCT CASE WHEN risk IS NULL THEN hostname END),
       COUNT(DISTINCT CASE WHEN risk IS NULL THEN NULLIF(user,'') END),
       COUNT(*) FILTER(WHERE risk=0),COUNT(*) FILTER(WHERE risk=1),
       COUNT(*) FILTER(WHERE risk=2),COUNT(*) FILTER(WHERE risk=3),?2
FROM rollup GROUP BY tool,ou";

fn date(ts: i64) -> NaiveDate {
    chrono::DateTime::from_timestamp(ts, 0).unwrap().with_timezone(&chrono::Local).date_naive()
}

pub fn refresh(c: &mut Connection, now: i64, retention_days: i64) -> Result<()> {
    let today = date(now);
    // Only fill chart gaps. Older snapshots survive until the regular retention cleanup.
    let start = (today - Days::new(89)).max(date(now - retention_days * 86400));
    let tx = c.transaction()?;
    tx.execute("DELETE FROM daily_summary WHERE day=?1", [today.to_string()])?;
    // Never reconstruct a closed day that already has an observed snapshot.
    let first: Option<i64> = tx.query_row("SELECT MIN(first_seen) FROM hosts", [], |r| r.get(0))?;
    if let Some(first) = first {
        let mut exists = tx.prepare("SELECT EXISTS(SELECT 1 FROM daily_summary WHERE day=?1)")?;
        let mut snapshot = tx.prepare(SNAPSHOT)?;
        let mut day = date(first).max(start);
        while day <= today {
            let key = day.to_string();
            if !exists.query_row([&key], |r| r.get::<_, bool>(0))? {
                snapshot.execute(params![key, day < today, db::controls()])?;
            }
            day = day + Days::new(1);
        }
    }
    tx.commit()
}

pub struct Trend {
    pub first: NaiveDate,
    pub stations: Vec<u64>,
    pub users: Vec<u64>,
    pub estimated: bool,
}

pub fn trend(c: &Connection, now: i64, tool: &str, ou: &str) -> Result<Trend> {
    let today = date(now);
    let start = today - Days::new(89);
    let mut st = c.prepare("SELECT d.day,COALESCE(s.stations,0),COALESCE(s.users,0),d.estimated
        FROM daily_summary d LEFT JOIN daily_summary s ON s.day=d.day AND s.tool=?1 AND s.ou=?2
        WHERE d.tool='' AND d.ou='' AND d.day BETWEEN ?3 AND ?4 ORDER BY d.day")?;
    let mut rows = st.query(params![tool,ou,start.to_string(),today.to_string()])?;
    let mut data = Trend { first: today, stations: Vec::new(), users: Vec::new(), estimated: false };
    while let Some(row) = rows.next()? {
        let day = NaiveDate::parse_from_str(&row.get::<_, String>(0)?, "%Y-%m-%d")
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        // A gap (e.g. all hosts removed) must not shift later dates on the axis.
        if day != data.first + Days::new(data.stations.len() as u64) {
            data = Trend { first: day, stations: Vec::new(), users: Vec::new(), estimated: false };
        }
        data.stations.push(row.get::<_, u32>(1)?.into());
        data.users.push(row.get::<_, u32>(2)?.into());
        data.estimated |= row.get::<_, bool>(3)?;
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::{Install, Report};
    const NOW: i64 = 1_800_000_000;
    const DAY: i64 = 86400;

    fn station(i: usize) -> Report {
        Report {
            hostname: format!("LAB{i}"),
            computer_ou: format!("Firma/Praha/T{}", i%5),
            installs: (0..3).map(|j| Install { tool: format!("tool{j}"), name: format!("Tool {j}"),
                user: Some(format!("user{}",i%100)), ..Default::default() }).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn backfill_counts_distinct_identities_per_scope_and_preserves_closed_days() {
        let mut c = db::open(":memory:").unwrap();
        let mut a = station(0);
        a.findings = serde_json::from_str(r#"[{"code":"x","tool":"tool1","severity":"high"},
            {"code":"claude.managed-policy","severity":"high"}]"#).unwrap();
        db::ingest(&mut c, &a, "127.0.0.1", NOW-2*DAY).unwrap();
        let mut b = station(100);
        b.computer_ou = "Firma/Prahax".into();
        db::ingest(&mut c, &b, "127.0.0.1", NOW-DAY).unwrap();
        c.execute("INSERT INTO usage VALUES ('LAB0','a','gone',?1,10)", [date(NOW-DAY).to_string()]).unwrap();
        refresh(&mut c, NOW, 180).unwrap();
        let all = trend(&c, NOW, "", "").unwrap();
        assert_eq!(all.stations, [1,2,2]);
        assert_eq!(all.users, [1,2,1]);
        assert!(all.estimated);
        assert_eq!(trend(&c, NOW, "gone", "").unwrap().stations, [0,1,0]);
        assert_eq!(trend(&c, NOW, "tool1", "Firma/Praha").unwrap().stations, [1,1,1]);
        let graph = crate::charts::adoption(&c, NOW, "tool1", "Firma/Prahax");
        assert!(graph.contains("<polyline") && graph.contains("Stanice · ") && graph.contains("odhad"));
        let highs = |c: &Connection| c.query_row("SELECT SUM(high) FROM daily_summary WHERE ou='' AND tool=''", [],
            |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(highs(&c), 3);
        assert!(db::change_finding(&c, 1, "accepted", "test", NOW).unwrap());
        a.installs.clear();
        db::ingest(&mut c, &a, "127.0.0.1", NOW).unwrap();
        refresh(&mut c, NOW, 180).unwrap();
        assert_eq!(highs(&c), 2);
        assert_eq!(trend(&c, NOW, "", "").unwrap().stations, [1,2,1]);
    }

    #[test]
    fn repeated_refresh_is_idempotent_and_chart_spans_ninety_days() {
        let mut c = db::open(":memory:").unwrap();
        db::ingest(&mut c, &station(1), "127.0.0.1", NOW-110*DAY).unwrap();
        for _ in 0..2 {
            refresh(&mut c, NOW, 180).unwrap();
            let trend = trend(&c, NOW, "", "").unwrap();
            assert_eq!(trend.first, date(NOW)-Days::new(89));
            assert_eq!(trend.stations, vec![1;90]);
            assert_eq!(c.query_row("SELECT COUNT(*) FROM daily_summary", [], |r| r.get::<_,i64>(0)).unwrap(), 90*4*4);
        }
    }

    #[test]
    fn hourly_maintenance_updates_today_and_keeps_closed_days_until_retention() {
        let mut c = db::open(":memory:").unwrap();
        let mut r = station(2);
        let baseline = NOW-110*DAY;
        db::ingest(&mut c, &r, "127.0.0.1", baseline).unwrap();
        crate::maintain(&mut c, baseline, 180);
        crate::maintain(&mut c, NOW, 180);
        assert_eq!(trend(&c, NOW, "", "").unwrap().stations, vec![1;90]);

        r.installs.clear();
        db::ingest(&mut c, &r, "127.0.0.1", NOW+100).unwrap();
        crate::maintain(&mut c, NOW+3600, 180);
        let data = trend(&c, NOW+3600, "", "").unwrap();
        assert_eq!(data.stations[..89], [1;89]);
        assert_eq!(data.stations[89], 0);
        let oldest = |c: &Connection| c.query_row("SELECT count(*) FROM daily_summary
            WHERE day=?1 AND tool='' AND ou='' AND stations=1", [date(baseline).to_string()],
            |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(oldest(&c), 1);
        crate::maintain(&mut c, NOW+3600, 100);
        assert_eq!(oldest(&c), 0);
        crate::maintain(&mut c, NOW+3600, 7);
        assert_eq!(trend(&c, NOW+3600, "", "").unwrap().stations.len(), 8);
    }

    #[test]
    fn usage_is_counted_identically_for_estimated_and_measured_days() {
        let mut c = db::open(":memory:").unwrap();
        let mut r = station(3);
        r.installs.clear();
        r.usage.push(proto::Usage { tool: "demo".into(), user: Some("alice".into()), seconds: 30 });
        for at in [NOW-DAY, NOW] {
            db::ingest(&mut c, &r, "127.0.0.1", at).unwrap();
        }
        refresh(&mut c, NOW, 180).unwrap();
        let data = trend(&c, NOW, "demo", "Firma/Praha").unwrap();
        assert!(data.estimated);
        assert_eq!(data.stations, [1,1]);
        assert_eq!(data.users, [1,1]);
    }

    #[test]
    fn empty_database_has_no_fabricated_history() {
        let mut c = db::open(":memory:").unwrap();
        refresh(&mut c, NOW, 180).unwrap();
        assert!(trend(&c, NOW, "", "").unwrap().users.is_empty());
        assert!(crate::charts::adoption(&c, NOW, "", "").contains("první denní souhrn"));
    }

    #[test]
    #[ignore = "manual timing on 300 synthetic stations"]
    fn history_benchmark() {
        let mut c = db::open(":memory:").unwrap();
        for i in 0..300 { db::ingest(&mut c, &station(i), "127.0.0.1", NOW-89*DAY).unwrap(); }
        for label in ["backfill", "daily"] {
            let start = std::time::Instant::now();
            refresh(&mut c, NOW, 180).unwrap();
            eprintln!("{label}: {:?}", start.elapsed());
            let data = trend(&c, NOW, "", "").unwrap();
            assert_eq!(data.stations, vec![300;90]);
            assert_eq!(data.users, vec![100;90]);
        }
    }
}
