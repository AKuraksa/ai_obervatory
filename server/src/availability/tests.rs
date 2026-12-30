use super::check;
use crate::{db, filters::{Query, View}, web};
use rusqlite::Connection;
use serde_json::{json, Value};

const T: i64 = 1_800_000_000;

fn send(c: &mut Connection, at: i64, data: Value) {
    let report = serde_json::from_value(data).unwrap();
    db::ingest(c, &report, "127.0.0.1", at).unwrap();
}

fn events(c: &Connection) -> Vec<(String, i64)> {
    c.prepare("SELECT state,at FROM station_events ORDER BY id").unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().collect::<Result<_,_>>().unwrap()
}

fn detail(c: &Connection, now: i64) -> View {
    let mut v = View::new(c, &Query::new(), "/host", now);
    v.host = "LAB".into();
    v
}

#[test]
fn binary_fingerprint_migrates_and_tracks_the_last_accepted_report() {
    let mut c = crate::test_support::schema(20);
    c.execute("INSERT INTO hosts(hostname,first_seen,last_seen,agent_version) VALUES('LAB',1,?1,'old')",[T]).unwrap();
    db::migrate(&mut c).unwrap();
    db::migrate(&mut c).unwrap();
    let stored = |c: &Connection| c.query_row("SELECT agent_sha256 FROM hosts WHERE hostname='LAB'",
        [], |r| r.get::<_, String>(0)).unwrap();
    assert_eq!(stored(&c), "");
    let old = web::host(&c,&detail(&c,T)).unwrap();
    assert!(old.contains("old") && !old.contains("SHA-256:"));

    send(&mut c,T+1,json!({"hostname":"lab","agent_sha256":"AB".repeat(32)}));
    assert_eq!(stored(&c), "ab".repeat(32));
    let sha = "cd".repeat(32);
    send(&mut c,T+2,json!({"hostname":"lab","state":"stop","agent_sha256":sha}));
    assert_eq!(stored(&c), sha);
    let page = web::host(&c,&detail(&c,T+2)).unwrap();
    assert!(page.contains(&format!(r#"SHA-256: <code title="{sha}">cdcd cdcd cdcd cdcd…</code>"#)));
    send(&mut c,T+3,json!({"hostname":"lab"}));
    assert_eq!(stored(&c), "");
    for bad in ["a".repeat(63), "g".repeat(64), "ab".repeat(33)] {
        send(&mut c,T+4,json!({"hostname":"lab","agent_sha256":bad}));
        assert_eq!(stored(&c), "");
    }
}

#[test]
fn legacy_upgrade_preserves_hosts_and_uses_35_minutes() {
    let mut c = crate::test_support::schema(16);
    c.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
    c.execute("INSERT INTO hosts(hostname,first_seen,last_seen,agent_version) VALUES('LAB',1,?1,'old')",[T]).unwrap();
    db::migrate(&mut c).unwrap();
    db::migrate(&mut c).unwrap();
    assert_eq!(detail(&c,T+2099).station_counts(&c).unwrap(), [1,0,0,0]);
    assert!(web::host(&c,&detail(&c,T)).unwrap().contains("old"));
    check(&mut c,T+2100,None).unwrap();
    assert_eq!(events(&c), [("missing".into(),T+2100)]);
    send(&mut c,T+2200,json!({"hostname":"lab"}));
    assert_eq!(detail(&c,T+4299).station_status(&c).unwrap(),("online".into(),T+2200,0,false));
    assert_eq!(detail(&c,T+4300).station_counts(&c).unwrap(), [0,0,0,1]);
    check(&mut c,T+4500,None).unwrap();
    check(&mut c,T+4600,None).unwrap();
    assert_eq!(events(&c), [("missing".into(),T+2100), ("resume".into(),T+2200), ("missing".into(),T+4300)]);
    db::cleanup(&c,T+9*86400,7).unwrap();
    check(&mut c,T+9*86400,None).unwrap();
    assert!(events(&c).is_empty());
}

#[test]
fn missed_check_recovery_and_explicit_transitions_use_receipt_time() {
    let mut c = db::open(":memory:").unwrap();
    for (offset,state) in [(0,"start"),(1,"start"),(10,""),(430,""),(440,"resume"),(441,"resume")] {
        send(&mut c,T+offset,json!({"hostname":"lab","state":state,"interval_s":60,
            "generated_at":1,"boot_time":T-900}));
    }
    assert_eq!(events(&c), [("start".into(),T),("missing".into(),T+430),
        ("resume".into(),T+430),("resume".into(),T+440)]);
    assert_eq!(detail(&c,T+860).station_status(&c).unwrap(),("online".into(),T+440,T-900,false));
    let now = T+861;
    let v = detail(&c,now);
    assert_eq!(v.station_status(&c).unwrap(),("missing".into(),now,T-900,false));
    for _ in 0..2 {
        let html = web::host(&c,&v).unwrap();
        assert_eq!(html.matches("Stanice nedostupná").count(),2);
        assert!(html.contains(&web::ts(T-900)));
        check(&mut c,now+30,None).unwrap();
    }
    assert_eq!(events(&c).last().unwrap(), &("missing".to_owned(),now));
    send(&mut c,now+60,json!({"hostname":"lab","state":"start","boot_time":now+40,"interval_s":120}));
    assert_eq!(detail(&c,now+60).station_status(&c).unwrap(),("online".into(),now+60,now+40,false));
    db::delete_host(&mut c,"LAB").unwrap();
    assert!(events(&c).is_empty());
}

#[test]
fn farewells_keep_the_snapshot_and_deduplicate_the_last_batch() {
    let mut c = db::open(":memory:").unwrap();
    send(&mut c,T,json!({"hostname":"lab","state":"start","computer_ou":"IT",
        "installs":[{"tool":"demo","name":"Demo"}],"findings":[{"code":"x","severity":"high"}],
        "mcp_servers":[{"name":"demo"}],"user_ous":[{"user":"tester","ou":"IT"}]}));
    for i in [1,2] {
        send(&mut c,T+i,json!({"hostname":"lab","state":"stop","report_id":"last",
            "usage":[{"tool":"demo","seconds":5}]}));
    }
    assert_eq!(detail(&c,T+86400).station_status(&c).unwrap(),("stop".into(),T+1,0,false));
    send(&mut c,T+3,json!({"hostname":"lab","state":"shutdown"}));
    check(&mut c,T+86400,None).unwrap();
    assert_eq!(events(&c),[("start".into(),T),("stop".into(),T+1),("shutdown".into(),T+3)]);
    assert_eq!(detail(&c,T+86400).station_counts(&c).unwrap(),[0,1,0,0]);
    assert!(c.query_row("SELECT computer_ou='IT' AND (SELECT seconds FROM usage)=5
        AND EXISTS(SELECT 1 FROM findings WHERE active) AND EXISTS(SELECT 1 FROM installs)
        AND EXISTS(SELECT 1 FROM mcp) AND EXISTS(SELECT 1 FROM user_ous)
        AND EXISTS(SELECT 1 FROM finding_periods WHERE closed_at IS NULL) FROM hosts",[],|r| r.get::<_,bool>(0)).unwrap());
    assert!(!web::host(&c,&detail(&c,T+8*86400)).unwrap().contains("Vypnutí počítače"));
}

#[test]
fn overview_matches_filtered_station_list_and_history() {
    let mut c = db::open(":memory:").unwrap();
    for (host, state, age) in [("LAB","shutdown",5),("STOPPED","stop",30),("LIVE","start",6),("LATE","",3000)] {
        send(&mut c,T-age,json!({"hostname":host,"state":state}));
    }
    let html = web::overview(&c,&View::new(&c,&Query::new(),"/",T));
    for label in ["Online 1 / 4","Vypnuto 1","Agent zastaven 1","Nedostupná 1"] {
        assert!(html.contains(label),"{label}");
    }
    for (state,host) in [("shutdown","LAB"),("stop","STOPPED"),("online","LIVE"),("missing","LATE")] {
        let q = Query::from([("state".into(),state.into()),("sort".into(),"state".into())]);
        let v = View::new(&c,&q,"/hosts",T);
        let list = web::hosts(&c,&v);
        assert_eq!(list.matches("/host/").count(),1);
        assert!(list.contains(&format!("/host/{host}")));
        assert!(list.contains(&format!("state={state}&amp;table=hosts")));
        if state=="missing" { assert!(list.contains(&format!("od {}",web::ts(T-900)))); }
    }
    assert!(web::host(&c,&detail(&c,T)).unwrap().contains("Vypnutí počítače"));
}
