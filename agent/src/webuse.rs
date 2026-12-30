//! How much browsers talk to AI web services (WP-31): active minutes and bytes
//! per (browser, catalog domain, user).
//!
//! Kernel network events (`etw::start_net`) report the size of each TCP and
//! UDP (QUIC) payload with the process and both addresses. An address counts
//! only if the station got it from a DNS answer for a catalog domain in the
//! last `ANSWER_MEMORY` (DNS-Client ETW, `note_answer`). Every other packet is
//! dropped in the ETW callback: no other domain or address is kept, and no
//! URL, path, page title or content is ever seen.
//!
//! With DNS over HTTPS the browser resolves names itself, the DNS-Client
//! events miss them and the traffic is not attributed (see `browser::doh`).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use proto::{WebUse, WEB_ACTIVE_BYTES};

use crate::catalog::DOMAINS;

/// How long a DNS answer attributes its addresses to the asked domain. Longer
/// than the TTL of the services' records (minutes), short enough that a
/// shared CDN address is soon forgotten once nobody asks for the domain.
pub const ANSWER_MEMORY: Duration = Duration::from_secs(10 * 60);
/// Addresses remembered at most; the oldest go first.
const MAX_ADDRESSES: usize = 4096;
/// (browser, domain, user) triples kept per batch at most.
pub const MAX_WEB_USE: usize = 500;
/// Raw (pid, domain, minute) cells between two ticks at most, so a flood of
/// packets cannot grow memory while the process watcher is busy.
const MAX_RAW: usize = 20_000;

static ADDRESSES: LazyLock<RwLock<Addresses>> = LazyLock::new(|| RwLock::new(Addresses::default()));
static RAW: LazyLock<Mutex<Raw>> = LazyLock::new(|| Mutex::new(Raw::default()));
static METER: LazyLock<Mutex<Meter>> = LazyLock::new(|| Mutex::new(Meter::default()));

pub fn unix_minute() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| (d.as_secs() / 60) as i64).unwrap_or(0)
}

/// Addresses from DNS answers for catalog domains.
#[derive(Default)]
pub struct Addresses {
    map: HashMap<IpAddr, (&'static str, Instant)>,
}

impl Addresses {
    pub fn note(&mut self, domain: &'static str, ips: &[IpAddr], at: Instant) {
        for ip in ips {
            // The newest answer wins when two catalog domains share an address.
            self.map.insert(canonical(*ip), (domain, at));
        }
        if self.map.len() > MAX_ADDRESSES {
            self.map.retain(|_, (_, t)| at.saturating_duration_since(*t) < ANSWER_MEMORY);
            while self.map.len() > MAX_ADDRESSES {
                let Some(oldest) = self.map.iter().min_by_key(|(_, (_, t))| *t).map(|(ip, _)| *ip) else { break };
                self.map.remove(&oldest);
            }
        }
    }

    pub fn domain(&self, ip: IpAddr, now: Instant) -> Option<&'static str> {
        let (d, t) = self.map.get(&canonical(ip))?;
        (now.saturating_duration_since(*t) < ANSWER_MEMORY).then_some(*d)
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// IPv4-mapped IPv6 (::ffff:a.b.c.d, as DNS-Client reports A records) as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// Addresses in the `QueryResults` of a DNS-Client 3008 event, e.g.
/// "type:  5 chatgpt.com.cdn.cloudflare.net;::ffff:104.18.32.47;2606:4700::6812:202f;".
/// CNAME entries and anything else that is not an address are skipped.
pub fn parse_results(s: &str) -> Vec<IpAddr> {
    s.split(';').filter_map(|t| t.trim().parse::<IpAddr>().ok()).map(canonical).collect()
}

/// A DNS answer for a catalog domain arrived.
pub fn note_answer(domain: &'static str, results: &str) {
    let ips = parse_results(results);
    if ips.is_empty() {
        return;
    }
    if let Ok(mut a) = ADDRESSES.write() {
        a.note(domain, &ips, Instant::now());
    }
}

/// The catalog domain one of the two addresses of a packet belongs to.
/// Which field holds the remote end of a received packet is not documented,
/// so both are tried; a local address is never in a DNS answer for a service.
pub fn domain_of_packet(a: IpAddr, b: IpAddr) -> Option<&'static str> {
    let addresses = ADDRESSES.read().ok()?;
    if addresses.is_empty() {
        return None;
    }
    let now = Instant::now();
    addresses.domain(a, now).or_else(|| addresses.domain(b, now))
}

/// True when no address is known, so the network callback can skip parsing.
pub fn nothing_to_match() -> bool {
    ADDRESSES.read().map(|a| a.is_empty()).unwrap_or(true)
}

/// Bytes per (pid, domain, unix minute) from the ETW callback, until the
/// process watcher attributes them to a browser and user.
#[derive(Default)]
pub struct Raw {
    cells: HashMap<(u32, &'static str, i64), (u64, u64)>,
    pub dropped: u64,
}

impl Raw {
    pub fn add(&mut self, pid: u32, domain: &'static str, minute: i64, size: u64, sent: bool) {
        let len = self.cells.len();
        let cell = match self.cells.get_mut(&(pid, domain, minute)) {
            Some(c) => c,
            None if len >= MAX_RAW => {
                self.dropped += 1;
                return;
            }
            None => self.cells.entry((pid, domain, minute)).or_default(),
        };
        if sent {
            cell.0 += size;
        } else {
            cell.1 += size;
        }
    }
}

pub fn note_packet(pid: u32, domain: &'static str, size: u64, sent: bool) {
    let minute = unix_minute();
    if let Ok(mut r) = RAW.lock() {
        r.add(pid, domain, minute, size, sent);
    }
}

/// Raw cells since the last call: ((pid, domain, minute), (sent, received)).
pub fn take_raw() -> Vec<((u32, &'static str, i64), (u64, u64))> {
    RAW.lock().map(|mut r| r.cells.drain().collect()).unwrap_or_default()
}

#[derive(Default, Debug)]
struct Entry {
    /// Bytes per unix minute in this batch.
    minutes: HashMap<i64, u64>,
    /// The running minute that a batch already counted as active.
    counted: Option<i64>,
    /// Active minutes given back from an undelivered batch.
    extra: u32,
    sent: u64,
    received: u64,
}

/// Traffic per (browser, domain, user) since the last batch.
#[derive(Default, Debug)]
pub struct Meter {
    entries: HashMap<(&'static str, &'static str, Option<String>), Entry>,
}

impl Meter {
    pub fn add(&mut self, browser: &'static str, domain: &'static str, user: Option<String>, minute: i64, sent: u64, received: u64) {
        let key = (browser, domain, user);
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_WEB_USE {
            return;
        }
        let e = self.entries.entry(key).or_default();
        *e.minutes.entry(minute).or_default() += sent + received;
        e.sent += sent;
        e.received += received;
    }

    /// The batch up to now. A minute counts as active when its traffic is over
    /// `WEB_ACTIVE_BYTES`; the running minute stays for the next batch, and is
    /// not counted twice if it already was.
    pub fn take(&mut self, now_minute: i64) -> Vec<WebUse> {
        let mut out = Vec::new();
        for ((browser, domain, user), e) in &mut self.entries {
            let active = e.minutes.iter().filter(|(m, b)| **b > WEB_ACTIVE_BYTES && e.counted != Some(**m)).count() as u32 + e.extra;
            if e.sent + e.received > 0 || active > 0 {
                let service = DOMAINS.iter().find(|(d, _)| d == domain).map_or("", |(_, s)| *s);
                out.push(WebUse {
                    browser: browser.to_string(),
                    domain: domain.to_string(),
                    service: service.into(),
                    user: user.clone(),
                    active_minutes: active,
                    bytes_sent: e.sent,
                    bytes_received: e.received,
                });
            }
            let running = e.minutes.get(&now_minute).copied();
            e.counted = match running {
                Some(b) if b > WEB_ACTIVE_BYTES => Some(now_minute),
                Some(_) => e.counted.filter(|m| *m == now_minute),
                None => None,
            };
            e.minutes = running.map(|b| HashMap::from([(now_minute, b)])).unwrap_or_default();
            e.extra = 0;
            e.sent = 0;
            e.received = 0;
        }
        self.entries.retain(|_, e| !e.minutes.is_empty());
        out.sort_by(|a, b| (&a.browser, &a.domain, &a.user).cmp(&(&b.browser, &b.domain, &b.user)));
        out
    }

    /// Put back a batch that was not sent.
    pub fn give_back(&mut self, list: Vec<WebUse>) {
        for u in list {
            let Some(browser) = proto::BROWSERS.iter().map(|(_, b)| *b).find(|b| *b == u.browser) else { continue };
            let Some(domain) = DOMAINS.iter().map(|(d, _)| *d).find(|d| *d == u.domain) else { continue };
            let key = (browser, domain, u.user);
            if !self.entries.contains_key(&key) && self.entries.len() >= MAX_WEB_USE {
                continue;
            }
            let e = self.entries.entry(key).or_default();
            e.extra += u.active_minutes;
            e.sent += u.bytes_sent;
            e.received += u.bytes_received;
        }
    }
}

pub fn with_meter(f: impl FnOnce(&mut Meter)) {
    if let Ok(mut m) = METER.lock() {
        f(&mut m);
    }
}

pub fn take() -> Vec<WebUse> {
    METER.lock().map(|mut m| m.take(unix_minute())).unwrap_or_default()
}

pub fn give_back(list: Vec<WebUse>) {
    if list.is_empty() {
        return;
    }
    if let Ok(mut m) = METER.lock() {
        m.give_back(list);
    }
}

/// Fields of a kernel TcpIp or UdpIp send/receive event read straight from
/// its payload: PID, size, daddr, saddr (`TcpIp_TypeGroup1`/`UdpIp_TypeGroup1`
/// and their IPv6 forms). The ETW callback checks this against the schema
/// parser on the first events and uses it only if they agree.
pub fn raw_fields(buf: &[u8], ipv6: bool) -> Option<(u32, u32, IpAddr, IpAddr)> {
    let u32_at = |o: usize| buf.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let pid = u32_at(0)?;
    let size = u32_at(4)?;
    let (a, b) = if ipv6 {
        let ip = |o: usize| buf.get(o..o + 16).map(|b| IpAddr::from(<[u8; 16]>::try_from(b).unwrap_or_default()));
        (ip(8)?, ip(24)?)
    } else {
        let ip = |o: usize| buf.get(o..o + 4).map(|b| IpAddr::from([b[0], b[1], b[2], b[3]]));
        (ip(8)?, ip(12)?)
    };
    Some((pid, size, a, b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn dns_results_give_addresses_without_cnames() {
        let r = parse_results("type:  5 chatgpt.com.cdn.cloudflare.net;::ffff:104.18.32.47;::ffff:172.64.155.209;2606:4700:4400::6812:202f;");
        assert_eq!(r, vec![ip("104.18.32.47"), ip("172.64.155.209"), ip("2606:4700:4400::6812:202f")]);
        assert!(parse_results("").is_empty());
        assert!(parse_results("type:  5 x.example.net;").is_empty());
    }

    #[test]
    fn addresses_are_attributed_only_while_the_answer_is_fresh() {
        let t = Instant::now();
        let mut a = Addresses::default();
        a.note("chatgpt.com", &[ip("104.18.32.47")], t);
        assert_eq!(a.domain(ip("104.18.32.47"), t), Some("chatgpt.com"));
        assert_eq!(a.domain(ip("::ffff:104.18.32.47"), t), Some("chatgpt.com"));
        assert_eq!(a.domain(ip("104.18.32.48"), t), None);
        assert_eq!(a.domain(ip("104.18.32.47"), t + ANSWER_MEMORY), None);
        // A newer answer for another catalog domain takes the address over.
        a.note("claude.ai", &[ip("104.18.32.47")], t + Duration::from_secs(1));
        assert_eq!(a.domain(ip("104.18.32.47"), t + Duration::from_secs(2)), Some("claude.ai"));
    }

    #[test]
    fn the_address_map_stays_bounded() {
        let t = Instant::now();
        let mut a = Addresses::default();
        for i in 0..(MAX_ADDRESSES as u32 + 100) {
            a.note("claude.ai", &[IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i))], t + Duration::from_millis(i as u64));
        }
        assert_eq!(a.map.len(), MAX_ADDRESSES);
        // The oldest went first.
        assert_eq!(a.domain(IpAddr::V4(Ipv4Addr::from(0x0a00_0000)), t), None);
    }

    #[test]
    fn active_minutes_need_more_than_keepalives() {
        let mut m = Meter::default();
        let u = Some("FIRMA\\jan".to_string());
        // Ten minutes of a background tab: a few hundred bytes a minute.
        for minute in 0..10 {
            m.add("Chrome", "chatgpt.com", u.clone(), minute, 200, 300);
        }
        // Three minutes of real use.
        for minute in 20..23 {
            m.add("Chrome", "claude.ai", u.clone(), minute, 3_000, 40_000);
        }
        let out = m.take(100);
        assert_eq!(out.len(), 2);
        let gpt = out.iter().find(|w| w.domain == "chatgpt.com").unwrap();
        assert_eq!((gpt.active_minutes, gpt.bytes_sent, gpt.bytes_received), (0, 2_000, 3_000));
        assert_eq!(gpt.service, "ChatGPT");
        let claude = out.iter().find(|w| w.domain == "claude.ai").unwrap();
        assert_eq!((claude.active_minutes, claude.bytes_sent, claude.bytes_received), (3, 9_000, 120_000));
        assert_eq!(claude.user, u);
        assert!(m.take(101).is_empty());
    }

    #[test]
    fn a_minute_split_between_two_batches_counts_once() {
        let mut m = Meter::default();
        m.add("Edge", "claude.ai", None, 5, 10_000, 0);
        let first = m.take(5);
        assert_eq!(first[0].active_minutes, 1);
        m.add("Edge", "claude.ai", None, 5, 10_000, 0);
        let second = m.take(6);
        assert_eq!((second[0].active_minutes, second[0].bytes_sent), (0, 10_000));
        // A running minute below the threshold is completed in the next batch.
        m.add("Edge", "claude.ai", None, 7, 3_000, 0);
        assert_eq!(m.take(7)[0].active_minutes, 0);
        m.add("Edge", "claude.ai", None, 7, 3_000, 0);
        assert_eq!(m.take(8)[0].active_minutes, 1);
    }

    #[test]
    fn users_and_browsers_are_apart_and_a_batch_can_be_given_back() {
        let mut m = Meter::default();
        m.add("Chrome", "claude.ai", Some("A\\a".into()), 1, 10_000, 0);
        m.add("Chrome", "claude.ai", Some("A\\b".into()), 1, 10_000, 0);
        m.add("Firefox", "claude.ai", Some("A\\a".into()), 1, 10_000, 0);
        let out = m.take(50);
        assert_eq!(out.len(), 3);
        m.give_back(out.clone());
        m.add("Chrome", "claude.ai", Some("A\\a".into()), 60, 5_000, 0);
        let again = m.take(100);
        let a = again.iter().find(|w| w.browser == "Chrome" && w.user.as_deref() == Some("A\\a")).unwrap();
        assert_eq!((a.active_minutes, a.bytes_sent), (2, 15_000));
        assert_eq!(again.len(), 3);
        // Unknown names in a spool from another version are ignored.
        m.give_back(vec![WebUse { browser: "Opera".into(), domain: "claude.ai".into(), ..Default::default() }]);
        assert!(m.take(200).is_empty());
    }

    #[test]
    fn the_meter_and_raw_cells_stay_bounded() {
        let mut m = Meter::default();
        for i in 0..(MAX_WEB_USE + 10) {
            m.add("Chrome", "claude.ai", Some(format!("A\\user{i}")), 1, 1, 0);
        }
        assert_eq!(m.take(5).len(), MAX_WEB_USE);
        let mut r = Raw::default();
        for i in 0..(MAX_RAW as u32 + 5) {
            r.add(i, "claude.ai", 1, 10, true);
        }
        r.add(0, "claude.ai", 1, 10, false);
        assert_eq!((r.cells.len(), r.dropped), (MAX_RAW, 5));
        assert_eq!(r.cells[&(0, "claude.ai", 1)], (10, 10));
    }

    #[test]
    fn raw_payload_layout() {
        let mut v4 = Vec::new();
        v4.extend(1234u32.to_le_bytes());
        v4.extend(1460u32.to_le_bytes());
        v4.extend([104, 18, 32, 47]);
        v4.extend([10, 0, 0, 5]);
        v4.extend(443u16.to_be_bytes());
        v4.extend(50000u16.to_be_bytes());
        assert_eq!(raw_fields(&v4, false), Some((1234, 1460, ip("104.18.32.47"), ip("10.0.0.5"))));
        assert_eq!(raw_fields(&v4[..15], false), None);
        let mut v6 = Vec::new();
        v6.extend(7u32.to_le_bytes());
        v6.extend(99u32.to_le_bytes());
        v6.extend(ip_bytes("2606:4700::6812:202f"));
        v6.extend(ip_bytes("fe80::1"));
        assert_eq!(raw_fields(&v6, true), Some((7, 99, ip("2606:4700::6812:202f"), ip("fe80::1"))));
        assert_eq!(raw_fields(&v6[..39], true), None);
    }

    fn ip_bytes(s: &str) -> [u8; 16] {
        s.parse::<Ipv6Addr>().unwrap().octets()
    }

    /// Cost of the work done per packet outside the kernel: the address check
    /// for every packet and the bookkeeping for matching ones. The real cost
    /// of the ETW session itself is measured in the VM (TEST-VM 16).
    #[test]
    fn per_packet_work_is_cheap() {
        let t = Instant::now();
        let mut a = Addresses::default();
        for i in 0..200u32 {
            a.note("claude.ai", &[IpAddr::V4(Ipv4Addr::from(0x6812_0000 + i))], t);
        }
        let mut r = Raw::default();
        let mut payload = Vec::new();
        payload.extend(1234u32.to_le_bytes());
        payload.extend(1460u32.to_le_bytes());
        payload.extend([104, 18, 0, 7]);
        payload.extend([10, 0, 0, 5]);
        let other = [8, 8, 8, 8];
        let n = 200_000u32;
        let started = Instant::now();
        for i in 0..n {
            let mut p = payload.clone();
            if i % 10 != 0 {
                p[8..12].copy_from_slice(&other);
            }
            let (pid, size, d, s) = raw_fields(&p, false).unwrap();
            if let Some(domain) = a.domain(d, t).or_else(|| a.domain(s, t)) {
                r.add(pid, domain, (i / 50_000) as i64, size as u64, i % 2 == 0);
            }
        }
        let per = started.elapsed() / n;
        println!("per packet: {per:?}");
        // Debug build; generous so a busy test machine does not fail it.
        assert!(per < Duration::from_micros(20), "{per:?}");
        assert_eq!(r.cells.len(), 4);
    }
}
