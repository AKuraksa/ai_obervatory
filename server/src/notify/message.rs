//! The same message drives the plain text, cards and machine-readable JSON.
use std::collections::{BTreeMap, BTreeSet};
use proto::Severity;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{Alert, Channel, Config, Destination, Detail};
use crate::web::esc;

#[derive(Serialize, Deserialize)]
pub(super) struct Risk {
    code: String,
    title: String,
    severity: Severity,
    stations: usize,
}

#[derive(Default)]
pub(super) struct Risks(BTreeMap<String,(Severity,BTreeSet<String>)>);

impl Risks {
    pub fn add(&mut self, code: String, severity: Severity, host: String) {
        let code: String = code.chars().filter(|c| !c.is_control()).take(128).collect();
        let (level,hosts) = self.0.entry(code).or_default();
        *level = (*level).max(severity);
        hosts.insert(host);
    }

    pub fn sorted(self) -> Vec<Risk> {
        let mut risks: Vec<_> = self.0.into_iter().map(|(code,(severity,hosts))| {
            let fallback = if code.is_empty() { "Neznámý nález" } else { &code };
            let title = match code.as_str() {
                super::STOPPED => "Agent zastaven bez vypnutí počítače",
                super::OFFLINE => "Stanice dlouhodobě nedostupná",
                crate::web_usage::UPLOAD => "Velké odeslání do webové AI za den",
                _ => proto::advice::finding(&code).map(|a| a.title).unwrap_or(fallback),
            }.to_owned();
            Risk { code, title, severity, stations: hosts.len() }
        }).collect();
        risks.sort_by_key(|r| std::cmp::Reverse((r.stations,r.severity)));
        risks
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct Counts {
    pub info: usize, pub low: usize, pub medium: usize, pub high: usize,
}

#[derive(Serialize, Deserialize)]
pub(super) struct CommandSummary {
    pub score: i64,
    pub label: String,
    pub count: i64,
    pub last_seen: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub(super) enum Message {
    Findings {
        at: i64, total: usize, counts: Counts,
        #[serde(default = "one")]
        station_count: usize,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        hosts: Vec<String>,
        #[serde(default, skip_serializing_if = "is_zero")]
        remaining_hosts: usize,
        #[serde(default)]
        risks: Vec<Risk>,
        #[serde(skip_serializing_if = "Option::is_none")]
        hostname: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        users: Option<Vec<String>>,
    },
    Command {
        at: i64, score: i64, label: String, count: i64,
        #[serde(skip_serializing_if = "Option::is_none")]
        hostname: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        user: Option<String>,
    },
    Digest {
        #[serde(default)]
        critical: i64,
        #[serde(default)]
        high: i64,
        #[serde(default)]
        top_commands: Vec<CommandSummary>,
        from: i64, at: i64, opened: i64, resolved: i64, short_lived: i64,
        stale_hosts: usize, missing_hosts: usize,
        #[serde(default)]
        risks: Vec<Risk>,
    },
    #[serde(rename = "station_key")]
    StationKey {
        at: i64,
        #[serde(default = "one")]
        count: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        hostname: Option<String>,
        text: String,
    },
    Test { at: i64, text: String },
}

fn one() -> usize { 1 }
fn is_zero(n: &usize) -> bool { *n == 0 }

fn markdown_name(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if "\\*[]_\x60<>".contains(ch) { out.push('\\'); }
        out.push(ch);
    }
    out
}

impl Message {
    pub(super) fn batch(at: i64, events: Vec<(String,String)>) -> serde_json::Result<Self> {
        let mut stations = BTreeSet::new();
        let mut visible = BTreeMap::<String,BTreeSet<String>>::new();
        let mut totals = [0;4];
        let mut risks = Risks::default();
        let mut violation = false;
        for (host,payload) in events {
            let event: Alert = serde_json::from_str(&payload)?;
            violation |= event.policy_violation;
            for (count,n) in totals.iter_mut().zip(event.counts) { *count += n; }
            for (code,level) in event.risks { risks.add(code,level,host.clone()); }
            if event.include_host { visible.entry(host.clone()).or_default().extend(event.users); }
            stations.insert(host);
        }
        let station_count = stations.len();
        let mut hosts = Vec::new();
        let mut names = BTreeSet::new();
        let mut visible: Vec<_> = visible.into_iter().collect();
        visible.sort_by(|a,b| crate::db::host_order(&a.0,&b.0));
        for (host,users) in visible.into_iter().take(10) {
            hosts.push(host);
            names.extend(users);
        }
        let remaining_hosts = if hosts.is_empty() { 0 } else { station_count-hosts.len() };
        let hostname = if station_count == 1 { hosts.pop() } else { None };
        let [info,low,medium,high] = totals;
        let mut risks = risks.sorted();
        if violation {
            for risk in risks.iter_mut().filter(|r| r.code == crate::admin::CODE) {
                risk.title = crate::admin::VIOLATION.into();
            }
        }
        Ok(Self::Findings {
            at, total: totals.iter().sum(), counts: Counts { info,low,medium,high },
            station_count, hosts, remaining_hosts, hostname, risks,
            users: (!names.is_empty()).then(|| names.into_iter().collect()),
        })
    }

    pub(super) fn render(mut self, config: &Config, dest: &Destination) -> Vec<Value> {
        // A restart may have lowered the permitted detail since the event was queued.
        let mut url = config.dashboard.clone();
        let availability = matches!(&self, Self::Findings { risks, .. }
            if risks.iter().any(|r| matches!(r.code.as_str(), super::STOPPED | super::OFFLINE)));
        let uploads = matches!(&self, Self::Findings { risks, .. }
            if !risks.is_empty() && risks.iter().all(|r| r.code == crate::web_usage::UPLOAD));
        if let Self::Findings { hostname, users, hosts, remaining_hosts, .. } = &mut self {
            if config.detail != Detail::Users { *users = None; }
            if config.detail == Detail::Counts {
                *hostname = None;
                hosts.clear();
                *remaining_hosts = 0;
            }
            if let Some(host) = hostname {
                url.push_str(&format!("/host/{}", crate::web::enc(host)));
            } else if uploads {
                url.push_str("/web");
            } else if availability {
                url.push_str("/hosts");
            } else {
                url.push_str("/findings");
            }
        }
        if let Self::Command { hostname, user, score, .. } = &mut self {
            if config.detail != Detail::Users { *user = None; }
            if config.detail == Detail::Counts { *hostname = None; }
            let (band, _) = crate::score::band(*score);
            url.push_str(&format!("/activity?band={band}&sort=score&dir=desc"));
            if let Some(host) = hostname {
                url.push_str(&format!("&q={}", crate::web::enc(host)));
            }
        }
        if let Self::StationKey { hostname, .. } = &mut self {
            if config.detail == Detail::Counts { *hostname = None; }
            if let Some(host) = hostname {
                url.push_str(&format!("/host/{}",crate::web::enc(host)));
            } else {
                url.push_str("/hosts");
            }
        }
        let channel = dest.channel;
        if channel == Channel::Json {
            let mut value = json!(self);
            value["url"] = json!(url);
            return vec![value];
        }
        let (title, text, risks, names) = match self {
            Self::Findings { total, counts, hostname, users, risks, station_count, hosts, remaining_hosts, .. } => {
                let Counts { high, medium, low, info } = counts;
                let station = match hostname {
                    Some(host) => format!("Stanice {host}"),
                    None => format!("Počet stanic {station_count}"),
                };
                let mut text = format!("{station} · Celkem {total}\n\nVysoká {high} · střední {medium} · nízká {low} · info {info}");
                if !hosts.is_empty() {
                    text.push_str(&format!("\n\nStanice {}", hosts.join(", ")));
                    if remaining_hosts > 0 { text.push_str(&format!(" a dalších {remaining_hosts}")); }
                }
                let title = if availability {
                    "Upozornění AI Observatory"
                } else { "Nové a znovu otevřené nálezy" };
                (title,text,risks,users.unwrap_or_default())
            }
            Self::Command { hostname, user, score, label, count, .. } => {
                let mut text = format!("Skóre {score}/10 · {label} · ×{count}");
                if let Some(host) = hostname { text.push_str(&format!("\n\nStanice {host}")); }
                ("Rizikový příkaz AI agenta", text, Vec::new(), user.into_iter().collect())
            }
            Self::Digest { opened, resolved, short_lived, stale_hosts, missing_hosts, risks, critical, high, top_commands, .. } => {
                let mut text = format!("Nové a znovu otevřené {opened} · vyřešené {resolved} · z toho krátkodobé {short_lived}\n\nStanice bez hlášení déle než 24 h · {stale_hosts}\n\nZ AD dosud bez hlášení · {missing_hosts}\n\nPříkazy · kritické {critical} · vysoké {high}");
                for cmd in top_commands {
                    text.push_str(&format!("\n{}/10 · {} · ×{} · {}", cmd.score, cmd.label, cmd.count, crate::web::ts(cmd.last_seen)));
                }
                ("Denní souhrn AI Observatory", text, risks, Vec::new())
            }
            Self::StationKey { hostname, text, .. } => {
                let body = match hostname { Some(h) => format!("{h} · {text}"), None => text };
                ("Hlášení odmítnuto", body, Vec::new(), Vec::new())
            }
            Self::Test { text, .. } => ("AI Observatory", text, Vec::new(), Vec::new()),
        };
        let limit = match channel {
            Channel::Telegram => 4095,
            Channel::Discord => 2000,
            Channel::Teams => 6000,
            _ => 39000,
        };
        let link = match channel {
            Channel::Telegram => format!("<a href=\"{}\">Otevřít nástěnku</a>", esc(&url)),
            Channel::Slack => format!("<{}|Otevřít nástěnku>", esc(&url)),
            Channel::Discord => format!("Otevřít nástěnku · <{url}>"),
            _ => String::new(),
        };
        let heading = match channel {
            Channel::Telegram => format!("<b>{title}</b>"),
            _ => title.to_owned(),
        };
        // Split at complete items, never inside escaped markup. Repeat the most
        // widespread risk on continuation pages so they remain meaningful alone.
        let escape = |name: &str| match channel {
            Channel::Telegram | Channel::Slack => esc(name),
            _ => markdown_name(name),
        };
        let mut labels = risks.into_iter().map(|risk| {
            let severity = ["Info","Nízká","Střední","Vysoká"][risk.severity.rank() as usize];
            format!("\n{severity} · {} · stanic {}",escape(&risk.title),risk.stations)
        });
        let mut base = text;
        let first = labels.next().unwrap_or_default();
        if !first.is_empty() { base.push('\n'); base.push_str(&first); }
        let header_len = heading.encode_utf16().count() + base.encode_utf16().count() + 4;
        let link_len = link.encode_utf16().count();
        let mut separate_link = header_len + link_len > limit;
        let mut base_len = header_len + if separate_link { 0 } else { link_len };
        let mut parts = Vec::new();
        let mut body = base.clone();
        let mut used = base_len;
        let mut listing_users = false;
        let items = labels.map(|s| (false,s)).chain(names.iter().map(|s| (true,escape(s))));
        for (user, item) in items {
            let size = item.encode_utf16().count();
            let needed = size + if user { 12 } else { 0 };
            // A long dashboard URL may not fit beside ten long hostnames.
            if !separate_link && base_len + needed > limit {
                separate_link = true;
                used -= link_len;
                base_len -= link_len;
            }
            if used + needed > limit && used > base_len {
                parts.push(body);
                body = base.clone();
                used = base_len;
                listing_users = false;
            }
            if user {
                let prefix = if listing_users { ", " } else { "\n\nUživatelé " };
                body.push_str(prefix);
                used += prefix.encode_utf16().count();
                listing_users = true;
            }
            body.push_str(&item);
            used += size;
        }
        parts.push(body);
        let last = parts.len();
        if separate_link { parts.push(first); }
        parts.into_iter().enumerate().map(|(i,body)| {
            let content = if separate_link && i != last {
                format!("{heading}\n\n{body}")
            } else {
                format!("{heading}\n\n{body}\n\n{link}")
            };
            match channel {
                Channel::Telegram => json!({"chat_id":dest.chat,"parse_mode":"HTML","text":content}),
                Channel::Slack => json!({"text":content}),
                Channel::Discord => json!({"content":content,"allowed_mentions":{"parse":[]}}),
                Channel::Teams => json!({"type":"message","attachments":[{
                    "contentType":"application/vnd.microsoft.card.adaptive","contentUrl":null,
                    "content":{"type":"AdaptiveCard","version":"1.4",
                        "$schema":"http://adaptivecards.io/schemas/adaptive-card.json",
                        "body":[
                            {"type":"TextBlock","text":title,"weight":"Bolder","wrap":true},
                            {"type":"TextBlock","text":body,"wrap":true}
                        ],
                        "actions":[{"type":"Action.OpenUrl","title":"Otevřít nástěnku","url":url}]
                    }
                }]}),
                Channel::Json => unreachable!(),
            }
        }).collect()
    }
}
