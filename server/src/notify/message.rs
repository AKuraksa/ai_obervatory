//! The same message drives the plain text, cards and machine-readable JSON.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{Channel, Config, Destination, Detail};
use crate::web::esc;

#[derive(Serialize, Deserialize)]
pub(super) struct Counts {
    pub info: usize, pub low: usize, pub medium: usize, pub high: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub(super) enum Message {
    Findings {
        at: i64, total: usize, counts: Counts,
        #[serde(skip_serializing_if = "Option::is_none")]
        hostname: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        users: Option<Vec<String>>,
    },
    Digest {
        from: i64, at: i64, opened: i64, resolved: i64, short_lived: i64,
        stale_hosts: usize, missing_hosts: usize,
    },
    Test { at: i64, text: String },
}

fn markdown_name(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if "\\*[]_\x60<>".contains(ch) { out.push('\\'); }
        out.push(ch);
    }
    out
}

impl Message {
    pub(super) fn render(mut self, config: &Config, dest: &Destination) -> Vec<Value> {
        // A restart may have lowered the permitted detail since the event was queued.
        let mut url = config.dashboard.clone();
        if let Self::Findings { hostname, users, .. } = &mut self {
            if config.detail != Detail::Users { *users = None; }
            if config.detail == Detail::Counts { *hostname = None; }
            if let Some(host) = hostname {
                url.push_str(&format!("/host/{}", crate::web::enc(host)));
            } else {
                url.push_str("/findings");
            }
        }
        let channel = dest.channel;
        if channel == Channel::Json {
            let mut value = json!(self);
            value["url"] = json!(url);
            return vec![value];
        }
        let (title, text, names) = match self {
            Self::Findings { total, counts, hostname, users, .. } => {
                let Counts { high, medium, low, info } = counts;
                let station = hostname.map(|h| format!("Stanice {h} · ")).unwrap_or_default();
                ("Nové a znovu otevřené nálezy",
                    format!("{station}Celkem {total}\n\nVysoká {high} · střední {medium} · nízká {low} · info {info}"),
                    users.unwrap_or_default())
            }
            Self::Digest { opened, resolved, short_lived, stale_hosts, missing_hosts, .. } =>
                ("Denní souhrn AI Observatory",
                 format!("Nové a znovu otevřené {opened} · vyřešené {resolved} · z toho krátkodobé {short_lived}\n\nStanice bez hlášení déle než 24 h · {stale_hosts}\n\nZ AD dosud bez hlášení · {missing_hosts}"),
                 Vec::new()),
            Self::Test { text, .. } => ("AI Observatory", text, Vec::new()),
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
        // Split only between names. Each part keeps complete markup, title, totals and link.
        let mut parts = Vec::new();
        let base_len = heading.encode_utf16().count() + text.encode_utf16().count() +
            link.encode_utf16().count() + 4;
        let mut body = text.clone();
        let mut used = base_len;
        for name in names {
            let name = match channel {
                Channel::Telegram | Channel::Slack => esc(&name),
                _ => markdown_name(&name),
            };
            let size = name.encode_utf16().count();
            if used + size + 2 > limit && used > base_len {
                parts.push(body);
                body = text.clone();
                used = base_len;
            }
            let prefix = if used == base_len { "\n\nUživatelé " } else { ", " };
            body.push_str(prefix);
            body.push_str(&name);
            used += prefix.encode_utf16().count() + size;
        }
        parts.push(body);
        parts.into_iter().map(|body| {
            let content = format!("{heading}\n\n{body}\n\n{link}");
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
