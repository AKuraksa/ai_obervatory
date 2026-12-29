//! Inline SVG for non-negative counts. All coordinates use viewBox units.
use crate::web::esc;
use chrono::{Days, NaiveDate};
use std::fmt::Write as _;

// Fallback colours for SVG outside the dashboard. In the dashboard, CSS
// classes (c1..c6, q0..q4, grid) take the light or dark theme value.
const BLUE: &str = "#257de0";
const COLORS: [&str; 6] = [BLUE, "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17"];

pub enum Orientation {
    Horizontal,
    Vertical,
}

// XML 1.0 disallows some input characters even in escaped text.
fn xml(s: &str) -> String {
    esc(&s.replace(
        |c: char| matches!(c, '\0'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}' | '\u{fffe}' | '\u{ffff}'),
        "�",
    ))
}

fn svg(title: &str, width: usize, height: usize) -> String {
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" role="img" viewBox="0 0 {width} {height}" font-family="system-ui,sans-serif" font-size="13" fill="#344054"><title>{}</title>"##,
        xml(title)
    )
}

fn empty(title: &str) -> String {
    format!(
        r#"{}<text x="280" y="34" text-anchor="middle">Zatím žádná data.</text></svg>"#,
        svg(title, 560, 60)
    )
}

// Keep the full label in a native tooltip when space is limited.
fn label(out: &mut String, x: usize, y: usize, anchor: &str, text: &str, limit: usize) {
    let _ = write!(out, r#"<text x="{x}" y="{y}" text-anchor="{anchor}">"#);
    if text.chars().count() > limit {
        let short: String = text.chars().take(limit - 1).collect();
        let _ = write!(out, "<title>{}</title>{}…", xml(text), xml(&short));
    } else {
        out.push_str(&xml(text));
    }
    out.push_str("</text>");
}

fn scaled(value: u64, max: u64, span: usize) -> usize {
    (value as f64 / max.max(1) as f64 * span as f64).round() as usize
}

// Integer ticks on a common zero-based scale, including the actual maximum.
fn grid(out: &mut String, left: usize, top: usize, width: usize, height: usize, max: u64, horizontal: bool) {
    let max = max.max(1);
    let steps = if horizontal {
        (width / (10 * max.to_string().len())).clamp(1, 4) as u64
    } else {
        4
    }
    .min(max);
    for i in 0..=steps {
        let tick = (max as u128 * i as u128 / steps as u128) as u64;
        let (x, y, dx, dy) = if horizontal {
            let x = left + scaled(tick, max, width);
            label(out, x, top + height + 18, "middle", &tick.to_string(), 20);
            (x, top, 0, height)
        } else {
            let y = top + height - scaled(tick, max, height);
            label(out, left - 10, y + 4, "end", &tick.to_string(), 20);
            (left, y, width, 0)
        };
        let _ = write!(out, r##"<path class="grid" d="M{x} {y}h{dx}v{dy}" stroke="#e3e6ec" fill="none"/>"##);
    }
}

pub fn bar_chart(title: &str, category: &str, unit: &str, data: &[(String, u64)], orientation: Orientation) -> String {
    let Some(max) = data.iter().map(|(_, n)| *n).max() else {
        return empty(title);
    };
    let digits = max.to_string().len();
    let mut out;
    match orientation {
        Orientation::Horizontal => {
            let left = 184;
            let width = 560 + 9 * digits.saturating_sub(4);
            let height = 32 * data.len();
            out = svg(title, width, height + 66);
            label(&mut out, 16, 22, "start", category, 16);
            label(&mut out, width - 16, 22, "end", unit, 35);
            grid(&mut out, left, 36, 320, height, max, true);
            for (i, (name, n)) in data.iter().enumerate() {
                let y = 44 + i * 32;
                let w = scaled(*n, max, 320).max(usize::from(*n > 0));
                label(&mut out, left - 12, y + 13, "end", name, 17);
                let _ = write!(
                    out,
                    r#"<rect class="c1" x="{left}" y="{y}" width="{w}" height="16" rx="4" fill="{BLUE}"/>"#
                );
                label(&mut out, width - 16, y + 13, "end", &n.to_string(), 20);
            }
        }
        Orientation::Vertical => {
            let left = 30 + 9 * digits;
            let slot = (480 / data.len()).max(108).max(10 * digits);
            let width = slot * data.len();
            out = svg(title, left + width + 16, 298);
            label(&mut out, 16, 22, "start", unit, 45);
            grid(&mut out, left, 52, width, 180, max, false);
            for (i, (name, n)) in data.iter().enumerate() {
                let x = left + slot * i + slot / 2;
                let h = scaled(*n, max, 180).max(usize::from(*n > 0));
                let y = 232 - h;
                let _ = write!(
                    out,
                    r#"<rect class="c1" x="{}" y="{y}" width="48" height="{h}" rx="4" fill="{BLUE}"/>"#,
                    x - 24
                );
                label(&mut out, x, y - 8, "middle", &n.to_string(), 20);
                label(&mut out, x, 254, "middle", name, slot / 10);
            }
            label(&mut out, left + width / 2, 282, "middle", category, 44);
        }
    }
    out.push_str("</svg>");
    out
}

pub fn adoption(c: &rusqlite::Connection, now: i64, tool: &str, ou: &str) -> String {
    let title = "Vývoj adopce AI za 90 dní";
    let Ok(data) = crate::history::trend(c, now, tool, ou) else {
        return crate::web::empty("Trend se nepodařilo načíst.");
    };
    if data.stations.is_empty() {
        return format!("<h2>{title}</h2><p>Čekáme na první denní souhrn.</p>");
    }
    let note = if data.estimated {
        " Část historie je odhad z dochovaného inventáře a doby běhu podle dnešní OU."
    } else { "" };
    if data.stations.len() == 1 {
        return format!("<h2>{title}</h2><p>{} · Stanice {} · Uživatelé {}. Graf se zobrazí po druhém denním souhrnu.{note}</p>",
            data.first.format("%d.%m.%Y"), data.stations[0], data.users[0]);
    }
    let chart = time_series(title, "Počet stanic a uživatelů", data.first,
        &[("Stanice", &data.stations), ("Uživatelé", &data.users)]);
    format!(r#"<h2>{title}</h2><div class="chart">{chart}</div><p class="muted">Denní souhrny za dostupné dny. Graf zohledňuje nástroj a OU stanice.{note}</p>"#)
}

/// Each series starts on the same day and supplies one count per calendar day.
/// A missing tail is left blank. Never infer zero counts from absent data.
pub fn time_series(title: &str, unit: &str, first: NaiveDate, series: &[(&str, &[u64])]) -> String {
    let len = series.iter().map(|(_, v)| v.len()).max().unwrap_or(0);
    let Some(max) = series.iter().flat_map(|(_, v)| v.iter()).copied().max() else {
        return empty(title);
    };
    if first.checked_add_days(Days::new((len - 1) as u64)).is_none() {
        return empty(title);
    }
    let left = 42 + 9 * max.to_string().len();
    let width = 512;
    let x = |i| {
        if len == 1 {
            left + width / 2
        } else {
            left + i * width / (len - 1)
        }
    };
    let y = |n| 228 - scaled(n, max, 180);
    let count = series.iter().filter(|(_, v)| !v.is_empty()).count();
    let mut out = svg(title, left + width + 52, 302 + count * 24);
    label(&mut out, 16, 22, "start", unit, 42);
    grid(&mut out, left, 48, width, 180, max, false);

    // Label both ends of a long range, without crowding the intermediate dates.
    let stride = (len - 1).div_ceil(5).max(1);
    let ticks = 1 + (len - 1) / stride;
    for i in 0..ticks {
        let day = i * (len - 1) / (ticks - 1).max(1);
        let date = first + Days::new(day as u64);
        label(
            &mut out,
            x(day),
            252,
            "middle",
            &date.format("%d.%m.%Y").to_string(),
            12,
        );
    }
    label(&mut out, left + width / 2, 275, "middle", "Den", 12);
    for (index, (name, values)) in series.iter().filter(|(_, v)| !v.is_empty()).enumerate() {
        let color = COLORS[index % COLORS.len()];
        let class = index % COLORS.len() + 1;
        let line = 300 + index * 24;
        let _ = write!(out, r#"<circle class="c{class}" cx="22" cy="{line}" r="5" fill="{color}"/>"#);
        label(&mut out, 36, line + 4, "start", name, 32);
        let end = first + Days::new((values.len() - 1) as u64);
        label(
            &mut out,
            left + width + 32,
            line + 4,
            "end",
            &format!("{} · {}", end.format("%d.%m.%Y"), values[values.len() - 1]),
            36,
        );
        if values.len() > 1 {
            let _ = write!(
                out,
                r#"<polyline class="c{class}" stroke="{color}" stroke-width="2.5" stroke-linejoin="round" fill="none" points=""#
            );
            for (i, &n) in values.iter().enumerate() {
                let _ = write!(out, "{},{} ", x(i), y(n));
            }
            out.push_str("\"/>");
        }
        for (i, &n) in values.iter().enumerate() {
            let date = first + Days::new(i as u64);
            let tip = xml(&format!("{name} · {} · {n}", date.format("%d.%m.%Y")));
            let _ = write!(
                out,
                r#"<circle class="c{class}" cx="{}" cy="{}" r="4" fill="{color}"><title>{tip}</title></circle>"#,
                x(i),
                y(n)
            );
            if count == 1 && len <= 6 {
                label(&mut out, x(i), y(n) - 9, "middle", &n.to_string(), 20);
            }
        }
    }
    out.push_str("</svg>");
    out
}

/// Row values follow the supplied column order. Missing cells are distinct from zero.
pub fn heatmap(title: &str, row_axis: &str, column_axis: &str, columns: &[&str], rows: &[(&str, &[u64])]) -> String {
    let Some(max) = rows
        .iter()
        .flat_map(|(_, v)| v.iter().take(columns.len()))
        .copied()
        .max()
    else {
        return empty(title);
    };
    // Sequential blue, light to dark (dark theme: CSS classes q0..q4).
    let colors = ["#eef1f5", "#cce3fd", "#84b9f3", "#2370cd", "#0e3d7e"];
    let left = 174;
    let slot = 116.max(16 + 9 * max.to_string().len());
    let width = slot * columns.len();
    let mut out = svg(title, left + width + 14, 78 + rows.len() * 38);
    label(&mut out, left + width / 2, 23, "middle", column_axis, width / 10);
    label(&mut out, left - 12, 51, "end", row_axis, 16);
    for (j, name) in columns.iter().enumerate() {
        label(&mut out, left + j * slot + slot / 2, 51, "middle", name, slot / 10);
    }
    for (i, (name, values)) in rows.iter().enumerate() {
        let y = 64 + i * 38;
        label(&mut out, left - 12, y + 22, "end", name, 16);
        for (j, column) in columns.iter().enumerate() {
            let x = left + j * slot;
            let Some(&n) = values.get(j) else {
                label(&mut out, x + slot / 2, y + 22, "middle", "–", 1);
                continue;
            };
            let level = (n as u128 * 4).div_ceil(max.max(1) as u128) as usize;
            let (ink, ink_class) = if level >= 3 { ("#ffffff", "qs") } else { ("#0e2a52", "qi") };
            let tip = xml(&format!("{name} · {column} · {n}"));
            let _ = write!(
                out,
                r#"<g><title>{tip}</title><rect class="q{level}" x="{x}" y="{y}" width="{}" height="34" rx="4" fill="{}"/><text class="{ink_class}" x="{}" y="{}" text-anchor="middle" fill="{ink}">{n}</text></g>"#,
                slot - 4,
                colors[level],
                x + slot / 2 - 2,
                y + 22
            );
        }
    }
    out.push_str("</svg>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use Orientation::*;

    fn day() -> NaiveDate {
        NaiveDate::from_ymd_opt(2024, 2, 28).unwrap()
    }

    fn check_svg(s: &str) {
        assert!(s.starts_with(r#"<svg xmlns="http://www.w3.org/2000/svg" role="img" viewBox="0 0 "#));
        assert!(s.ends_with("</svg>"));
        assert!(!s.contains("NaN") && !s.contains("inf"));
        let mut stack = Vec::new();
        for part in s.split('<').skip(1) {
            let (tag, _) = part.split_once('>').unwrap();
            if let Some(close) = tag.strip_prefix('/') {
                assert_eq!(stack.pop(), Some(close));
            } else {
                let name = tag.split_whitespace().next().unwrap();
                assert!(matches!(
                    name,
                    "svg" | "title" | "text" | "rect" | "g" | "circle" | "polyline" | "path"
                ));
                if !tag.ends_with('/') {
                    stack.push(name);
                }
            }
        }
        assert!(stack.is_empty());
    }

    #[test]
    fn empty_inputs_use_a_readable_placeholder() {
        for s in [
            bar_chart("A", "X", "Y", &[], Horizontal),
            bar_chart("B", "X", "Y", &[], Vertical),
            time_series("C", "Y", day(), &[]),
            time_series("D", "Y", day(), &[("x", &[])]),
            heatmap("E", "X", "Y", &[], &[("x", &[1])]),
            heatmap("F", "X", "Y", &["c"], &[]),
        ] {
            check_svg(&s);
            assert!(s.contains("Zatím žádná data."));
            assert!(!s.contains("<rect"));
        }
    }

    #[test]
    fn escapes_titles_axes_labels_and_tooltips() {
        let bad = "<&>\"'\0";
        let safe = "&lt;&amp;&gt;&quot;&#39;�";
        for s in [
            bar_chart(bad, bad, bad, &[(bad.into(), 3)], Horizontal),
            bar_chart(bad, bad, bad, &[(bad.into(), 3)], Vertical),
            time_series(bad, bad, day(), &[(bad, &[3])]),
            heatmap(bad, bad, bad, &[bad], &[(bad, &[3])]),
        ] {
            check_svg(&s);
            assert!(s.matches(safe).count() >= 4);
            assert!(!s.contains('\0'));
        }
    }

    #[test]
    fn bars_scale_on_the_requested_axis() {
        let data = [("A".into(), 8), ("B".into(), 4)];
        for (orientation, full, half) in [
            (Horizontal, "width=\"320\"", "width=\"160\""),
            (Vertical, "height=\"180\"", "height=\"90\""),
        ] {
            let s = bar_chart("Graf", "Nástroj", "Stanice", &data, orientation);
            check_svg(&s);
            assert_eq!(s.matches("<rect ").count(), 2);
            assert!(s.contains(full) && s.contains(half));
            for text in ["Nástroj", "Stanice", "A", "B", "8", "4"] {
                assert!(s.contains(&format!(">{text}</text>")));
            }
        }
    }

    #[test]
    fn single_zero_is_data() {
        for s in [
            bar_chart("A", "X", "Y", &[("Z".into(), 0)], Horizontal),
            bar_chart("B", "X", "Y", &[("Z".into(), 0)], Vertical),
            time_series("C", "Y", day(), &[("Z", &[0])]),
            heatmap("D", "X", "Y", &["c"], &[("Z", &[0])]),
        ] {
            check_svg(&s);
            assert!(s.contains(">Z</text>") && s.contains(">0</text>"));
            assert!(!s.contains("<polyline"));
        }
    }

    #[test]
    fn multiple_series_share_calendar_days_without_padding() {
        let s = time_series(
            "Graf",
            "Stanice",
            day(),
            &[("První", &[2, 3, 7]), ("Druhá", &[1, 2]), ("Třetí", &[])],
        );
        check_svg(&s);
        assert_eq!(s.matches("<polyline ").count(), 2);
        assert_eq!(s.matches("<circle ").count(), 7); // Five samples and two legend marks.
        assert!(s.contains("První · 29.02.2024 · 3"));
        assert!(s.contains("01.03.2024 · 7"));
        assert!(s.contains("Druhá · 29.02.2024 · 2"));
        assert!(!s.contains("Druhá · 01.03.2024"));
        assert!(!s.contains("Třetí"));
    }

    #[test]
    fn heatmap_maps_rows_to_columns_and_distinguishes_missing_cells() {
        let s = heatmap(
            "Graf",
            "OU",
            "Nástroj",
            &["A", "B"],
            &[("Obchod", &[0, 8]), ("Vývoj", &[2])],
        );
        check_svg(&s);
        assert_eq!(s.matches("<rect ").count(), 3);
        assert!(s.contains("Obchod · A · 0") && s.contains("Obchod · B · 8"));
        assert!(s.contains("Vývoj · A · 2") && s.contains(">–</text>"));
        assert!(s.contains("#eef1f5") && s.contains("#0e3d7e"));
        assert!(s.contains(r#"class="q0""#) && s.contains(r#"class="q4""#));
    }

    #[test]
    fn adoption_waits_for_two_daily_totals_before_drawing_a_trend() {
        let mut c = crate::db::open(":memory:").unwrap();
        let t = 1_800_000_000;
        crate::history::refresh(&mut c, t, 180).unwrap();
        assert!(crate::history::trend(&c, t, "", "").unwrap().users.is_empty());
        assert!(adoption(&c, t, "", "").contains("první denní souhrn"));
        let report = proto::Report { hostname: "LAB01".into(), ..Default::default() };
        crate::db::ingest(&mut c, &report, "127.0.0.1", t).unwrap();
        crate::history::refresh(&mut c, t, 180).unwrap();
        let one = adoption(&c, t, "", "");
        assert!(one.contains("po druhém denním souhrnu") && !one.contains("<svg"));
        crate::history::refresh(&mut c, t + 86400, 180).unwrap();
        assert!(adoption(&c, t + 86400, "", "").contains("<polyline"));
    }

    #[test]
    fn overview_counts_distinct_hosts_and_retains_tool_links() {
        let db = crate::db::open(":memory:").unwrap();
        let view = crate::filters::View::new(&db, &Default::default(), "/", 1_800_000_000);
        assert!(crate::web::overview(&db, &view).contains("Nainstalujte agenta"));
        db.execute_batch(
            "INSERT INTO installs (hostname,tool,name,category,user,first_seen) VALUES
            ('PC1','a','A & B','cli','test1',1),('PC1','a','A & B','cli','test2',1),
            ('PC2','a','A & B','cli','test1',1),('PC1','b','Other','cli','test1',1),
            ('PC2','m','Excluded','model','test1',1)",
        )
        .unwrap();
        let html = crate::web::overview(&db, &view);
        let chart = html.split_once(r#"<div class="chart">"#).unwrap().1;
        let s = &chart[..chart.find("</svg>").unwrap() + 6];
        check_svg(s);
        assert_eq!(s.matches("<rect ").count(), 2);
        assert!(s.contains("<title>Nejrozšířenější nástroje</title>"));
        assert!(s.contains("Počet stanic") && !s.contains("Excluded"));
        let (_, bars) = s.split_once("A &amp; B").unwrap();
        let (first, second) = bars.split_once("Other").unwrap();
        assert!(first.contains(">2</text>") && second.contains(">1</text>"));
        assert!(html.contains(r#"href="/tool/a">A &amp; B</a>"#));
    }
}
