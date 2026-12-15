use crate::{Result, Settings, connect};
use std::fmt::Write;
const SERVICES: [&str; 5] = [
    "ChatGPT",
    "Claude",
    "Gemini",
    "Microsoft Copilot",
    "Perplexity",
];
const METRICS: [&str; 3] = ["Návštěvy", "Odhadované interakce", "Práce se soubory"];
const COLORS: [&str; 5] = ["#315eec", "#ee8b50", "#14ac95", "#9470e8", "#efbe44"];
const NOTES: [&str; 3] = [
    "Zobrazení stránky služby",
    "Kliknutí na odeslání",
    "Výběry souborů",
];
type Counts = [i64; 3];

#[derive(Default)]
struct Day {
    label: String,
    totals: Counts,
}
pub struct Filter {
    days: usize,
    service: usize,
}
impl Filter {
    pub fn parse(query: &str) -> Option<Self> {
        let mut f = Self {
            days: 7,
            service: 0,
        };
        for part in query.split('&').filter(|s| !s.is_empty()) {
            let (key, value) = part.split_once('=')?;
            match key {
                "days" => f.days = value.parse().ok()?,
                "service" => f.service = value.parse().ok()?,
                _ => return None,
            }
        }
        (matches!(f.days, 7 | 21) && f.service <= SERVICES.len()).then_some(f)
    }
}

pub fn icon(name: &str) -> String {
    let path = match name {
        "visit" => r#"<path d="M2 12Q12 -3 22 12Q12 27 2 12Z"/><circle cx="12" cy="12" r="3"/>"#,
        "message" => r#"<path d="M5 18l-2 3V6q0-3 3-3h12q3 0 3 3v9q0 3-3 3zM8 9h8m-8 4h5"/>"#,
        "file" => r#"<path d="M5 21V3h9l5 5v13zM14 3v6h5M9 13h6m-6 4h4"/>"#,
        "logout" => r#"<path d="M10 4H4v16h6m-1-8h12m-5-5 5 5-5 5"/>"#,
        "calendar" => {
            r#"<rect x="3" y="5" width="18" height="16" rx="3"/><path d="M7 3v4m10-4v4M3 10h18"/>"#
        }
        "shield" => r#"<path d="M12 2 3 6v5q0 7 9 11 9-4 9-11V6zM8 12l3 3 5-6"/>"#,
        "db" => {
            r#"<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 4 16 4 16 0V5M4 12c0 4 16 4 16 0"/>"#
        }
        _ => r#"<path d="M4 17 10 11 14 15 21 6M15 6h6v6"/>"#,
    };
    format!(r#"<svg class="icon" aria-hidden="true" viewBox="0 0 24 24">{path}</svg>"#)
}
fn page(content: &str, status: Option<bool>) -> String {
    layout(content, status, false)
}
pub fn layout(content: &str, status: Option<bool>, devices: bool) -> String {
    return shell(content, status, devices, false);
}
fn shell(content: &str, status: Option<bool>, devices: bool, windows: bool) -> String {
    let nav = if status.is_none() {
        String::new()
    } else {
        let current = |active| if active { "aria-current=page" } else { "" };
        format!(
            r#"<nav aria-label="Hlavní navigace"><a href="/" {}>Přehled</a><a href="/windows" {}>Aplikace Windows</a><a href="/devices" {}>Zařízení</a></nav>"#,
            current(!devices && !windows),
            current(windows),
            current(devices)
        )
    };
    let mut right = String::new();
    if let Some(ok) = status {
        let (class, text) = if ok {
            ("ok", "PostgreSQL připojeno")
        } else {
            ("error", "PostgreSQL nedostupné")
        };
        right = format!(
            r#"<span class="status {class}">{text}</span><form action="/logout" method="post"><button class="exit">{} Odhlásit se</button></form>"#,
            icon("logout")
        );
    }
    format!(
        r##"<!doctype html><html lang="cs"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AI Observatory · M04</title><link rel="stylesheet" href="/style.css"><script defer src="/app.js"></script></head>
<body><header><div class="wrap"><a class="brand" href="/"><svg viewBox="0 0 40 40" aria-hidden="true"><rect width="40" height="40" rx="12" fill="#315eec"/><g transform="rotate(-36 20 20)" fill="none" stroke="white" stroke-width="1.8"><ellipse cx="20" cy="20" rx="17" ry="7"/><circle cx="20" cy="20" r="11"/></g><circle cx="20" cy="20" r="3.6" fill="white"/><circle cx="29" cy="10" r="3" fill="#72ecd2"/></svg>AI Observatory</a><span class="badge">M04</span>{nav}{right}</div></header><main class="wrap">{content}</main></body></html>"##
    )
}
pub fn login(error: &str) -> String {
    page(
        &format!(
            r#"<section class="panel login"><div class="symbol">{}</div><h1>Přihlášení správce</h1><p>Správa zařízení a uzavřených statistik</p><form method="post" action="/login"><label for="password">Heslo správce</label><input autofocus type="password" id="password" name="password" autocomplete="current-password" required><p class="error" role="alert">{error}</p><button class="primary">Přihlásit se</button></form><p>Použijte heslo nastavené na serveru Debian.</p></section>"#,
            icon("shield")
        ),
        None,
    )
}
pub fn offline() -> String {
    page(
        &format!(
            r#"<section class="panel login">{}<h1>Data nejsou dostupná</h1><p>Načtení z PostgreSQL selhalo. Zkontrolujte běh místní databáze a obnovte stránku.</p><a href="/">Zkusit znovu</a></section>"#,
            icon("db")
        ),
        Some(false),
    )
}

fn number(n: i64) -> String {
    if n == 0 {
        return "—".into();
    }
    let mut out = String::new();
    for (i, c) in n.to_string().chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.insert(0, '\u{a0}')
        }
        out.insert(0, c);
    }
    out
}
fn add(a: &mut Counts, b: Counts) {
    for i in 0..3 {
        a[i] += b[i]
    }
}
fn cells(values: Counts) -> String {
    values
        .iter()
        .map(|&v| format!("<td>{}</td>", number(v)))
        .collect()
}
fn load(cfg: &Settings, f: &Filter) -> Result<(Vec<Day>, [Counts; 5])> {
    let mut reader = connect("reader", &cfg.reader)?;
    let end = crate::day() - 9;
    let first = end + 1 - f.days as i32;
    let data = reader.query(
        "SELECT day, to_char(date '1970-01-01' + day, 'FMDD. FMMM. YYYY'), c[2], c[3], total
         FROM generate_series($1::int,$2::int) day
         LEFT JOIN reports.closed ON d=day AND c[1]=1 AND c[2] BETWEEN 1 AND 5
           AND ($3::int=0 OR c[2]=$3) AND c[3] IN (1,2,4)
         ORDER BY day",
        &[&first, &end, &(f.service as i32)],
    )?;
    let mut days: Vec<_> = (0..f.days).map(|_| Day::default()).collect();
    let mut services = [[0; 3]; 5];
    for row in data {
        let day = &mut days[(row.get::<_, i32>(0) - first) as usize];
        day.label = row.get(1);
        if let Some(id) = row.get::<_, Option<i32>>(2) {
            let metric = match row.get::<_, i32>(3) {
                1 => 0,
                2 => 1,
                4 => 2,
                _ => return Err("metric".into()),
            };
            let count: i64 = row.get(4);
            services[id as usize - 1][metric] += count;
            day.totals[metric] += count;
        }
    }
    Ok((days, services))
}

fn filters(f: &Filter) -> String {
    let mut options = String::new();
    for (id, name) in std::iter::once("Všechny služby")
        .chain(SERVICES)
        .enumerate()
    {
        let selected = if f.service == id { " selected" } else { "" };
        write!(options, "<option value={id}{selected}>{name}</option>").unwrap();
    }
    let period = |n| if f.days == n { "checked" } else { "" };
    format!(
        r#"<form class="filters" method="get" action="/"><select name="service" aria-label="AI služba">{options}</select><fieldset aria-label="Uzavřené dny"><label><input type="radio" name="days" value="7" {}><span>7 dní</span></label><label><input type="radio" name="days" value="21" {}><span>21 dní</span></label></fieldset><noscript><button>Použít</button></noscript></form>"#,
        period(7),
        period(21)
    )
}

fn plot(days: &[Day], small: Option<usize>) -> String {
    chart(days, small, false)
}
fn chart(days: &[Day], small: Option<usize>, windows: bool) -> String {
    let mut svg = String::new();
    let mini = small.is_some();
    let (left, w, h, top) = if mini {
        (3., 112., 36., 3.)
    } else {
        (52., 600., 200., 15.)
    };
    let max = days
        .iter()
        .map(|d| small.map_or_else(|| *d.totals.iter().max().unwrap(), |i| d.totals[i]))
        .max()
        .unwrap_or(0)
        .max(1);
    let step = [
        1, 2, 5, 10, 20, 25, 50, 100, 150, 200, 250, 300, 400, 500, 1000, 2000,
    ]
    .into_iter()
    .find(|x| *x * 4 >= max)
    .unwrap_or((max + 3) / 4);
    let cap = if mini { max as f64 } else { (step * 4) as f64 };
    let dx = w / (days.len() - 1) as f64;
    let base = h + top;
    let x = |i: usize| left + i as f64 * dx;
    if !mini {
        for j in 0..=4 {
            let y = base - j as f64 * h / 4.;
            write!(svg,r#"<path class="grid" d="M{left} {y}h{w}"/><text x="40" y="{}" text-anchor="end">{}</text>"#,y+4.,step*j).unwrap();
        }
    }
    for k in 0..if windows { 2 } else { 3 } {
        if mini && small != Some(k) {
            continue;
        }
        let mut line = String::new();
        let mut points = String::new();
        let mut start = None;
        let mut fill = String::new();
        for (i, day) in days.iter().enumerate() {
            let v = day.totals[k];
            if v == 0 {
                start = None;
                continue;
            }
            let (xx, yy) = (x(i), base - h * v as f64 / cap);
            let cmd = if start.is_some() { "L" } else { "M" };
            write!(line, "{cmd}{xx:.1} {yy:.1}").unwrap();
            if let Some((px, py)) = start {
                write!(fill, "M{px:.1} {base}V{py:.1}L{xx:.1} {yy:.1}V{base}Z").unwrap();
            }
            start = Some((xx, yy));
            if !mini {
                write!(points, r#"<circle cx="{xx:.1}" cy="{yy:.1}" r="3.7"/>"#).unwrap();
            }
        }
        if mini || k == 0 {
            let gradient = if mini {
                format!("spark{k}")
            } else {
                "area".into()
            };
            write!(svg,r##"<defs><linearGradient id="{gradient}" x2="0" y2="1"><stop stop-color="currentColor" stop-opacity=".16"/><stop offset="1" stop-color="currentColor" stop-opacity=".01"/></linearGradient></defs><path class="m{k}" d="{fill}" fill="url(#{gradient})"/>"##).unwrap();
        }
        write!(
            svg,
            r#"<g class="series m{k}"><path d="{line}"/>{points}</g>"#
        )
        .unwrap();
    }
    if mini {
        return format!(
            r#"<svg viewBox="0 0 118 42" class="spark" aria-hidden="true">{svg}</svg>"#
        );
    }
    for (i, day) in days.iter().enumerate() {
        let xx = x(i);
        let date = day.label.rsplit_once(' ').unwrap().0;
        if days.len() == 7 || i % 4 == 0 {
            write!(
                svg,
                r#"<text x="{xx:.1}" y="242" text-anchor="middle">{date}</text>"#
            )
            .unwrap();
        }
        let [a, b, c] = day.totals.map(number);
        let tip = if windows {
            format!("Instalace {a} · Běh {b}")
        } else {
            format!("Návštěvy {a} · Odhadované interakce {b} · Výběry souborů {c}")
        };
        write!(svg,r#"<rect class="hit" tabindex="0" x="{:.1}" y="0" width="{:.1}" height="222" aria-label="{} · {tip}"/>"#,xx-dx.min(54.)/2.,dx.min(54.),day.label).unwrap();
    }
    format!(
        r#"<div class="plot"><svg viewBox="0 0 684 252" aria-label="Graf za uzavřené dny">{svg}</svg><output hidden></output></div>"#
    )
}
fn dot(i: usize) -> String {
    format!(
        r#"<svg class="dot" viewBox="0 0 10 10" aria-hidden="true"><circle cx="5" cy="5" r="5" fill="{}"/></svg>"#,
        COLORS[i]
    )
}
fn distribution(order: &[usize], services: &[Counts; 5], total: i64) -> String {
    let mut ring = String::new();
    let mut legend = String::new();
    let mut offset = 0.;
    for &i in order {
        let n = services[i][0];
        let share = 100. * n as f64 / total.max(1) as f64;
        if n > 0 {
            let arc = if share == 100. {
                100.
            } else {
                (share - 0.65).max(0.)
            };
            write!(ring,r#"<circle cx="60" cy="60" r="50" pathLength="100" stroke="{}" stroke-dasharray="{arc:.3} 100" stroke-dashoffset="-{offset:.3}"/>"#,COLORS[i]).unwrap();
        }
        offset += share;
        let pct = if n == 0 {
            "—".into()
        } else {
            format!("{share:.1} %").replace('.', ",")
        };
        write!(legend, "<li>{}{}<b>{pct}</b></li>", dot(i), SERVICES[i]).unwrap();
    }
    format!(
        r#"<section class="panel share"><h2>Podíl návštěv</h2><div class="distribution"><div class="ring"><svg viewBox="0 0 120 120" aria-hidden="true">{ring}</svg><strong>{}</strong><span>návštěv</span></div><ul>{legend}</ul></div></section>"#,
        number(total)
    )
}
pub fn render(cfg: &Settings, f: Filter) -> Result<String> {
    let (days, services) = load(cfg, &f)?;
    let mut totals = [0; 3];
    for d in &days {
        add(&mut totals, d.totals)
    }
    if totals == [0; 3] {
        let start = &days[0].label;
        let end = &days.last().unwrap().label;
        let body = format!(
            r#"<div class="heading"><div><h1>Přehled aktivity</h1><p>{} {start} – {end} <span>Uzavřené dny · UTC</span></p></div>{}</div>
            <section class="panel empty"><div class="symbol">{}</div><h2>Zatím není co zveřejnit</h2>
            <p>Za vybrané období nejsou dostupné žádné uzavřené skupiny. Jedna stanice nestačí. Pro každý den, službu a metriku potřebujeme nejméně pět různých klíčů. Den se uzavírá devátý den po měření (D+9, UTC).</p>
            <p>Hlášení může být potvrzené, i když se v přehledu neobjeví. Skryté údaje se nezapočítávají. Výsledky kontrol najdete v sekci Aplikace Windows.</p>
            <a class="primary" href="/devices">Přejít na zařízení</a></section>"#,
            icon("calendar"),
            filters(&f),
            icon("shield")
        );
        return Ok(page(&body, Some(true)));
    }
    let mut order: Vec<_> = (0..5)
        .filter(|i| f.service == 0 || f.service == i + 1)
        .collect();
    order.sort_by_key(|&i| -services[i][0]);
    let mut cards = String::new();
    let mut legend = String::new();
    for k in 0..3 {
        let title = METRICS[k];
        let symbol = icon(["visit", "message", "file"][k]);
        write!(cards,r#"<article class="panel card m{k}"><h2><span class="symbol">{symbol}</span>{title}</h2><strong>{}</strong><p>{}</p>{}</article>"#,number(totals[k]),NOTES[k],plot(&days,Some(k))).unwrap();
        write!(legend, r#"<li class="m{k}"><span></span>{title}</li>"#).unwrap();
    }
    let mut rows = String::new();
    for &i in &order {
        write!(
            rows,
            r#"<tr><th scope="row"><a href="/?service={}&amp;days={}">{}{}</a></th>{}</tr>"#,
            i + 1,
            f.days,
            dot(i),
            SERVICES[i],
            cells(services[i])
        )
        .unwrap();
    }
    let mut daily = String::new();
    for d in days.iter().rev() {
        write!(
            daily,
            r#"<tr><th scope="row">{}</th>{}</tr>"#,
            d.label,
            cells(d.totals)
        )
        .unwrap();
    }
    let columns = "<th>Návštěvy</th><th>Odhadované interakce</th><th>Výběry souborů</th>";
    let start = &days[0].label;
    let end = &days.last().unwrap().label;
    let body = format!(
        r#"<div class="heading"><div><h1>Přehled aktivity</h1><p>{} {start} – {end} <span>Uzavřené dny · UTC</span></p></div>{}</div>
    <div class="cards">{cards}</div>
    <div class="charts"><section class="panel trend"><h2>Denní vývoj</h2><ul class="legend">{legend}</ul>{}</section>{}</div>
    <section class="panel services"><h2>Přehled AI služeb</h2><div class="scroll"><table><thead><tr><th>AI služba</th>{columns}</tr></thead><tbody>{rows}</tbody></table></div>
    <details><summary>Denní hodnoty podle data</summary><div class="scroll"><table><thead><tr><th>Datum</th>{columns}</tr></thead><tbody>{daily}</tbody></table></div></details></section>
    <aside>{}<div><b>Jak číst výsledky</b><p>Kontroly Windows se do návštěv webových služeb nezapočítávají. Každou skupinu zveřejníme až po uzávěrce a při nejméně pěti různých klíčích. Pomlčka nebo mezera v grafu znamená chybějící či skrytou hodnotu. Do součtů i podílů vstupují jen zveřejněné údaje.</p><p>Interakce odhadujeme podle kliknutí na odeslání. Výběr souboru nepotvrzuje jeho nahrání. Den se uzavírá po uplynutí osmi následujících dnů.</p></div></aside>"#,
        icon("calendar"),
        filters(&f),
        plot(&days, None),
        distribution(&order, &services, totals[0]),
        icon("shield")
    );
    Ok(page(&body, Some(true)))
}
pub fn windows(cfg: &Settings, f: Filter) -> Result<String> {
    use crate::protocol::PRODUCTS;
    let mut reader = connect("reader", &cfg.reader)?;
    let end = crate::day() - 9;
    let start = end + 1 - f.days as i32;
    let filter = if f.service == 0 {
        0
    } else {
        PRODUCTS.get(f.service - 1).ok_or("filter")?.0 as i32
    };
    let rows = reader.query(
        "SELECT day,to_char(date '1970-01-01'+day,'FMDD. FMMM. YYYY'),c[2],c[3],total
    FROM generate_series($1::int,$2::int) day LEFT JOIN reports.closed ON day=d AND c[1]=2
    AND c[2] IN (11,13,16,18) AND c[3] IN (10,11) AND ($3::int=0 OR c[2]=$3) ORDER BY day",
        &[&start, &end, &filter],
    )?;
    let mut days: Vec<_> = (0..f.days).map(|_| Day::default()).collect();
    let mut apps = [[0i64; 2]; 4];
    let mut sum = [0i64; 2];
    for row in rows {
        let d = &mut days[(row.get::<_, i32>(0) - start) as usize];
        d.label = row.get(1);
        if let Some(id) = row.get::<_, Option<i32>>(2) {
            let idx = PRODUCTS
                .iter()
                .position(|&(s, _)| s == id as u64)
                .ok_or("product")?;
            let j = (row.get::<_, i32>(3) - 10) as usize;
            let n: i64 = row.get(4);
            d.totals[j] += n;
            apps[idx][j] += n;
            sum[j] += n;
        }
    }
    let mut options = String::new();
    for (i, name) in std::iter::once("Všechny aplikace")
        .chain(PRODUCTS.map(|p| p.1))
        .enumerate()
    {
        write!(
            options,
            "<option value={i} {}>{name}</option>",
            if i == f.service { "selected" } else { "" }
        )?;
    }
    let select = filters(&f);
    let (_, tail) = select.split_once("</select>").unwrap();
    let mut html = format!(
        r#"<div class="heading"><div><h1>Aplikace Windows</h1><p>{} {} – {} <span>Uzavřené dny · UTC</span></p></div><form class="filters" action="/windows"><select aria-label="Aplikace" name="service">{options}</select>{tail}</div>"#,
        icon("calendar"),
        days[0].label,
        days.last().unwrap().label
    );
    if sum == [0, 0] {
        write!(
            html,
            r#"<section class="panel empty"><div class="symbol">{}</div><h2>Zatím není co zveřejnit</h2><p>Pro každou aplikaci, metriku a den potřebujeme alespoň pět různých klíčů. Jedna stanice nestačí ani při opakovaném odeslání. Den se uzavírá devátý den po kontrole (D+9).</p><p>Přijetí dávky ověříte přímo v klientovi.</p></section>"#,
            icon("shield")
        )?;
    } else {
        html.push_str(r#"<div class="cards win-cards">"#);
        for (j, label) in ["Pozorování instalace", "Pozorování běhu"]
            .iter()
            .enumerate()
        {
            write!(
                html,
                r#"<article class="panel card m{j}"><h2>{label}</h2><strong>{}</strong>{}</article>"#,
                number(sum[j]),
                chart(&days, Some(j), true)
            )?;
        }
        write!(
            html,
            r#"</div><div class="charts"><section class="panel trend"><h2>Denní vývoj</h2><ul class="legend"><li class="m0"><span></span>Instalace</li><li class="m1"><span></span>Běh</li></ul>{}</section>
   <section class="panel services win-table"><h2>Přehled aplikací</h2><table><thead><tr><th>Aplikace</th><th>Instalace</th><th>Běh</th></tr></thead><tbody>"#,
            chart(&days, None, true)
        )?;
        for (i, (_, name)) in PRODUCTS.iter().enumerate() {
            if f.service == 0 || f.service == i + 1 {
                write!(
                    html,
                    "<tr><th>{name}</th><td>{}</td><td>{}</td></tr>",
                    number(apps[i][0]),
                    number(apps[i][1])
                )?
            }
        }
        html.push_str("</tbody></table></section></div>");
    }
    write!(
        html,
        "<aside>{}<div><b>Co znamenají počty</b><p>Každý potvrzený snímek může přidat jedno pozorování instalace a jedno pozorování běhu na aplikaci. Nejde o počet lidí ani důkaz použití AI. Skryté údaje se nezapočítávají. Pomlčka označuje chybějící nebo skryté hodnoty.</p></div></aside>",
        icon("shield")
    )?;
    Ok(shell(&html, Some(true), false, true))
}
