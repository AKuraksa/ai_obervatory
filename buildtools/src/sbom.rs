//! CycloneDX 1.5 SBOM from `Cargo.lock` and `cargo metadata`.
//!
//! The lockfile gives every package with its exact version and the SHA-256 of
//! the downloaded `.crate` file; `cargo metadata` adds the license, which the
//! lockfile does not carry. The output depends only on these two inputs, the
//! product version and `SOURCE_DATE_EPOCH`, so two builds of one commit write
//! the same file.

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

pub const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockPackage {
    pub name: String,
    pub version: String,
    /// None for workspace (path) packages.
    pub source: Option<String>,
    /// SHA-256 of the `.crate` file, present for registry packages.
    pub checksum: Option<String>,
    /// As written in the lockfile: "name", "name version" or "name version (source)".
    pub dependencies: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Meta {
    pub license: String,
    pub license_file: String,
}

/// Inputs that are not in the lockfile.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Product name and version, e.g. "ai-observatory", "3.0.0-alpha.1+4af634e.20261229T1722".
    pub product: String,
    pub version: String,
    /// Unix seconds of the commit (SOURCE_DATE_EPOCH); no timestamp when None.
    pub epoch: Option<i64>,
    /// Build tools as (name, version), e.g. ("rustc", "1.101.0").
    pub tools: Vec<(String, String)>,
}

pub fn parse_lock(text: &str) -> Result<Vec<LockPackage>, String> {
    let table: toml::Table = text.parse().map_err(|e| format!("Cargo.lock: {e}"))?;
    let packages = table.get("package").and_then(|p| p.as_array()).ok_or("Cargo.lock: chybí [[package]]")?;
    let text_of = |p: &toml::Value, key: &str| p.get(key).and_then(|v| v.as_str()).map(str::to_string);
    let mut out = Vec::with_capacity(packages.len());
    for p in packages {
        let name = text_of(p, "name").ok_or("Cargo.lock: balíček bez jména")?;
        let version = text_of(p, "version").ok_or_else(|| format!("Cargo.lock: {name} bez verze"))?;
        let dependencies = match p.get("dependencies") {
            None => Vec::new(),
            Some(d) => d
                .as_array()
                .ok_or_else(|| format!("Cargo.lock: {name}: dependencies není pole"))?
                .iter()
                .map(|v| v.as_str().map(str::to_string).ok_or_else(|| format!("Cargo.lock: {name}: chybná závislost")))
                .collect::<Result<_, _>>()?,
        };
        out.push(LockPackage { source: text_of(p, "source"), checksum: text_of(p, "checksum"), name, version, dependencies });
    }
    Ok(out)
}

/// License data from `cargo metadata --format-version 1`, keyed by (name, version).
pub fn parse_metadata(json: &str) -> Result<BTreeMap<(String, String), Meta>, String> {
    let v: Value = serde_json::from_str(json).map_err(|e| format!("cargo metadata: {e}"))?;
    let packages = v.get("packages").and_then(Value::as_array).ok_or("cargo metadata: chybí packages")?;
    let mut out = BTreeMap::new();
    for p in packages {
        let s = |key: &str| p.get(key).and_then(Value::as_str).unwrap_or("").to_string();
        out.insert((s("name"), s("version")), Meta { license: s("license"), license_file: s("license_file") });
    }
    Ok(out)
}

/// Package URL (purl) of a Cargo package. `+` in a version is percent-encoded.
pub fn purl(name: &str, version: &str) -> String {
    format!("pkg:cargo/{name}@{}", version.replace('+', "%2B"))
}

/// Old Cargo manifests write "MIT/Apache-2.0"; SPDX says "MIT OR Apache-2.0".
pub fn spdx_expression(license: &str) -> String {
    license.split('/').map(str::trim).collect::<Vec<_>>().join(" OR ")
}

/// UTC "YYYY-MM-DDTHH:MM:SSZ" without a date library.
pub fn iso8601(epoch: i64) -> String {
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", secs / 3600, secs % 3600 / 60, secs % 60)
}

/// Deterministic RFC 4122 UUID (version 4 layout) from content, so the
/// serial number changes only when the lockfile or the version does.
fn serial(lock: &[LockPackage], opts: &Options) -> String {
    let mut seed = format!("{}\n{}\n", opts.product, opts.version);
    for p in lock {
        seed.push_str(&format!("{} {} {}\n", p.name, p.version, p.checksum.as_deref().unwrap_or("-")));
    }
    let mut b = proto::station::sha256(seed.as_bytes());
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = proto::station::hex(&b[..16]);
    format!("urn:uuid:{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// Resolve a lockfile dependency string to the purl of the package it names.
fn resolve(dep: &str, by_name: &BTreeMap<&str, Vec<&LockPackage>>) -> Result<String, String> {
    let mut parts = dep.split(' ');
    let name = parts.next().unwrap_or("");
    let version = parts.next();
    let candidates = by_name.get(name).ok_or_else(|| format!("Cargo.lock: neznámá závislost {dep}"))?;
    let found = match version {
        None if candidates.len() == 1 => candidates[0],
        None => return Err(format!("Cargo.lock: nejednoznačná závislost {dep}")),
        Some(v) => candidates.iter().copied().find(|p| p.version == v).ok_or_else(|| format!("Cargo.lock: neznámá závislost {dep}"))?,
    };
    Ok(purl(&found.name, &found.version))
}

fn licenses(name: &str, meta: Option<&Meta>, warnings: &mut Vec<String>) -> Value {
    match meta {
        Some(m) if !m.license.is_empty() => json!([{ "expression": spdx_expression(&m.license) }]),
        Some(m) if !m.license_file.is_empty() => {
            let file = m.license_file.rsplit(['/', '\\']).next().unwrap_or(&m.license_file);
            json!([{ "license": { "name": format!("viz soubor {file} v balíčku") } }])
        }
        _ => {
            warnings.push(format!("{name}: licence není uvedena"));
            json!([{ "license": { "name": "NOASSERTION" } }])
        }
    }
}

/// Build the SBOM. Returns the document and warnings (packages without a license).
pub fn build(lock: &[LockPackage], meta: &BTreeMap<(String, String), Meta>, opts: &Options) -> Result<(Value, Vec<String>), String> {
    let mut by_name: BTreeMap<&str, Vec<&LockPackage>> = BTreeMap::new();
    for p in lock {
        by_name.entry(&p.name).or_default().push(p);
    }
    let mut warnings = Vec::new();
    let mut components = Vec::new();
    let mut dependencies = Vec::new();
    let mut workspace = Vec::new();
    for p in lock {
        let r = purl(&p.name, &p.version);
        let mut c = Map::new();
        c.insert("type".into(), json!(if p.source.is_none() { "application" } else { "library" }));
        c.insert("bom-ref".into(), json!(r));
        c.insert("name".into(), json!(p.name));
        c.insert("version".into(), json!(p.version));
        c.insert("purl".into(), json!(r));
        c.insert("licenses".into(), licenses(&p.name, meta.get(&(p.name.clone(), p.version.clone())), &mut warnings));
        match (&p.source, &p.checksum) {
            (None, _) => {
                workspace.push(r.clone());
                c.insert("properties".into(), json!([{ "name": "cargo:source", "value": "workspace" }]));
            }
            (Some(source), Some(sum)) => {
                if sum.len() != 64 || !sum.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!("Cargo.lock: {} {} má chybný checksum", p.name, p.version));
                }
                c.insert("hashes".into(), json!([{ "alg": "SHA-256", "content": sum.to_ascii_lowercase() }]));
                if source == CRATES_IO {
                    c.insert(
                        "externalReferences".into(),
                        json!([{ "type": "distribution", "url": format!("https://static.crates.io/crates/{0}/{0}-{1}.crate", p.name, p.version) }]),
                    );
                }
                c.insert("properties".into(), json!([{ "name": "cargo:source", "value": source }]));
            }
            (Some(source), None) => {
                // Git sources have no checksum in the lockfile; none are used today.
                warnings.push(format!("{} {}: zdroj {source} bez checksumu", p.name, p.version));
                c.insert("properties".into(), json!([{ "name": "cargo:source", "value": source }]));
            }
        }
        components.push(Value::Object(c));
        let depends: Vec<String> = p.dependencies.iter().map(|d| resolve(d, &by_name)).collect::<Result<_, _>>()?;
        dependencies.push(json!({ "ref": r, "dependsOn": depends }));
    }
    let root = format!("{}@{}", opts.product, opts.version);
    dependencies.insert(0, json!({ "ref": root, "dependsOn": workspace }));
    let tools: Vec<Value> = opts.tools.iter().map(|(n, v)| json!({ "type": "application", "name": n, "version": v })).collect();
    let mut metadata = Map::new();
    if let Some(e) = opts.epoch {
        metadata.insert("timestamp".into(), json!(iso8601(e)));
    }
    metadata.insert("tools".into(), json!({ "components": tools }));
    metadata.insert(
        "component".into(),
        json!({ "type": "application", "bom-ref": root, "name": opts.product, "version": opts.version,
                "licenses": [{ "expression": "Apache-2.0" }] }),
    );
    let doc = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial(lock, opts),
        "version": 1,
        "metadata": metadata,
        "components": components,
        "dependencies": dependencies,
    });
    Ok((doc, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = r#"
version = 4

[[package]]
name = "demo-app"
version = "1.0.0"
dependencies = [
 "left",
 "right 2.0.0",
]

[[package]]
name = "left"
version = "0.1.0+build.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

[[package]]
name = "right"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1111111111111111111111111111111111111111111111111111111111111111"

[[package]]
name = "right"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2222222222222222222222222222222222222222222222222222222222222222"
dependencies = ["right 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)"]
"#;

    const META: &str = r#"{"packages":[
        {"name":"demo-app","version":"1.0.0","license":"Apache-2.0","license_file":null},
        {"name":"left","version":"0.1.0+build.7","license":"MIT/Apache-2.0"},
        {"name":"right","version":"1.0.0","license":null,"license_file":"/x/right-1.0.0/LICENSE.txt"},
        {"name":"right","version":"2.0.0","license":"Unicode-3.0"}]}"#;

    fn opts() -> Options {
        Options { product: "demo".into(), version: "1.0.0+abc.1".into(), epoch: Some(1_798_561_355), tools: vec![("rustc".into(), "1.101.0".into())] }
    }

    #[test]
    fn synthetic_lockfile_to_cyclonedx() {
        let lock = parse_lock(LOCK).unwrap();
        assert_eq!(lock.len(), 4);
        let (doc, warnings) = build(&lock, &parse_metadata(META).unwrap(), &opts()).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(doc["bomFormat"], "CycloneDX");
        assert_eq!(doc["specVersion"], "1.5");
        assert_eq!(doc["metadata"]["timestamp"], "2026-12-29T16:22:35Z");
        assert_eq!(doc["metadata"]["tools"]["components"][0]["name"], "rustc");
        let c = doc["components"].as_array().unwrap();
        assert_eq!(c.len(), 4);
        assert_eq!(c[0]["type"], "application");
        assert!(c[0].get("hashes").is_none());
        assert_eq!(c[1]["purl"], "pkg:cargo/left@0.1.0%2Bbuild.7");
        assert_eq!(c[1]["hashes"][0]["content"], "a".repeat(64));
        assert_eq!(c[1]["licenses"][0]["expression"], "MIT OR Apache-2.0");
        assert_eq!(c[2]["licenses"][0]["license"]["name"], "viz soubor LICENSE.txt v balíčku");
        assert_eq!(c[3]["externalReferences"][0]["url"], "https://static.crates.io/crates/right/right-2.0.0.crate");
        let d = doc["dependencies"].as_array().unwrap();
        assert_eq!(d[0], json!({"ref": "demo@1.0.0+abc.1", "dependsOn": ["pkg:cargo/demo-app@1.0.0"]}));
        assert_eq!(d[1]["dependsOn"], json!(["pkg:cargo/left@0.1.0%2Bbuild.7", "pkg:cargo/right@2.0.0"]));
        assert_eq!(d[4]["dependsOn"], json!(["pkg:cargo/right@1.0.0"]));
        let serial = doc["serialNumber"].as_str().unwrap();
        assert!(serial.starts_with("urn:uuid:") && serial.len() == 45 && &serial[23..24] == "4", "{serial}");
        // Same inputs, same bytes.
        let (again, _) = build(&lock, &parse_metadata(META).unwrap(), &opts()).unwrap();
        assert_eq!(serde_json::to_string(&doc).unwrap(), serde_json::to_string(&again).unwrap());
    }

    #[test]
    fn missing_license_is_reported_and_bad_input_refused() {
        let lock = parse_lock(LOCK).unwrap();
        let (doc, warnings) = build(&lock, &BTreeMap::new(), &Options { epoch: None, ..opts() }).unwrap();
        assert_eq!(warnings.len(), 4);
        assert!(doc["metadata"].get("timestamp").is_none());
        assert_eq!(doc["components"][1]["licenses"][0]["license"]["name"], "NOASSERTION");
        let bad = LOCK.replace("\"right 2.0.0\"", "\"right\"");
        assert!(build(&parse_lock(&bad).unwrap(), &BTreeMap::new(), &opts()).unwrap_err().contains("nejednoznačná"));
        let bad = LOCK.replace(&"1".repeat(64), "123");
        assert!(build(&parse_lock(&bad).unwrap(), &BTreeMap::new(), &opts()).unwrap_err().contains("checksum"));
        assert!(parse_lock("[[package]]\nversion = \"1\"").is_err());
    }

    #[test]
    fn dates() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(iso8601(4_107_542_399), "2100-02-28T23:59:59Z");
    }

    /// The real workspace: every package of Cargo.lock is in the SBOM with its
    /// version, a license and, for registry packages, the lockfile checksum.
    #[test]
    fn real_lockfile_is_complete() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let lock_text = std::fs::read_to_string(root.join("Cargo.lock")).unwrap();
        let lock = parse_lock(&lock_text).unwrap();
        let meta = crate::cargo_metadata(root).unwrap();
        let (doc, warnings) = build(&lock, &meta, &opts()).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        let components = doc["components"].as_array().unwrap();
        let packages = lock_text.matches("[[package]]").count();
        assert_eq!(components.len(), packages);
        for p in &lock {
            let c = components.iter().find(|c| c["name"] == p.name.as_str() && c["version"] == p.version.as_str());
            let c = c.unwrap_or_else(|| panic!("{} {} chybí", p.name, p.version));
            let lic = &c["licenses"][0];
            assert!(lic["expression"].as_str().is_some_and(|s| !s.is_empty()) || lic["license"]["name"].is_string(), "{}", p.name);
            match &p.checksum {
                Some(sum) => assert_eq!(c["hashes"][0]["content"], sum.as_str(), "{}", p.name),
                None => assert!(p.source.is_none(), "{} bez checksumu", p.name),
            }
        }
        for name in ["ao-agent", "ao-server", "ao-proto", "ring", "rusqlite"] {
            assert!(lock.iter().any(|p| p.name == name), "{name}");
        }
    }
}
