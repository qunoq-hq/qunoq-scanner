use crate::model::{CryptoAsset, ScanResult};
use crate::EngineError;
use serde_json::{json, Value};

pub fn to_json(result: &ScanResult) -> Result<String, EngineError> {
    serde_json::to_string_pretty(result).map_err(|e| EngineError::Export(e.to_string()))
}

pub fn to_sarif(result: &ScanResult) -> Result<String, EngineError> {
    to_sarif_with(result, &result.findings, &[])
}

/// A finding a policy allowed, with the reason. It stays in SARIF as a suppressed result.
pub struct Suppressed<'a> {
    pub finding: &'a crate::model::Finding,
    pub reason: String,
}

fn security_severity(s: crate::model::Severity) -> &'static str {
    match s {
        crate::model::Severity::Critical => "9.0",
        crate::model::Severity::High => "7.5",
        crate::model::Severity::Medium => "5.0",
        crate::model::Severity::Low => "3.0",
        crate::model::Severity::Info => "1.0",
    }
}

/// SARIF 2.1.0 for GitHub code scanning and other SARIF viewers. One SARIF rule per detection rule, so alerts
/// group by problem; a fingerprint without the line number keeps alerts stable when code moves.
pub fn to_sarif_with(
    result: &ScanResult,
    findings: &[crate::model::Finding],
    suppressed: &[Suppressed],
) -> Result<String, EngineError> {
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    let by_id: std::collections::HashMap<&str, &CryptoAsset> =
        result.assets.iter().map(|a| (a.id.as_str(), a)).collect();
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::new();
    let all = findings.iter().map(|f| (f, None)).chain(
        suppressed
            .iter()
            .map(|s| (s.finding, Some(s.reason.as_str()))),
    );
    for (f, reason) in all {
        let Some(asset) = by_id.get(f.asset_id.as_str()) else {
            continue;
        };
        let rule_id = asset.rule_id.clone();
        let sev = security_severity(f.severity);
        let entry = rules.entry(rule_id.clone()).or_insert_with(|| {
            let meta = qunoq_rules::RULES.iter().find(|r| r.id == rule_id);
            let name = meta.map(|r| r.title.clone()).unwrap_or_else(|| format!("{} usage", asset.family));
            json!({
                "id": rule_id,
                "name": rule_id,
                "shortDescription": { "text": name },
                "fullDescription": { "text": asset.recommendation },
                "help": { "text": asset.recommendation, "markdown": format!("**{}**\n\n{}", name, asset.recommendation) },
                "helpUri": "https://github.com/qunoq-hq/qunoq-scanner/blob/main/docs/rules.md",
                "properties": { "security-severity": sev, "tags": ["security", "cryptography", "post-quantum"] }
            })
        });
        // A rule's severity is the worst of its findings.
        if entry["properties"]["security-severity"]
            .as_str()
            .unwrap_or("0")
            < sev
        {
            entry["properties"]["security-severity"] = json!(sev);
        }
        let fp = hex::encode(
            &Sha256::digest(
                format!(
                    "{}|{}|{}|{}",
                    asset.rule_id,
                    asset.path,
                    asset.algorithm,
                    asset
                        .evidence
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                )
                .as_bytes(),
            )[..16],
        );
        let mut r = json!({
            "ruleId": asset.rule_id,
            "level": match f.severity {
                crate::model::Severity::Critical | crate::model::Severity::High => "error",
                crate::model::Severity::Medium => "warning",
                _ => "note",
            },
            "message": { "text": format!("{} ({}, {}): {}", asset.algorithm, asset.purpose, asset.quantum_posture, asset.recommendation) },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": asset.path },
                    "region": { "startLine": asset.line.filter(|l| *l > 0).unwrap_or(1) }
                }
            }],
            "partialFingerprints": { "qunoqFinding/v1": fp },
            "properties": {
                "algorithm": asset.algorithm,
                "family": asset.family,
                "purpose": asset.purpose,
                "quantumPosture": asset.quantum_posture,
                "severity": f.severity.as_str(),
                "pathKind": crate::report::path_kind(&asset.path).as_str()
            }
        });
        if let Some(reason) = reason {
            r["suppressions"] = json!([{ "kind": "external", "justification": reason }]);
        }
        results.push(r);
    }
    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "qunoq",
                    "semanticVersion": result.engine_version,
                    "informationUri": "https://github.com/qunoq-hq/qunoq-scanner",
                    "rules": rules.into_values().collect::<Vec<_>>()
                }
            },
            "automationDetails": { "id": "qunoq/" },
            "results": results
        }]
    });
    serde_json::to_string_pretty(&doc).map_err(|e| EngineError::Export(e.to_string()))
}

/// How an asset is represented in a CycloneDX 1.6 CBOM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CbomKind {
    /// A third-party package: a plain `library` component, not a cryptographic asset.
    Library,
    Algorithm,
    Certificate,
    RelatedMaterial,
    Protocol,
}

fn rule_primitive(rule_id: &str) -> Option<&'static str> {
    qunoq_rules::RULES
        .iter()
        .find(|r| r.id == rule_id)
        .and_then(|r| r.primitive.as_deref())
}

fn cbom_kind(a: &CryptoAsset) -> CbomKind {
    match a.asset_type.as_str() {
        "dependency" => CbomKind::Library,
        "certificate" => CbomKind::Certificate,
        "key_file" => CbomKind::RelatedMaterial,
        "tls_config" => CbomKind::Protocol,
        _ if a.family == "Legacy TLS"
            || a.algorithm == "TLS"
            || rule_primitive(&a.rule_id) == Some("protocol") =>
        {
            CbomKind::Protocol
        }
        _ => CbomKind::Algorithm,
    }
}

/// CycloneDX `algorithmProperties.primitive`. Derived from the algorithm itself where that is unambiguous;
/// RSA does both signatures and encryption, so it is only classified from evidence, never guessed.
pub fn cbom_primitive(a: &CryptoAsset) -> &'static str {
    let algo = a.algorithm.to_ascii_uppercase();
    if algo.starts_with("HMAC") {
        return "mac";
    }
    match a.family.as_str() {
        "ECDSA" | "EdDSA" | "DSA" | "ML-DSA" | "SLH-DSA" => return "signature",
        "ECDH" | "DH" => return "key-agree",
        "ML-KEM" | "Hybrid PQC" => return "kem",
        "AES"
            if ["GCM", "CCM", "SIV", "OCB"]
                .iter()
                .any(|m| algo.contains(m)) =>
        {
            return "ae"
        }
        "AES" | "3DES" | "RC2" => return "block-cipher",
        "ChaCha20" if algo.contains("POLY1305") => return "ae",
        "ChaCha20" | "RC4" => return "stream-cipher",
        "SHA-3" if algo.starts_with("SHAKE") => return "xof",
        "SHA-1" | "SHA-2" | "SHA-3" | "MD5" => return "hash",
        "HMAC" => return "mac",
        "RSA" => {
            if matches!(
                a.purpose.as_str(),
                "Digital signature" | "Code signing" | "Certificate" | "Authentication"
            ) {
                return "signature";
            }
            let ev = a.evidence.to_ascii_lowercase();
            if ["oaep", "encrypt", "decrypt", "cipher"]
                .iter()
                .any(|k| ev.contains(k))
            {
                return "pke";
            }
            return "unknown";
        }
        _ => {}
    }
    match rule_primitive(&a.rule_id) {
        Some("kdf") => "kdf",
        Some("kex") => "key-agree",
        Some("pke") => "pke",
        Some("signature") => "signature",
        Some("hash") => "hash",
        Some("mac") => "mac",
        Some("block-cipher") => "block-cipher",
        Some("stream-cipher") => "stream-cipher",
        Some(_) => "other",
        None => "unknown",
    }
}

/// `parameterSetIdentifier`: the key/parameter size only, never the whole algorithm name.
fn cbom_parameter_set(a: &CryptoAsset) -> Option<String> {
    for prefix in ["ML-KEM-", "ML-DSA-"] {
        if let Some(rest) = a.algorithm.strip_prefix(prefix) {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                return Some(rest.to_string());
            }
        }
    }
    match a.family.as_str() {
        // An EC "key size" is the curve, reported as `curve` instead.
        "ECDSA" | "ECDH" | "EdDSA" => None,
        _ => a.key_size.map(|b| b.to_string()),
    }
}

fn cbom_curve(a: &CryptoAsset) -> Option<String> {
    if !matches!(a.family.as_str(), "ECDSA" | "ECDH") {
        return None;
    }
    if a.algorithm.contains("secp256k1") {
        return Some("secp256k1".into());
    }
    let (_, rest) = a.algorithm.split_once("-P")?;
    rest.chars()
        .all(|c| c.is_ascii_digit())
        .then(|| format!("P-{rest}"))
}

fn cbom_mode(a: &CryptoAsset) -> Option<&'static str> {
    if a.family != "AES" && a.family != "3DES" {
        return None;
    }
    let algo = a.algorithm.to_ascii_uppercase();
    ["CBC", "ECB", "CCM", "GCM", "CFB", "OFB", "CTR"]
        .into_iter()
        .find(|m| algo.contains(m))
        .map(|m| match m {
            "CBC" => "cbc",
            "ECB" => "ecb",
            "CCM" => "ccm",
            "GCM" => "gcm",
            "CFB" => "cfb",
            "OFB" => "ofb",
            _ => "ctr",
        })
}

/// NIST PQC security category, only where it is a fact: 0 for Shor-breakable public-key algorithms
/// ("none of the categories are met") and the standard's category for ML-KEM / ML-DSA parameter sets.
fn cbom_nist_level(a: &CryptoAsset) -> Option<u8> {
    if matches!(
        a.family.as_str(),
        "RSA" | "ECDSA" | "ECDH" | "DH" | "EdDSA" | "DSA"
    ) {
        return Some(0);
    }
    match a.algorithm.as_str() {
        "ML-KEM-512" => Some(1),
        "ML-DSA-44" => Some(2),
        "ML-KEM-768" | "ML-DSA-65" => Some(3),
        "ML-KEM-1024" | "ML-DSA-87" => Some(5),
        _ => None,
    }
}

fn cbom_key_material_type(a: &CryptoAsset) -> &'static str {
    let ev = a.evidence.to_ascii_uppercase();
    let p = a.path.to_ascii_lowercase();
    if ev.contains("PRIVATE KEY") {
        "private-key"
    } else if ev.contains("PUBLIC KEY")
        || a.purpose == "SSH"
        || p.ends_with(".pub")
        || p.ends_with("authorized_keys")
        || p.ends_with("authorized_keys2")
        || p.ends_with("known_hosts")
    {
        "public-key"
    } else {
        "unknown"
    }
}

fn prop(name: &str, value: impl Into<String>) -> Value {
    json!({ "name": name, "value": value.into() })
}

fn cbom_component(a: &CryptoAsset, bom_ref: String) -> Value {
    let kind = cbom_kind(a);
    let mut props = vec![
        prop("qunoq:algorithm", a.algorithm.clone()),
        prop("qunoq:family", a.family.clone()),
        prop("qunoq:posture", a.quantum_posture.clone()),
        prop("qunoq:asset-type", a.asset_type.clone()),
        prop("qunoq:rule", a.rule_id.clone()),
        prop("qunoq:confidence", format!("{:.2}", a.confidence)),
    ];
    let primitive = cbom_primitive(a);
    // A usage we could not establish is left out rather than reported as fact.
    if !a.purpose.is_empty() && !(kind == CbomKind::Algorithm && primitive == "unknown") {
        props.push(prop("qunoq:purpose", a.purpose.clone()));
    }
    let mut occurrence = json!({ "location": a.path });
    if let Some(line) = a.line {
        occurrence["line"] = json!(line);
    }
    let evidence = json!({ "occurrences": [occurrence] });

    if kind == CbomKind::Library {
        let name = a.library.clone().unwrap_or_else(|| a.algorithm.clone());
        return json!({
            "type": "library",
            "bom-ref": bom_ref,
            "name": name,
            "evidence": evidence,
            "properties": props,
        });
    }

    let (name, crypto) = match kind {
        CbomKind::Certificate => (
            format!("{} certificate", a.algorithm),
            json!({
                "assetType": "certificate",
                "certificateProperties": { "certificateFormat": "X.509" }
            }),
        ),
        CbomKind::RelatedMaterial => {
            let t = cbom_key_material_type(a);
            let mut rcm = json!({ "type": t });
            if let Some(bits) = a.key_size {
                rcm["size"] = json!(bits);
            }
            (
                format!("{} {}", a.algorithm, t),
                json!({ "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rcm }),
            )
        }
        CbomKind::Protocol => {
            let mut pp = json!({ "type": "tls" });
            let name = if let Some(v) = a.algorithm.strip_prefix("TLS") {
                if !v.is_empty() {
                    pp["version"] = json!(v);
                }
                format!("TLS {v}").trim_end().to_string()
            } else if a.algorithm.starts_with("SSL") {
                pp["type"] = json!("other");
                a.algorithm.clone()
            } else {
                // A TLS configuration that selects a classical key exchange (e.g. RSA cipher suites).
                "TLS".to_string()
            };
            (
                name,
                json!({ "assetType": "protocol", "protocolProperties": pp }),
            )
        }
        _ => {
            let mut ap = json!({ "primitive": primitive });
            if let Some(ps) = cbom_parameter_set(a) {
                ap["parameterSetIdentifier"] = json!(ps);
            }
            if let Some(c) = cbom_curve(a) {
                ap["curve"] = json!(c);
            }
            if let Some(m) = cbom_mode(a) {
                ap["mode"] = json!(m);
            }
            if let Some(l) = cbom_nist_level(a) {
                ap["nistQuantumSecurityLevel"] = json!(l);
            }
            (
                a.algorithm.clone(),
                json!({ "assetType": "algorithm", "algorithmProperties": ap }),
            )
        }
    };
    json!({
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": name,
        "cryptoProperties": crypto,
        "evidence": evidence,
        "properties": props,
    })
}

/// What a CBOM describes: the scanned project, image or file (CycloneDX `metadata.component`).
#[derive(Debug, Clone, Default)]
pub struct CbomSubject {
    /// CycloneDX component type: `application`, `container` or `file`.
    pub component_type: &'static str,
    /// The owner or organization, e.g. `dexidp`.
    pub group: Option<String>,
    pub name: String,
    /// Commit of the scanned checkout, reported as the component's version.
    pub commit: Option<String>,
    pub branch: Option<String>,
    /// The scanned folder inside the repository, when it is not the whole repository.
    pub path: Option<String>,
}

fn subject_component(s: &CbomSubject) -> Value {
    let mut c = json!({ "type": s.component_type, "bom-ref": "qunoq:subject", "name": s.name });
    if let Some(g) = &s.group {
        c["group"] = json!(g);
    }
    if let Some(v) = &s.commit {
        c["version"] = json!(v);
    }
    let props: Vec<Value> = [
        ("qunoq:commit", &s.commit),
        ("qunoq:branch", &s.branch),
        ("qunoq:path", &s.path),
    ]
    .into_iter()
    .filter_map(|(k, v)| Some(prop(k, v.clone()?)))
    .collect();
    if !props.is_empty() {
        c["properties"] = json!(props);
    }
    c
}

/// CycloneDX 1.6 CBOM. Validated against the official schema in tests (tests/cbom_schema.rs).
pub fn to_cbom(result: &ScanResult) -> Result<String, EngineError> {
    to_cbom_for(result, None)
}

/// [`to_cbom`] that also names what was scanned.
pub fn to_cbom_for(
    result: &ScanResult,
    subject: Option<&CbomSubject>,
) -> Result<String, EngineError> {
    let mut seen = std::collections::HashSet::new();
    let components: Vec<Value> = result
        .assets
        .iter()
        .map(|a| {
            // bom-refs must be unique within a BOM.
            let mut bom_ref = a.id.clone();
            let mut n = 2;
            while !seen.insert(bom_ref.clone()) {
                bom_ref = format!("{}#{n}", a.id);
                n += 1;
            }
            cbom_component(a, bom_ref)
        })
        .collect();
    let mut components = components;
    let mut doc = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": result.finished_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "tools": { "components": [{ "type": "application", "name": "qunoq", "version": result.engine_version }] }
        },
    });
    if let Some(s) = subject {
        doc["metadata"]["component"] = subject_component(s);
    }
    if let Some(g) = &result.dependency_graph {
        let (libs, deps, comps) = graph_parts(g, &seen);
        components.extend(libs);
        doc["components"] = json!(components);
        if !deps.is_empty() {
            doc["dependencies"] = json!(deps);
        }
        if !comps.is_empty() {
            doc["compositions"] = json!(comps);
        }
    } else {
        doc["components"] = json!(components);
    }
    serde_json::to_string_pretty(&doc).map_err(|e| EngineError::Export(e.to_string()))
}

/// The dependency graph's crypto subgraph as CycloneDX: a component per project and package (bom-ref = its id),
/// `dependencies` from the lockfiles' edges, and a composition per source saying whether its graph is complete.
/// A package is listed with an empty `dependsOn` only when a complete lockfile says it has no dependencies;
/// otherwise it is left out of `dependencies`, which CycloneDX reads as "unknown".
fn graph_parts(
    g: &crate::graph::DependencyGraph,
    taken: &std::collections::HashSet<String>,
) -> (Vec<Value>, Vec<Value>, Vec<Value>) {
    use std::collections::{BTreeMap, HashSet};
    let complete: HashSet<&str> = g
        .sources
        .iter()
        .filter(|s| s.completeness == "complete")
        .map(|s| s.path.as_str())
        .collect();
    let ids: HashSet<&str> = g
        .packages
        .iter()
        .map(|p| p.id.as_str())
        .filter(|id| !taken.contains(*id))
        .collect();
    let mut libs = Vec::new();
    for p in g.packages.iter().filter(|p| ids.contains(p.id.as_str())) {
        let mut props = vec![
            prop("qunoq:graph", "dependency"),
            prop("qunoq:ecosystem", p.ecosystem.clone()),
            prop("qunoq:scope", p.scope.clone()),
            prop("qunoq:direct", p.direct.to_string()),
        ];
        if let Some(c) = &p.crypto {
            props.push(prop("qunoq:algorithm", c.algorithm.clone()));
            props.push(prop("qunoq:posture", c.posture.clone()));
        }
        for s in &p.sources {
            props.push(prop("qunoq:source", s.clone()));
        }
        let mut c = json!({
            "type": if p.root { "application" } else { "library" },
            "bom-ref": p.id,
            "name": p.name,
            "properties": props,
        });
        if let Some(v) = &p.version {
            c["version"] = json!(v);
        }
        if !p.root {
            c["purl"] = json!(p.id);
        }
        libs.push(c);
    }
    let mut out: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for [a, b] in &g.edges {
        if ids.contains(a.as_str()) && ids.contains(b.as_str()) {
            out.entry(a.as_str()).or_default().push(b.as_str());
        }
    }
    let mut deps = Vec::new();
    for p in g.packages.iter().filter(|p| ids.contains(p.id.as_str())) {
        match out.get(p.id.as_str()) {
            Some(to) => deps.push(json!({ "ref": p.id, "dependsOn": to })),
            None if p.sources.iter().any(|s| complete.contains(s.as_str())) => {
                deps.push(json!({ "ref": p.id, "dependsOn": [] }))
            }
            None => {}
        }
    }
    let mut comps = Vec::new();
    for s in &g.sources {
        let roots: Vec<&str> = s
            .roots
            .iter()
            .map(String::as_str)
            .filter(|r| ids.contains(r))
            .collect();
        if roots.is_empty() {
            continue;
        }
        let aggregate = if s.completeness == "complete" {
            "complete"
        } else {
            "incomplete"
        };
        comps.push(json!({ "aggregate": aggregate, "dependencies": roots }));
    }
    (libs, deps, comps)
}

/// A CycloneDX 1.6 SBOM of every package the committed lockfiles and manifests name, with the links between them.
/// Needs a scan run with `ScanOptions::full_graph`; without lockfiles or manifests it lists no components.
pub fn to_sbom(result: &ScanResult) -> Result<String, EngineError> {
    let mut doc = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": result.finished_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "tools": { "components": [{ "type": "application", "name": "qunoq", "version": result.engine_version }] },
            "properties": [prop(
                "qunoq:method",
                "Read from committed lockfiles and manifests; nothing was installed, resolved or run",
            )],
        },
        "components": [],
    });
    if let Some(g) = &result.full_graph {
        let (libs, deps, comps) = graph_parts(g, &std::collections::HashSet::new());
        doc["components"] = json!(libs);
        if !deps.is_empty() {
            doc["dependencies"] = json!(deps);
        }
        if !comps.is_empty() {
            doc["compositions"] = json!(comps);
        }
        let notes: Vec<Value> = g
            .sources
            .iter()
            .filter(|s| s.completeness != "complete")
            .map(|s| {
                let why = s
                    .note
                    .clone()
                    .unwrap_or_else(|| s.completeness.replace('_', " "));
                prop("qunoq:incomplete-source", format!("{}: {why}", s.path))
            })
            .collect();
        if let Some(arr) = doc["metadata"]["properties"].as_array_mut() {
            arr.extend(notes);
        }
    }
    serde_json::to_string_pretty(&doc).map_err(|e| EngineError::Export(e.to_string()))
}

pub fn to_csv(result: &ScanResult) -> Result<String, EngineError> {
    let mut out =
        String::from("id,type,path,line,algorithm,family,purpose,posture,confidence,rule_id\n");
    for a in &result.assets {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{:.2},{}\n",
            csv(&a.id),
            csv(&a.asset_type),
            csv(&a.path),
            a.line.unwrap_or(0),
            csv(&a.algorithm),
            csv(&a.family),
            csv(&a.purpose),
            csv(&a.quantum_posture),
            a.confidence,
            csv(&a.rule_id)
        ));
    }
    Ok(out)
}

fn csv(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ScanResult;
    use chrono::Utc;
    use std::path::PathBuf;

    fn sample() -> ScanResult {
        ScanResult {
            root: PathBuf::from("."),
            started_at: Utc::now(),
            finished_at: Utc::now(),
            files_walked: 1,
            files_scanned: 1,
            files_skipped_cache: 0,
            assets: vec![CryptoAsset {
                id: "a1".into(),
                asset_type: "code_pattern".into(),
                path: "a.java".into(),
                line: Some(3),
                algorithm: "RSA-2048".into(),
                family: "RSA".into(),
                purpose: "Key exchange".into(),
                library: None,
                key_size: Some(2048),
                confidence: 0.9,
                quantum_posture: "Vulnerable".into(),
                evidence: "KeyPairGenerator".into(),
                rule_id: "RSA_KEYGEN_JAVA".into(),
                snippet: String::new(),
                snippet_start: 0,
                recommendation: "Use ML-KEM".into(),
            }],
            findings: vec![],
            file_hashes: Default::default(),
            engine_version: "0.1.0".into(),
            files_not_read: Vec::new(),
            dependencies: Vec::new(),
            dependency_graph: None,
            full_graph: None,
        }
    }

    #[test]
    fn cbom_is_cyclonedx_16() {
        let v: Value = serde_json::from_str(&to_cbom(&sample()).unwrap()).unwrap();
        assert_eq!(v["bomFormat"], "CycloneDX");
        assert_eq!(v["specVersion"], "1.6");
        assert_eq!(v["components"][0]["type"], "cryptographic-asset");
    }

    #[test]
    fn csv_has_header() {
        let csv = to_csv(&sample()).unwrap();
        assert!(csv.starts_with("id,type,path"));
        assert!(csv.contains("RSA-2048"));
    }
}
