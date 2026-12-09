//! Priority and recommendation logic. The method is described in docs/scoring.md.

use qunoq_rules::{family_of, is_weak, target_algo};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Factor {
    pub key: String,
    pub label: String,
    pub on: bool,
    pub weight: u8,
    pub why: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Priority {
    pub score: u8,
    pub tier: String,
    pub factors: Vec<Factor>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Recommendation {
    pub current: String,
    pub target: String,
    pub readiness: String,
    pub why: String,
    pub verify: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Weights {
    pub prod: u8,
    pub internet: u8,
    pub exposure: u8,
    pub sensitive: u8,
    pub critical: u8,
    pub available: u8,
    pub weak: u8,
}

impl Default for Weights {
    fn default() -> Self {
        Self {
            prod: 20,
            internet: 20,
            exposure: 20,
            sensitive: 15,
            critical: 15,
            available: 10,
            weak: 15,
        }
    }
}

const TIER_CRITICAL: u8 = 85;
const TIER_HIGH: u8 = 65;
const TIER_MEDIUM: u8 = 45;

pub fn exposure_kind(usage: &str, family: &str, weak: bool) -> Option<&'static str> {
    if matches!(usage, "Key exchange" | "VPN" | "SSH" | "Encryption or signing")
        || (usage == "Data encryption" && !weak)
        // An RSA or (EC)DH key pair can protect data in transit, so its generation carries the same exposure.
        || (usage == "Key generation" && matches!(family, "RSA" | "ECDH" | "DH"))
        || (usage == "Library" && family != "SHA-1")
    {
        return Some("hndl");
    }
    if usage == "Code signing" || usage == "Certificate" {
        return Some("longlived");
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub fn priority_of(
    algo: &str,
    usage: &str,
    production: bool,
    internet: bool,
    _env: &str,
    data_class: &str,
    criticality: &str,
    weak_override: bool,
    fix_available: bool,
) -> Option<Priority> {
    let family = family_of(algo);
    if !matches!(
        family,
        "RSA" | "ECDSA" | "ECDH" | "DH" | "EdDSA" | "DSA" | "3DES" | "SHA-1" | "MD5"
    ) {
        return None;
    }
    let w = Weights::default();
    let weak = weak_override || is_weak(algo);
    let ek = exposure_kind(usage, family, weak);
    let sensitive = matches!(
        data_class,
        "Financial" | "Credentials" | "Secret" | "PII" | "Confidential"
    );
    let critical = criticality == "Critical";
    let mut factors = vec![
        Factor {
            key: "prod".into(),
            label: "Production environment".into(),
            on: production,
            weight: w.prod,
            why: if production {
                "Running in production".into()
            } else {
                "Non-production".into()
            },
        },
        Factor {
            key: "internet".into(),
            label: "Internet-facing".into(),
            on: internet,
            weight: w.internet,
            why: if internet {
                "Reachable from the public internet".into()
            } else {
                "Internal network only".into()
            },
        },
        Factor {
            key: "exposure".into(),
            label: if ek == Some("longlived") {
                "Long-lived signatures".into()
            } else {
                "Harvest-now, decrypt-later exposure".into()
            },
            on: ek.is_some(),
            weight: w.exposure,
            why: match ek {
                Some("hndl") => "Traffic recorded today can be decrypted once a CRQC exists".into(),
                Some("longlived") => "Signatures must stay trustworthy for years".into(),
                _ => "Short-lived authentication only".into(),
            },
        },
        Factor {
            key: "sensitive".into(),
            label: format!("Sensitive data ({data_class})"),
            on: sensitive,
            weight: w.sensitive,
            why: format!("Classified {data_class}"),
        },
        Factor {
            key: "critical".into(),
            label: "Critical business service".into(),
            on: critical,
            weight: w.critical,
            why: format!("Business criticality: {criticality}"),
        },
        Factor {
            key: "available".into(),
            label: "PQC fix available now".into(),
            on: fix_available,
            weight: w.available,
            why: if fix_available {
                "In-house or vendor-ready".into()
            } else {
                "Blocked on vendor/ecosystem".into()
            },
        },
        Factor {
            key: "weak".into(),
            label: "Classically weak today".into(),
            on: weak,
            weight: w.weak,
            why: if weak {
                "Already below the classical security baseline".into()
            } else {
                "Meets the classical baseline today".into()
            },
        },
    ];
    let mut score = 0u16;
    for f in &mut factors {
        if f.on {
            score += f.weight as u16;
        }
    }
    let score = score.min(100) as u8;
    let tier = if score >= TIER_CRITICAL {
        "Critical"
    } else if score >= TIER_HIGH {
        "High"
    } else if score >= TIER_MEDIUM {
        "Medium"
    } else {
        "Low"
    };
    Some(Priority {
        score,
        tier: tier.into(),
        factors,
    })
}

pub fn target_for(usage: &str, algo: &str) -> &'static str {
    target_algo(usage, family_of(algo))
}

pub fn recommend(algo: &str, usage: &str, internet: bool) -> Recommendation {
    let target = target_for(usage, algo).to_string();
    let readiness = if internet && usage == "Certificate" {
        "Track dependency"
    } else if matches!(usage, "Key exchange" | "SSH" | "VPN") {
        "Pilot"
    } else {
        "Ready now"
    };
    Recommendation {
        current: algo.into(),
        target: target.clone(),
        readiness: readiness.into(),
        why: format!(
            "Replace quantum-vulnerable {algo} ({usage}) with {target} per NIST FIPS 203/204."
        ),
        verify: vec![
            "Rescan the path after deploy".into(),
            "Capture before/after handshake or signature evidence".into(),
            "Confirm hybrid fallback for legacy clients if internet-facing".into(),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internet_prod_rsa_is_critical() {
        let p = priority_of(
            "RSA-2048",
            "Key exchange",
            true,
            true,
            "Production",
            "Financial",
            "Critical",
            false,
            true,
        )
        .unwrap();
        assert_eq!(p.tier, "Critical");
        assert!(p.score >= 85);
    }

    #[test]
    fn pqc_has_no_priority() {
        assert!(priority_of(
            "ML-KEM-768",
            "Key exchange",
            true,
            true,
            "Production",
            "Financial",
            "Critical",
            false,
            true,
        )
        .is_none());
    }

    #[test]
    fn recommend_key_exchange() {
        let r = recommend("RSA-2048", "Key exchange", true);
        assert_eq!(r.target, "X25519MLKEM768");
        assert_eq!(r.readiness, "Pilot");
    }
}
