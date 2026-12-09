//! TLS endpoint probe: protocol versions, key exchange (post-quantum hybrid or not), certificate key and
//! expiry, and HSTS. Uses ordinary client handshakes only.

use crate::{connect, grade, issue, Issue, ProbeError, Severity};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use x509_parser::prelude::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    /// "RSA-2048", "ECDSA-P256", "Ed25519", "ML-DSA-65", ...
    pub key: String,
    pub signature: String,
    pub not_after: String,
    pub days_to_expiry: i64,
    pub self_signed: bool,
    /// Whether the chain verifies against the public web roots (Mozilla's list).
    pub publicly_trusted: bool,
    pub trust_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hsts {
    pub present: bool,
    pub max_age: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsReport {
    pub target: String,
    pub host: String,
    pub port: u16,
    pub address: String,
    /// Protocol and cipher a modern client gets.
    pub protocol: Option<String>,
    pub cipher: Option<String>,
    /// Key exchange group a modern client gets, e.g. "X25519MLKEM768" or "X25519".
    pub key_exchange: Option<String>,
    /// The server completes a handshake using the X25519MLKEM768 hybrid.
    pub pq_hybrid: bool,
    /// Versions the server accepted, newest first.
    pub versions: Vec<String>,
    pub certificate: Option<CertInfo>,
    pub hsts: Option<Hsts>,
    pub issues: Vec<Issue>,
    pub score: u8,
    pub grade: String,
}

/// Records whether the chain is publicly trusted, then accepts it: the probe observes, it does not trust.
#[derive(Debug)]
struct Recording {
    inner: Arc<WebPkiServerVerifier>,
    verdict: Arc<Mutex<Option<Result<(), String>>>>,
}

impl ServerCertVerifier for Recording {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let r = self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now);
        *self.verdict.lock().unwrap() = Some(r.map(|_| ()).map_err(|e| e.to_string()));
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(m, c, d)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

struct Handshake {
    protocol: Option<String>,
    cipher: Option<String>,
    group: Option<String>,
    certs: Vec<CertificateDer<'static>>,
    verdict: Option<Result<(), String>>,
    hsts: Option<Hsts>,
}

fn provider(groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = groups.to_vec();
    Arc::new(p)
}

fn handshake(
    host: &str,
    port: u16,
    timeout: Duration,
    groups: &[&'static dyn SupportedKxGroup],
    versions: &[&'static rustls::SupportedProtocolVersion],
    fetch_hsts: bool,
) -> Result<Handshake, ProbeError> {
    let prov = provider(groups);
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), prov.clone())
        .build()
        .map_err(|e| ProbeError::Protocol(e.to_string()))?;
    let verdict = Arc::new(Mutex::new(None));
    let config = ClientConfig::builder_with_provider(prov)
        .with_protocol_versions(versions)
        .map_err(|e| ProbeError::Protocol(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Recording {
            inner,
            verdict: verdict.clone(),
        }))
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string())
        .map_err(|_| ProbeError::Target(format!("invalid host name {host}")))?;
    let mut conn = ClientConnection::new(Arc::new(config), name)
        .map_err(|e| ProbeError::Protocol(e.to_string()))?;
    let (mut sock, _) = connect(host, port, timeout)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)
            .map_err(|e| ProbeError::Protocol(e.to_string()))?;
    }
    let hsts = if fetch_hsts {
        read_hsts(&mut conn, &mut sock, host)
    } else {
        None
    };
    let verdict = verdict.lock().unwrap().clone();
    Ok(Handshake {
        protocol: conn.protocol_version().map(version_name),
        cipher: conn
            .negotiated_cipher_suite()
            .map(|s| format!("{:?}", s.suite())),
        group: conn
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name())),
        certs: conn
            .peer_certificates()
            .map(|c| c.iter().map(|d| d.clone().into_owned()).collect())
            .unwrap_or_default(),
        verdict,
        hsts,
    })
}

fn version_name(v: rustls::ProtocolVersion) -> String {
    match v {
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3".into(),
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2".into(),
        other => format!("{other:?}"),
    }
}

fn read_hsts(conn: &mut ClientConnection, sock: &mut TcpStream, host: &str) -> Option<Hsts> {
    let mut stream = rustls::Stream::new(conn, sock);
    let req = format!(
        "HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: qunoq-scanner\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while buf.len() < 32 * 1024 {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    if !text.starts_with("HTTP/") {
        return None;
    }
    let header = text.lines().find(|l| {
        l.to_ascii_lowercase()
            .starts_with("strict-transport-security:")
    });
    Some(match header {
        None => Hsts {
            present: false,
            max_age: None,
        },
        Some(h) => {
            let lower = h.to_ascii_lowercase();
            let max_age = lower
                .split("max-age=")
                .nth(1)
                .and_then(|r| {
                    r.trim_matches('"')
                        .split(|c: char| !c.is_ascii_digit())
                        .next()
                })
                .and_then(|n| n.parse().ok());
            Hsts {
                present: true,
                max_age,
            }
        }
    })
}

/// Does the server accept a TLS 1.0 (0x0301) or 1.1 (0x0302) ClientHello? Built by hand because modern
/// TLS libraries refuse to speak these versions at all.
fn accepts_legacy(host: &str, port: u16, version: u16, timeout: Duration) -> bool {
    let Ok((mut s, _)) = connect(host, port, timeout) else {
        return false;
    };
    let hello = legacy_client_hello(host, version);
    if s.write_all(&hello).is_err() {
        return false;
    }
    let mut head = [0u8; 11];
    if s.read_exact(&mut head).is_err() {
        return false;
    }
    // Record type handshake, handshake type ServerHello, server version equal to the one offered.
    head[0] == 0x16 && head[5] == 0x02 && u16::from_be_bytes([head[9], head[10]]) == version
}

fn legacy_client_hello(host: &str, version: u16) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&version.to_be_bytes());
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for i in 0..32u8 {
        body.push((seed >> (i % 16)) as u8 ^ i.wrapping_mul(31));
    }
    body.push(0); // no session id
    let suites: [u16; 10] = [
        0xc014, 0xc013, 0xc00a, 0xc009, 0x0039, 0x0033, 0x0035, 0x002f, 0x000a, 0x00ff,
    ];
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]); // null compression
    let mut ext = Vec::new();
    if host.parse::<std::net::IpAddr>().is_err() {
        let h = host.as_bytes();
        ext.extend_from_slice(&[0, 0]);
        ext.extend_from_slice(&((h.len() + 5) as u16).to_be_bytes());
        ext.extend_from_slice(&((h.len() + 3) as u16).to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&(h.len() as u16).to_be_bytes());
        ext.extend_from_slice(h);
    }
    ext.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x18]); // groups P-256, P-384
    ext.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]); // uncompressed points
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut hs = vec![0x01];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn oid_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.3.101.112" => "Ed25519",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        _ => return None,
    })
}

pub fn cert_info(der: &[u8], verdict: Option<Result<(), String>>) -> Option<CertInfo> {
    let (_, cert) = parse_x509_certificate(der).ok()?;
    let spki = &cert.tbs_certificate.subject_pki;
    let alg = spki.algorithm.algorithm.to_id_string();
    let key = match alg.as_str() {
        "1.2.840.113549.1.1.1" => match spki.parsed() {
            Ok(x509_parser::public_key::PublicKey::RSA(k)) => format!("RSA-{}", k.key_size()),
            _ => "RSA".into(),
        },
        "1.2.840.10045.2.1" => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| o.to_id_string());
            match curve.as_deref() {
                Some("1.2.840.10045.3.1.7") => "ECDSA-P256".into(),
                Some("1.3.132.0.34") => "ECDSA-P384".into(),
                Some("1.3.132.0.35") => "ECDSA-P521".into(),
                _ => "ECDSA".into(),
            }
        }
        other => oid_name(other)
            .map(str::to_string)
            .unwrap_or_else(|| other.to_string()),
    };
    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let not_after = cert.validity().not_after.timestamp();
    let now = chrono::Utc::now().timestamp();
    let (trusted, trust_error) = match verdict {
        Some(Ok(())) => (true, None),
        Some(Err(e)) => (false, Some(e)),
        None => (false, None),
    };
    Some(CertInfo {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        key,
        signature: oid_name(&sig_oid).map(str::to_string).unwrap_or(sig_oid),
        not_after: chrono::DateTime::from_timestamp(not_after, 0)
            .map(|d| d.to_rfc3339())
            .unwrap_or_default(),
        days_to_expiry: (not_after - now).div_euclid(86_400),
        self_signed: cert.subject() == cert.issuer(),
        publicly_trusted: trusted,
        trust_error,
    })
}

pub struct AssessInput<'a> {
    pub pq_hybrid: bool,
    pub versions: &'a [String],
    pub cert: Option<&'a CertInfo>,
    pub hsts: Option<&'a Hsts>,
}

/// Same rules and weights as the domain check on qunoq.com, plus a public-trust note.
pub fn assess(p: &AssessInput) -> Vec<Issue> {
    let mut out = Vec::new();
    if !p.pq_hybrid {
        out.push(issue("no-hybrid-kex", Severity::High, "Key exchange is not post-quantum protected",
            "Enable the X25519MLKEM768 hybrid group (OpenSSL 3.5+, BoringSSL, Go 1.24+, recent CDNs). Recorded traffic is otherwise open to harvest-now-decrypt-later."));
    }
    let legacy: Vec<&str> = p
        .versions
        .iter()
        .filter(|v| *v == "TLSv1" || *v == "TLSv1.1")
        .map(|v| v.as_str())
        .collect();
    if !legacy.is_empty() {
        out.push(issue(
            "legacy-tls",
            Severity::High,
            format!("Legacy protocol accepted: {}", legacy.join(", ")),
            "Set the minimum protocol to TLS 1.2 and prefer TLS 1.3.",
        ));
    }
    if !p.versions.iter().any(|v| v == "TLSv1.3") {
        out.push(issue(
            "no-tls13",
            Severity::Medium,
            "TLS 1.3 is not offered",
            "Enable TLS 1.3; hybrid post-quantum key exchange needs it.",
        ));
    }
    if let Some(c) = p.cert {
        if c.days_to_expiry < 0 {
            out.push(issue(
                "cert-expired",
                Severity::High,
                "Certificate has expired",
                "Renew the certificate now.",
            ));
        } else if c.days_to_expiry < 14 {
            out.push(issue(
                "cert-expiring",
                Severity::Medium,
                format!("Certificate expires in {} days", c.days_to_expiry),
                "Renew the certificate and automate renewal (ACME).",
            ));
        }
        if c.self_signed {
            out.push(issue("self-signed", Severity::Medium, "Certificate is self-signed", "Use a certificate from a trusted CA (or your internal CA) so clients can verify the chain."));
        } else if !c.publicly_trusted {
            out.push(issue("untrusted-chain", Severity::Low, "Chain does not verify against public roots",
                "Expected for an internal CA. For a public service, serve the full chain from a public CA and check the host name."));
        }
        if let Some(bits) = c
            .key
            .strip_prefix("RSA-")
            .and_then(|b| b.parse::<u32>().ok())
        {
            if bits < 2048 {
                out.push(issue("weak-rsa", Severity::High, format!("Certificate key is {}", c.key), "Reissue with at least RSA-3072 or ECDSA P-256 today, then move to ML-DSA when your CA supports it."));
            } else {
                out.push(issue("classical-cert", Severity::Low, format!("Certificate key is {} (quantum-vulnerable signature)", c.key), "Plan to move to ML-DSA certificates when public CAs issue them; no action is possible for most sites yet."));
            }
        } else if !c.key.starts_with("ML-DSA") {
            out.push(issue("classical-cert", Severity::Low, format!("Certificate key is {} (quantum-vulnerable signature)", c.key), "Plan to move to ML-DSA certificates when public CAs issue them; no action is possible for most sites yet."));
        }
    }
    match p.hsts {
        Some(h) if !h.present => out.push(issue(
            "no-hsts",
            Severity::Low,
            "No Strict-Transport-Security header",
            "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.",
        )),
        Some(h) if h.max_age.unwrap_or(0) < 15_552_000 => out.push(issue(
            "short-hsts",
            Severity::Info,
            "HSTS max-age is under six months",
            "Raise max-age to at least 15552000 (one year is typical).",
        )),
        _ => {}
    }
    out
}

pub fn probe(target: &str, timeout: Duration) -> Result<TlsReport, ProbeError> {
    let (host, port) = crate::parse_target(target, 443)?;
    let (_, addr) = connect(&host, port, timeout)?;
    let all = aws_lc_rs::DEFAULT_KX_GROUPS;
    let both = &[&rustls::version::TLS13, &rustls::version::TLS12][..];
    let main = handshake(&host, port, timeout, all, both, port == 443);
    let main = match main {
        Ok(h) => h,
        Err(e) => {
            // A server that only speaks legacy TLS still deserves a report.
            let mut versions = Vec::new();
            for (v, name) in [(0x0302u16, "TLSv1.1"), (0x0301, "TLSv1")] {
                if accepts_legacy(&host, port, v, timeout) {
                    versions.push(name.to_string());
                }
            }
            if versions.is_empty() {
                return Err(e);
            }
            Handshake {
                protocol: versions.first().cloned(),
                cipher: None,
                group: None,
                certs: Vec::new(),
                verdict: None,
                hsts: None,
            }
        }
    };
    let mut pq_hybrid = main
        .group
        .as_deref()
        .map(|g| g.contains("MLKEM"))
        .unwrap_or(false);
    if !pq_hybrid && main.protocol.as_deref() == Some("TLSv1.3") {
        // The server may prefer a classical group while still supporting the hybrid: offer only the hybrid.
        pq_hybrid = handshake(
            &host,
            port,
            timeout,
            &[aws_lc_rs::kx_group::X25519MLKEM768],
            &[&rustls::version::TLS13],
            false,
        )
        .is_ok();
    }
    let mut versions = Vec::new();
    if main.protocol.as_deref() == Some("TLSv1.3") {
        versions.push("TLSv1.3".to_string());
        if handshake(&host, port, timeout, all, &[&rustls::version::TLS12], false).is_ok() {
            versions.push("TLSv1.2".to_string());
        }
    } else if main.protocol.as_deref() == Some("TLSv1.2") {
        versions.push("TLSv1.2".to_string());
    }
    for (v, name) in [(0x0302u16, "TLSv1.1"), (0x0301, "TLSv1")] {
        if !versions.iter().any(|x| x == name) && accepts_legacy(&host, port, v, timeout) {
            versions.push(name.to_string());
        }
    }
    let certificate = main
        .certs
        .first()
        .and_then(|c| cert_info(c.as_ref(), main.verdict.clone()));
    let issues = assess(&AssessInput {
        pq_hybrid,
        versions: &versions,
        cert: certificate.as_ref(),
        hsts: main.hsts.as_ref(),
    });
    let (score, g) = grade(&issues);
    Ok(TlsReport {
        target: target.into(),
        host,
        port,
        address: addr.ip().to_string(),
        protocol: main.protocol,
        cipher: main.cipher,
        key_exchange: main.group,
        pq_hybrid,
        versions,
        certificate,
        hsts: main.hsts,
        issues,
        score,
        grade: g.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modern_site_grades_a() {
        let cert = CertInfo {
            subject: "CN=a".into(),
            issuer: "CN=b".into(),
            key: "ECDSA-P256".into(),
            signature: "ecdsa-with-SHA256".into(),
            not_after: String::new(),
            days_to_expiry: 60,
            self_signed: false,
            publicly_trusted: true,
            trust_error: None,
        };
        let v = vec!["TLSv1.3".to_string(), "TLSv1.2".to_string()];
        let issues = assess(&AssessInput {
            pq_hybrid: true,
            versions: &v,
            cert: Some(&cert),
            hsts: Some(&Hsts {
                present: true,
                max_age: Some(31_536_000),
            }),
        });
        assert_eq!(grade(&issues), (95, "A"));
        let issues = assess(&AssessInput {
            pq_hybrid: false,
            versions: &v,
            cert: Some(&cert),
            hsts: None,
        });
        assert_eq!(grade(&issues).1, "C");
    }

    #[test]
    fn legacy_hello_is_well_formed() {
        let h = legacy_client_hello("example.com", 0x0301);
        assert_eq!(&h[..3], &[0x16, 0x03, 0x01]);
        assert_eq!(u16::from_be_bytes([h[3], h[4]]) as usize, h.len() - 5);
        assert_eq!(h[5], 0x01);
    }
}
