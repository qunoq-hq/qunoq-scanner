//! SSH server algorithm inventory from the unencrypted KEXINIT message. No authentication is attempted.

use crate::{connect, grade, issue, Issue, ProbeError, Severity};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshReport {
    pub target: String,
    pub host: String,
    pub port: u16,
    pub address: String,
    pub banner: String,
    pub kex: Vec<String>,
    pub host_keys: Vec<String>,
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
    pub pq_kex: Vec<String>,
    pub issues: Vec<Issue>,
    pub score: u8,
    pub grade: String,
}

const CLIENT_BANNER: &[u8] = b"SSH-2.0-qunoq_scanner\r\n";

fn read_line<R: Read>(r: &mut R) -> std::io::Result<String> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    while out.len() < 1024 {
        r.read_exact(&mut b)?;
        if b[0] == b'\n' {
            break;
        }
        out.push(b[0]);
    }
    Ok(String::from_utf8_lossy(&out)
        .trim_end_matches('\r')
        .to_string())
}

fn name_list(buf: &[u8], pos: &mut usize) -> Result<Vec<String>, ProbeError> {
    let bad = || ProbeError::Protocol("malformed SSH KEXINIT".into());
    let len =
        u32::from_be_bytes(buf.get(*pos..*pos + 4).ok_or_else(bad)?.try_into().unwrap()) as usize;
    *pos += 4;
    let s = buf.get(*pos..*pos + len).ok_or_else(bad)?;
    *pos += len;
    Ok(String::from_utf8_lossy(s)
        .split(',')
        .filter(|x| !x.is_empty())
        .map(str::to_string)
        .collect())
}

/// Parse the KEXINIT payload (message type 20).
pub fn parse_kexinit(payload: &[u8]) -> Result<[Vec<String>; 4], ProbeError> {
    if payload.first() != Some(&20) {
        return Err(ProbeError::Protocol("server did not send KEXINIT".into()));
    }
    let mut pos = 17; // type byte + 16-byte cookie
    let kex = name_list(payload, &mut pos)?;
    let host_keys = name_list(payload, &mut pos)?;
    let enc_c2s = name_list(payload, &mut pos)?;
    let _enc_s2c = name_list(payload, &mut pos)?;
    let mac_c2s = name_list(payload, &mut pos)?;
    Ok([kex, host_keys, enc_c2s, mac_c2s])
}

pub fn is_pq_kex(name: &str) -> bool {
    name.starts_with("mlkem") || name.starts_with("sntrup") || name.contains("kyber")
}

pub fn assess(
    kex: &[String],
    host_keys: &[String],
    ciphers: &[String],
    macs: &[String],
) -> Vec<Issue> {
    let mut issues = Vec::new();
    let real_kex: Vec<&String> = kex
        .iter()
        .filter(|k| !k.starts_with("ext-info") && !k.starts_with("kex-strict"))
        .collect();
    if !real_kex.iter().any(|k| is_pq_kex(k)) {
        issues.push(issue("ssh-no-pq-kex", Severity::High, "SSH key exchange is not post-quantum protected",
            "Upgrade to OpenSSH 9.9+ (or a server with mlkem768x25519-sha256) and list it first in KexAlgorithms. Recorded sessions are otherwise open to harvest-now-decrypt-later."));
    }
    let weak_kex: Vec<&str> = real_kex
        .iter()
        .filter(|k| k.ends_with("sha1") || k.contains("group1-"))
        .map(|k| k.as_str())
        .collect();
    if !weak_kex.is_empty() {
        issues.push(issue(
            "ssh-weak-kex",
            Severity::Medium,
            format!("Weak key exchange offered: {}", weak_kex.join(", ")),
            "Remove SHA-1 and 1024-bit Diffie-Hellman groups from KexAlgorithms.",
        ));
    }
    if host_keys.iter().any(|h| h == "ssh-dss") {
        issues.push(issue(
            "ssh-dsa-hostkey",
            Severity::High,
            "DSA host key offered (ssh-dss)",
            "Remove the DSA host key; use Ed25519 or RSA with rsa-sha2-512.",
        ));
    }
    if host_keys.iter().any(|h| h == "ssh-rsa") {
        issues.push(issue(
            "ssh-rsa-sha1",
            Severity::Medium,
            "RSA signatures with SHA-1 offered (ssh-rsa)",
            "Drop ssh-rsa from HostKeyAlgorithms; keep rsa-sha2-256 and rsa-sha2-512.",
        ));
    }
    let weak_ciphers: Vec<&str> = ciphers
        .iter()
        .filter(|c| {
            c.contains("cbc")
                || c.starts_with("arcfour")
                || c.starts_with("3des")
                || c.starts_with("blowfish")
        })
        .map(|c| c.as_str())
        .collect();
    if !weak_ciphers.is_empty() {
        issues.push(issue(
            "ssh-weak-cipher",
            Severity::Medium,
            format!("Legacy ciphers offered: {}", weak_ciphers.join(", ")),
            "Offer only chacha20-poly1305@openssh.com and AES-GCM or AES-CTR.",
        ));
    }
    let weak_macs: Vec<&str> = macs
        .iter()
        .filter(|m| {
            m.contains("md5") || m.ends_with("-96") || *m == "hmac-sha1" || m.starts_with("umac-64")
        })
        .map(|m| m.as_str())
        .collect();
    if !weak_macs.is_empty() {
        issues.push(issue(
            "ssh-weak-mac",
            Severity::Low,
            format!("Weak MACs offered: {}", weak_macs.join(", ")),
            "Offer only hmac-sha2-256-etm and hmac-sha2-512-etm (or umac-128-etm).",
        ));
    }
    if !host_keys.is_empty() {
        issues.push(issue(
            "ssh-classical-hostkey",
            Severity::Info,
            "Host keys are classical (no post-quantum SSH host keys are standardized yet)",
            "Nothing to do today. Track ML-DSA host key support in your SSH server.",
        ));
    }
    issues
}

pub fn probe(target: &str, timeout: Duration) -> Result<SshReport, ProbeError> {
    let (host, port) = crate::parse_target(target, 22)?;
    let (mut s, addr) = connect(&host, port, timeout)?;
    s.write_all(CLIENT_BANNER)
        .map_err(|e| ProbeError::Connect(target.into(), e))?;
    let io = |e: std::io::Error| ProbeError::Protocol(format!("{target}: {e}"));
    // Servers may send other lines before the version string (RFC 4253 section 4.2).
    let mut banner = String::new();
    for _ in 0..20 {
        let line = read_line(&mut s).map_err(io)?;
        if line.starts_with("SSH-") {
            banner = line;
            break;
        }
    }
    if banner.is_empty() {
        return Err(ProbeError::Protocol(format!(
            "{target} did not answer with an SSH banner"
        )));
    }
    let mut len = [0u8; 4];
    s.read_exact(&mut len).map_err(io)?;
    let len = u32::from_be_bytes(len) as usize;
    if !(5..=65536).contains(&len) {
        return Err(ProbeError::Protocol(format!(
            "{target}: unexpected SSH packet length {len}"
        )));
    }
    let mut pkt = vec![0u8; len];
    s.read_exact(&mut pkt).map_err(io)?;
    let pad = pkt[0] as usize;
    let payload = pkt
        .get(1..len.saturating_sub(pad))
        .ok_or_else(|| ProbeError::Protocol("bad padding".into()))?;
    let [kex, host_keys, ciphers, macs] = parse_kexinit(payload)?;
    let issues = assess(&kex, &host_keys, &ciphers, &macs);
    let (score, g) = grade(&issues);
    Ok(SshReport {
        target: target.into(),
        host,
        port,
        address: addr.ip().to_string(),
        banner,
        pq_kex: kex.iter().filter(|k| is_pq_kex(k)).cloned().collect(),
        kex,
        host_keys,
        ciphers,
        macs,
        issues,
        score,
        grade: g.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn kexinit(lists: [&str; 10]) -> Vec<u8> {
        let mut p = vec![20u8];
        p.extend_from_slice(&[7u8; 16]);
        for l in lists {
            p.extend_from_slice(&(l.len() as u32).to_be_bytes());
            p.extend_from_slice(l.as_bytes());
        }
        p.extend_from_slice(&[0, 0, 0, 0, 0]);
        p
    }

    #[test]
    fn assesses_modern_and_legacy() {
        let v = |s: &str| s.split(',').map(str::to_string).collect::<Vec<_>>();
        let modern = assess(
            &v("mlkem768x25519-sha256,curve25519-sha256"),
            &v("ssh-ed25519"),
            &v("aes256-gcm@openssh.com"),
            &v("hmac-sha2-256-etm@openssh.com"),
        );
        assert_eq!(grade(&modern), (100, "A"));
        let legacy = assess(
            &v("diffie-hellman-group1-sha1,curve25519-sha256"),
            &v("ssh-rsa,ssh-dss"),
            &v("aes128-cbc"),
            &v("hmac-md5"),
        );
        assert!(legacy.iter().any(|i| i.id == "ssh-no-pq-kex"));
        assert!(legacy.iter().any(|i| i.id == "ssh-dsa-hostkey"));
        assert_eq!(grade(&legacy).1, "F");
    }

    #[test]
    fn probes_a_local_fake_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let payload = kexinit([
            "sntrup761x25519-sha512@openssh.com,curve25519-sha256",
            "ssh-ed25519,rsa-sha2-512",
            "chacha20-poly1305@openssh.com",
            "chacha20-poly1305@openssh.com",
            "hmac-sha2-256-etm@openssh.com",
            "hmac-sha2-256-etm@openssh.com",
            "none",
            "none",
            "",
            "",
        ]);
        std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            c.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").unwrap();
            let pad = 4u8;
            let len = (payload.len() + 1 + pad as usize) as u32;
            c.write_all(&len.to_be_bytes()).unwrap();
            c.write_all(&[pad]).unwrap();
            c.write_all(&payload).unwrap();
            c.write_all(&[0u8; 4]).unwrap();
            let mut sink = [0u8; 64];
            let _ = c.read(&mut sink);
        });
        let r = probe(&format!("127.0.0.1:{port}"), Duration::from_secs(3)).unwrap();
        assert_eq!(r.banner, "SSH-2.0-OpenSSH_9.6");
        assert_eq!(r.pq_kex, vec!["sntrup761x25519-sha512@openssh.com"]);
        assert_eq!(r.grade, "A");
    }
}
