//! Read-only network probes for post-quantum readiness.
//!
//! - [`tls::probe`] connects to a TLS endpoint, completes ordinary handshakes and reports the protocol,
//!   key exchange (including the X25519MLKEM768 hybrid), certificate key and expiry.
//! - [`ssh::probe`] reads an SSH server's banner and its public algorithm lists. It never authenticates.
//!
//! Both send only what any client sends when it connects. Probe only systems you own or are allowed to test.

pub mod ssh;
pub mod tls;

use serde::{Deserialize, Serialize};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }
    fn penalty(self) -> u32 {
        match self {
            Self::High => 25,
            Self::Medium => 12,
            Self::Low => 5,
            Self::Info => 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Issue {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    pub fix: String,
}

pub(crate) fn issue(
    id: &str,
    severity: Severity,
    title: impl Into<String>,
    fix: impl Into<String>,
) -> Issue {
    Issue {
        id: id.into(),
        severity,
        title: title.into(),
        fix: fix.into(),
    }
}

/// Endpoint grade: 100 minus a fixed penalty per issue. Matches the domain check on qunoq.com.
pub fn grade(issues: &[Issue]) -> (u8, &'static str) {
    let penalty: u32 = issues.iter().map(|i| i.severity.penalty()).sum();
    let score = 100u32.saturating_sub(penalty) as u8;
    let letter = match score {
        90..=255 => "A",
        75..=89 => "B",
        60..=74 => "C",
        40..=59 => "D",
        _ => "F",
    };
    (score, letter)
}

#[derive(Debug, thiserror::Error)]
pub enum ProbeError {
    #[error("{0}")]
    Target(String),
    #[error("could not connect to {0}: {1}")]
    Connect(String, std::io::Error),
    #[error("{0}")]
    Protocol(String),
}

/// Split "host", "host:port", "[v6]:port" or "https://host/path" into host and port.
pub fn parse_target(raw: &str, default_port: u16) -> Result<(String, u16), ProbeError> {
    let mut s = raw.trim();
    for scheme in ["https://", "http://", "ssh://", "tls://"] {
        if let Some(rest) = s.strip_prefix(scheme) {
            s = rest;
        }
    }
    let s = s.split('/').next().unwrap_or(s);
    let s = s.rsplit_once('@').map(|(_, h)| h).unwrap_or(s);
    if s.is_empty() {
        return Err(ProbeError::Target(format!("empty target: {raw:?}")));
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| ProbeError::Target(format!("bad IPv6 target: {raw}")))?;
        let port = after
            .strip_prefix(':')
            .map(|p| p.parse())
            .transpose()
            .map_err(|_| ProbeError::Target(format!("bad port in {raw}")))?;
        return Ok((host.to_string(), port.unwrap_or(default_port)));
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => {
            let port = p
                .parse()
                .map_err(|_| ProbeError::Target(format!("bad port in {raw}")))?;
            Ok((h.to_string(), port))
        }
        _ => Ok((s.to_string(), default_port)),
    }
}

pub(crate) fn connect(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<(TcpStream, SocketAddr), ProbeError> {
    let label = format!("{host}:{port}");
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| ProbeError::Connect(label.clone(), e))?
        .collect();
    let mut last = std::io::Error::new(std::io::ErrorKind::NotFound, "no addresses");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                s.set_read_timeout(Some(timeout)).ok();
                s.set_write_timeout(Some(timeout)).ok();
                return Ok((s, addr));
            }
            Err(e) => last = e,
        }
    }
    Err(ProbeError::Connect(label, last))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        assert_eq!(
            parse_target("example.com", 443).unwrap(),
            ("example.com".into(), 443)
        );
        assert_eq!(
            parse_target("example.com:8443", 443).unwrap(),
            ("example.com".into(), 8443)
        );
        assert_eq!(
            parse_target("https://example.com/login", 443).unwrap(),
            ("example.com".into(), 443)
        );
        assert_eq!(parse_target("[::1]:22", 22).unwrap(), ("::1".into(), 22));
        assert_eq!(
            parse_target("git@github.com", 22).unwrap(),
            ("github.com".into(), 22)
        );
        assert!(parse_target("", 443).is_err());
    }

    #[test]
    fn grading() {
        assert_eq!(grade(&[]), (100, "A"));
        let i = |s| issue("x", s, "t", "f");
        assert_eq!(grade(&[i(Severity::High)]), (75, "B"));
        assert_eq!(
            grade(&[i(Severity::High), i(Severity::Medium), i(Severity::Low)]),
            (58, "D")
        );
    }
}
