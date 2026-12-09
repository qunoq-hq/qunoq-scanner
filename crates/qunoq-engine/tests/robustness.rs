//! The scanner reads arbitrary files from arbitrary repositories. None of them may crash it.
//! Deterministic pseudo-random inputs built from the pieces parsers trip on: quotes, comment markers,
//! docstring delimiters, multi-byte characters, CRLF, NUL bytes and very long lines.

use qunoq_engine::detect::{block_comment_lines, detect_in_file};
use qunoq_engine::{scan_path, ScanOptions};

const PIECES: &[&str] = &[
    "\"",
    "'",
    "`",
    "\\",
    "/*",
    "*/",
    "//",
    "#",
    "\"\"\"",
    "'''",
    "=begin",
    "=end",
    "\n",
    "\r\n",
    "\0",
    "—",
    "©",
    "’",
    "ü",
    "←",
    "日本",
    "🙂",
    "\u{feff}",
    " ",
    "\t",
    "RSA",
    "ECDSA",
    "md5(",
    "sha1(\"x\")",
    "hashlib.md5(",
    "crypto.createHash('md5')",
    "KeyPairGenerator.getInstance(\"RSA\")",
    "ec.generate_private_key(",
    "-----BEGIN CERTIFICATE-----",
    "-----END CERTIFICATE-----",
    "crypto_sign_keypair(",
    "#include <sodium.h>",
    "password",
    "cache",
    "usedforsecurity=False",
    "TLSv1",
    "ssl_protocols",
    "(",
    ")",
    "{",
    "}",
    ";",
    "=",
];

const EXTENSIONS: &[&str] = &[
    "py", "js", "ts", "go", "rs", "java", "c", "h", "cpp", "rb", "php", "cs", "swift", "kt",
    "conf", "yaml", "toml", "json", "pem", "sh", "txt",
];

/// xorshift64*: small, deterministic, good enough to shuffle pieces.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn random_text(rng: &mut Rng) -> String {
    let n = 1 + rng.below(80);
    let mut s = String::new();
    for _ in 0..n {
        s.push_str(PIECES[rng.below(PIECES.len())]);
    }
    s
}

#[test]
fn detectors_never_panic_on_hostile_text() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for i in 0..4000 {
        let ext = EXTENSIONS[i % EXTENSIONS.len()];
        let path = format!("src/f{i}.{ext}");
        let text = random_text(&mut rng);
        let mask = block_comment_lines(&path, &text);
        assert!(
            mask.is_empty() || mask.len() == text.lines().count(),
            "{path}: mask length"
        );
        let _ = detect_in_file(&path, &text);
    }
}

#[test]
fn whole_scan_survives_odd_files() {
    let dir = tempfile::tempdir().unwrap();
    let w = |name: &str, bytes: &[u8]| {
        let p = dir.path().join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    };
    w("empty.py", b"");
    w(
        "invalid_utf8.py",
        &[0x66, 0x6f, 0xff, 0xfe, 0x0a, 0x6d, 0x64, 0x35, 0x28],
    );
    w(
        "crlf.c",
        b"/* RSA\r\n */\r\nRSA_generate_key_ex(r, 2048, e, NULL);\r\n",
    );
    w(
        "bom.js",
        "\u{feff}const k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });".as_bytes(),
    );
    w(
        "long_line.js",
        format!(
            "const x = '{}'; crypto.createHash('md5');",
            "a".repeat(200_000)
        )
        .as_bytes(),
    );
    w(
        "unclosed.py",
        b"\"\"\"never closed\nfrom cryptography.hazmat.primitives.asymmetric import ec\n",
    );
    w("nul.txt", b"RSA\0\0\0ECDSA\0");
    w(
        "bad.pem",
        b"-----BEGIN CERTIFICATE-----\nnot base64 at all !!!\n-----END CERTIFICATE-----\n",
    );
    w("deep/a/b/c/d/e/f/g/h/i/j/k.go", b"import \"crypto/rsa\"\n");
    let result = scan_path(dir.path(), &ScanOptions::default()).unwrap();
    assert!(result.files_scanned >= 8);
    // The real uses are still found.
    for path in ["crlf.c", "bom.js", "deep/a/b/c/d/e/f/g/h/i/j/k.go"] {
        assert!(
            result.assets.iter().any(|a| a.path == path),
            "missed {path}"
        );
    }
}
