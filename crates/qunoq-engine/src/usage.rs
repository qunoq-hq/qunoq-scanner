//! What a weak hash is used for, judged from the code around it.
//!
//! MD5 and SHA-1 are everywhere in healthy code bases as cache keys, ETags, checksums and file names. Those uses are
//! not a security problem, and reporting them buries the ones that are (password hashing, signatures, tokens).
//! This module reads the call's line, a few lines around it and the file path, and sorts each use into one of three
//! buckets. The engine reports security uses as findings, keeps clear non-security uses in the inventory only, and
//! reports the rest at low severity.

use once_cell::sync::Lazy;
use regex::Regex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashUse {
    /// Passwords, signatures, tokens, secrets: a real weakness.
    Security,
    /// Cache keys, ETags, checksums, IDs, or explicitly marked `usedforsecurity=False`.
    NonSecurity,
    /// Nothing in the code says either way.
    Unknown,
}

pub const PURPOSE_SECURITY: &str = "Hashing (security use)";
pub const PURPOSE_NON_SECURITY: &str = "Checksum or cache key";
pub const PURPOSE_UNKNOWN: &str = "Hashing";

impl HashUse {
    pub fn purpose(self) -> &'static str {
        match self {
            Self::Security => PURPOSE_SECURITY,
            Self::NonSecurity => PURPOSE_NON_SECURITY,
            Self::Unknown => PURPOSE_UNKNOWN,
        }
    }
}

pub fn is_weak_hash(algorithm: &str) -> bool {
    matches!(algorithm, "MD5" | "MD4" | "SHA-1" | "SHA1")
}

/// The developer said so: Python's `usedforsecurity=False`, OpenSSL/Go/Java "non-security" flags and the like.
static EXPLICIT_NON_SECURITY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)usedforsecurity\s*=\s*False|EVP_MD_CTX_FLAG_NON_FIPS_ALLOW|\bnosec\b|non[-_ ]?security|not (?:used )?for (?:cryptographic(?:al)? )?security|not (?:a )?(?:cryptographic|security)(?:ally)? (?:use|purpose)").unwrap()
});

/// Patterns that settle it even when security words share the line:
/// hashing a literal or a class name, reading a property of the hash object, or assigning straight to a checksum field.
static STRONG_NON_SECURITY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?ix)
        \b(?:md5|sha1|md5_file|sha1_file)\s*\(\s*(?:(?:static|self|parent)::class|__CLASS__|__FILE__|__METHOD__)\s*\)|
        \b(?:md5|sha1)\s*\(\s*'[^'$]*'\s*\)|\b(?:md5|sha1)\s*\(\s*"[^"$]*"\s*\)|
        hashlib\.(?:md5|sha1)\(\s*b?['"][^'"]*['"]\s*\)|
        (?:md5|sha1)\(\s*\)\s*\.\s*(?:block_size|digest_size|name)\b|
        (?:checksum|etag|cache_?key|content[-_]?md5|fingerprint)['"]?\s*(?:=>|:|=)\s*[^,;]{0,80}?(?:md5|sha1)"#,
    )
    .unwrap()
});

/// HMAC-MD5 and HMAC-SHA1 are not broken: HMAC does not rely on collision resistance.
static HMAC: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\bhmac|digestmod|digest_method").unwrap());

static SECURITY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?ix)
        pass(?:word|wd|phrase)|\bpwd\b|secret|credential|\bsalt\b|\bsalted|api_?key|private_?key|
        (?:\b|_)sign(?:ed|er|ing|ature)?(?:\b|_)|(?:\b|_)verif|tokens?(?:\b|_)|\botp\b|totp|hotp|nonce|
        (?:\b|_)auth(?:\b|_|enticat|oriz)|session_?id|
        \bcrypt\b|\bdigest_?auth|integrity_?check|tamper",
    )
    .unwrap()
});

static NON_SECURITY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?ix)
        cache|\betag\b|e_?tag|checksum|check_sum|content[-_]?md5|md5sum|sha1sum|fingerprint|dedup|
        file_?name|chunk|bucket|shard|partition|gravatar|\buuid|uuid[35]|\bgit\b|object_?id|
        \bcolou?r\b|placeholder|slug|anchor|\bhash_?id\b|cache_?key|lookup|memo|digest_size|block_size|
        content_?hash|asset_?hash|build_?id|module_?id|chunk_?id|\bjitter|sampl",
    )
    .unwrap()
});

static SECURITY_PATH: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(^|/)[^/]*(auth|passw|login|credential|crypt|secur|sign|token|session|hasher)[^/]*(/|$)")
        .unwrap()
});

static NON_SECURITY_PATH: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(^|/)[^/]*(cache|etag|checksum|asset|bundl|webpack|chunk)[^/]*(/|$)").unwrap()
});

/// Classify the hash call on `lines[idx]` (0-based) in the file at `path`.
pub fn classify(path: &str, lines: &[&str], idx: usize) -> HashUse {
    let line = lines.get(idx).copied().unwrap_or("");
    if EXPLICIT_NON_SECURITY.is_match(line)
        || HMAC.is_match(line)
        || STRONG_NON_SECURITY.is_match(line)
    {
        return HashUse::NonSecurity;
    }
    if SECURITY.is_match(line) {
        return HashUse::Security;
    }
    // A short window: the enclosing assignment or function name usually sits just above the call.
    let lo = idx.saturating_sub(3);
    let hi = (idx + 2).min(lines.len());
    let window = &lines[lo..hi];
    if window
        .iter()
        .any(|l| EXPLICIT_NON_SECURITY.is_match(l) || HMAC.is_match(l))
    {
        return HashUse::NonSecurity;
    }
    let sec = window.iter().any(|l| SECURITY.is_match(l));
    let non = window.iter().any(|l| NON_SECURITY.is_match(l)) || NON_SECURITY.is_match(line);
    match (sec, non) {
        (true, false) => HashUse::Security,
        (false, true) => HashUse::NonSecurity,
        // Both: the call's own line already said neither, so the path decides.
        _ if SECURITY_PATH.is_match(path) => HashUse::Security,
        _ if non || NON_SECURITY_PATH.is_match(path) => HashUse::NonSecurity,
        _ if sec => HashUse::Security,
        _ => HashUse::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(path: &str, code: &str) -> HashUse {
        let lines: Vec<&str> = code.lines().collect();
        let idx = lines
            .iter()
            .position(|l| l.contains("<-"))
            .expect("mark the call with <-");
        classify(path, &lines, idx)
    }

    #[test]
    fn security_uses() {
        assert_eq!(
            one(
                "app/user.php",
                "$this->attributes['password_hash'] = sha1($value); // <-"
            ),
            HashUse::Security
        );
        assert_eq!(one("django/contrib/auth/hashers.py", "    hash = hashlib.md5(force_bytes(salt) + force_bytes(password)).hexdigest() # <-"), HashUse::Security);
        assert_eq!(
            one(
                "lib/api.rb",
                "def sign(body)\n  OpenSSL::Digest::MD5.hexdigest(body + @secret) # <-\nend"
            ),
            HashUse::Security
        );
        assert_eq!(
            one(
                "actionpack/lib/action_controller/metal/http_authentication.rb",
                "ha2 = OpenSSL::Digest::MD5.hexdigest([method, uri].join(':')) # <-"
            ),
            HashUse::Security
        );
    }

    #[test]
    fn non_security_uses() {
        assert_eq!(
            one(
                "src/requests/auth.py",
                "return hashlib.md5(x, usedforsecurity=False).hexdigest() # <-"
            ),
            HashUse::NonSecurity
        );
        assert_eq!(
            classify(
                "authority/provisioner/collection.go",
                &[
                    "//nolint:gosec // not used for cryptographic security",
                    "sum := sha1.Sum([]byte(p.GetID()))"
                ],
                1
            ),
            HashUse::NonSecurity
        );
        assert_eq!(one("django/template/loaders/cached.py", "def cache_key(self, name):\n    return hashlib.sha1('|'.join(values).encode()).hexdigest() # <-"), HashUse::NonSecurity);
        assert_eq!(
            one(
                "tests/Cache/CacheFileStoreTest.php",
                "$hash = sha1('foo'); // <-"
            ),
            HashUse::NonSecurity
        );
        assert_eq!(
            one(
                "app/storage.rb",
                "checksum = OpenSSL::Digest::MD5.new(file.read).base64digest # <-"
            ),
            HashUse::NonSecurity
        );
        assert_eq!(
            one(
                "lib/etag.js",
                "res.setHeader('ETag', crypto.createHash('md5').update(body).digest('hex')) // <-"
            ),
            HashUse::NonSecurity
        );
        assert_eq!(
            one("src/sig.py", "mac = hmac.new(key, msg, hashlib.sha1) # <-"),
            HashUse::NonSecurity
        );
    }

    #[test]
    fn literals_properties_and_checksum_fields() {
        assert_eq!(
            one(
                "src/Illuminate/Auth/SessionGuard.php",
                "return 'login_'.$this->name.'_'.sha1(static::class); // <-"
            ),
            HashUse::NonSecurity
        );
        assert_eq!(
            one(
                "tests/utils_tests/test_crypto.py",
                r#"{"secret": "x" * hashlib.sha1().block_size}, # <-"#
            ),
            HashUse::NonSecurity
        );
        assert_eq!(
            one(
                "test/disk_controller_test.rb",
                "{ key: 'x', checksum: OpenSSL::Digest::MD5.base64digest(data) }, auth: true # <-"
            ),
            HashUse::NonSecurity
        );
        // The algorithm name is a literal, not the data: still decided by context.
        assert_eq!(
            one(
                "src/session.js",
                "const token = crypto.createHash('md5').update(secret).digest('hex') // <-"
            ),
            HashUse::Security
        );
        assert_eq!(
            one("src/pw.php", "$h = sha1($password); // <-"),
            HashUse::Security
        );
    }

    #[test]
    fn words_that_only_look_like_security() {
        assert_eq!(
            one(
                "src/nlp.py",
                "for tok in tokenize(text): h = hashlib.md5(tok) # <-"
            ),
            HashUse::Unknown
        );
        assert_eq!(
            one(
                "src/ui.py",
                "design_id = hashlib.md5(name).hexdigest() # <-"
            ),
            HashUse::Unknown
        );
    }

    #[test]
    fn unknown_uses() {
        assert_eq!(
            one(
                "src/util.js",
                "const h = createHash('md5'); // <-\nh.update(data);"
            ),
            HashUse::Unknown
        );
    }
}
