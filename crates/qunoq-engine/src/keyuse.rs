//! What an RSA key is for, judged from the rest of its file.
//!
//! A line that generates or loads an RSA key (`KeyPairGenerator.getInstance("RSA")`, `KeyFactory.getInstance("RSA")`,
//! `forge.pki.rsa.generateKeyPair(2048)`) doesn't say whether the key encrypts or signs, and the fix differs: ML-KEM
//! for encryption and key exchange, ML-DSA for signatures and certificates. When the file issues certificates, or
//! signs, and never encrypts or agrees keys with RSA, the key is a certificate or signing key and is labelled so.
//! A file that does both, or neither, keeps the line's own label.

use once_cell::sync::Lazy;
use regex::Regex;

use crate::model::CryptoAsset;

/// Labels a line can get when it shows an RSA key but not its use.
const AMBIGUOUS: &[&str] = &["Key generation", "Encryption or signing"];

/// The file creates or signs X.509 certificates or requests.
static ISSUES_CERTIFICATES: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?x)
        \bcreateCertificat(?:e|ionRequest)\s*\(                       # node-forge pki.createCertificate
        | \bX509v[13]CertificateBuilder\b | \bPKCS10CertificationRequestBuilder\b   # Bouncy Castle
        | \bx509\.CreateCertificate(?:Request)?\s*\(                  # Go
        | \bx509\.CertificateBuilder\s*\( | \bx509\.CertificateSigningRequestBuilder\s*\(   # Python cryptography
        | \bnew\s+CertificateRequest\s*\( | \bCreateSelfSigned\s*\(  # .NET
        | \bX509_(?:REQ_)?sign\s*\(                                   # OpenSSL
        | \bselfsigned\.generate\s*\(                                 # npm selfsigned
        | \bcrypto\.X509(?:Req)?\s*\(\s*\)                            # pyOpenSSL
        | \b\w*(?:cert|Cert|csr|Csr|CSR|crt|Crt)\w*\.sign\s*\(        # cert.sign(key, ...) in forge, Ruby, pyOpenSSL
        ",
    )
    .unwrap()
});

/// The file signs or verifies signatures.
static SIGNS: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?x)
        \bSignature\.getInstance\s*\( | \.initSign\s*\( | \.initVerify\s*\( | \w+with(?:RSA|ECDSA)\b   # Java
        | \bcreate(?:Sign|Verify)\s*\( | \bcrypto\.(?:sign|verify)\s*\( | \bsubtle\.(?:sign|verify)\s*\(   # Node
        | RSASSA-PKCS1-v1_5 | RSA-PSS | ["'](?:RS|PS)(?:256|384|512)["'] | \bjwt\.sign\s*\(  # WebCrypto, JWS
        | \b(?:Sign|Verify)(?:PKCS1v15|PSS)\s*\(                       # Go
        | \b(?:Sign|Verify)(?:Data|Hash)\s*\( | \bRSAPKCS1Signature(?:Formatter|Deformatter)\b | \b(?:Create|Verify)Signature\s*\(   # .NET
        | \bpadding\.(?:PSS|PKCS1v15)\b | \bpkcs1_15\.new\s*\( | \bpss\.new\s*\(   # Python
        | \bEVP_(?:Digest)?(?:Sign|Verify)(?:Init|Update|Final)?(?:_ex)?\s*\( | \bEVP_PKEY_(?:sign|verify)\s*\( | \bRSA_(?:sign|verify)\s*\(   # OpenSSL
        | \.sign(?:_pss)?\s*\(\s*(?:OpenSSL::Digest|["']SHA)          # Ruby
        | \b(?:[Ss]ign(?:ing)?_?[Kk]ey|SIGN(?:ING)?_KEY)\b              # the code calls it a signing key
        "#,
    )
    .unwrap()
});

/// The file encrypts with RSA or agrees keys: then an RSA key may well be an encryption key.
static ENCRYPTS: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?x)
        OAEP | \bRSAES | \bCipher\.getInstance\s*\(\s*"RSA | \bWRAP_MODE\b | \bKeyAgreement\b
        | \b(?:public|private)(?:En|De)crypt\s*\( | \b(?:public|private)_(?:en|de)crypt\b
        | \b(?:Encrypt|Decrypt)(?:OAEP|PKCS1v15)\b | \bRSAEncryptionPadding\b
        | \bRSA_(?:public|private)_(?:en|de)crypt\b | \bEVP_PKEY_(?:en|de)crypt\b | \bEVP_PKEY_derive\b | \bEVP_(?:Seal|Open)Init\b
        | \b\w*(?:[Pp]ublic|[Pp]rivate|[Rr]sa|RSA)_?(?:[Kk]ey)?\w*\.(?:[Ee]ncrypt|[Dd]ecrypt)\s*\(
        | \bCipher\.PKCS1_v1_5\b | \bPKCS1_v1_5\.new\s*\(\s*\w*(?:pub|key)\w*\s*\)\.encrypt
        | \bECDH\b | \becdh\b | DiffieHellman | \bdh_compute_key\b | \b(?:derive|wrap|unwrap)(?:Bits|Key)\s*\(
        "#,
    )
    .unwrap()
});

/// Relabel RSA keys whose line leaves the use open, from what the rest of the file does with keys.
pub fn refine_rsa_purposes(assets: &mut [CryptoAsset], text: &str) {
    let ambiguous = |a: &CryptoAsset| {
        matches!(a.asset_type.as_str(), "code_pattern" | "treesitter")
            && a.family == "RSA"
            && AMBIGUOUS.contains(&a.purpose.as_str())
    };
    if !assets.iter().any(ambiguous) || ENCRYPTS.is_match(text) {
        return;
    }
    let purpose = if ISSUES_CERTIFICATES.is_match(text) {
        "Certificate"
    } else if SIGNS.is_match(text) {
        "Digital signature"
    } else {
        return;
    };
    for a in assets.iter_mut().filter(|a| ambiguous(a)) {
        a.purpose = purpose.into();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn purposes(path: &str, text: &str) -> Vec<(u32, String)> {
        let mut assets = crate::detect::detect_in_file(path, text);
        refine_rsa_purposes(&mut assets, text);
        assets
            .into_iter()
            .filter(|a| a.family == "RSA")
            .map(|a| (a.line.unwrap_or(0), a.purpose))
            .collect()
    }

    #[test]
    fn keys_that_sign_certificates_are_certificate_keys() {
        // defenseunicorns/pepr src/lib/tls.ts: an ephemeral CA and server certificate for a webhook.
        let ts = r#"import forge from "node-forge";
export function genTLS(name: string) {
  const caKeys = forge.pki.rsa.generateKeyPair(2048);
  const caCert = genCert(caKeys, name);
  caCert.setExtensions([{ name: "keyUsage", keyCertSign: true, keyEncipherment: true }]);
  const serverKeys = forge.pki.rsa.generateKeyPair(2048);
  const serverCert = genCert(serverKeys, name);
  caCert.sign(caKeys.privateKey, forge.md.sha256.create());
  serverCert.sign(caKeys.privateKey, forge.md.sha256.create());
}
function genCert(key, name) {
  const crt = forge.pki.createCertificate();
  crt.publicKey = key.publicKey;
  return crt;
}
"#;
        let got = purposes("src/lib/tls.ts", ts);
        assert!(!got.is_empty(), "RSA key generation not detected");
        assert!(
            got.iter().all(|(_, p)| p == "Certificate"),
            "certificate keys mislabelled: {got:?}"
        );
    }

    #[test]
    fn keys_loaded_for_signing_are_signing_keys() {
        // starlingbank/api-samples: requests signed with SHA512withRSA, the key loaded through KeyFactory.
        let java = r#"import java.security.KeyFactory;
import java.security.Signature;
class Signer {
  String sign(byte[] der, String text) throws Exception {
    KeyFactory keyFactory = KeyFactory.getInstance("RSA");
    PrivateKey key = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(der));
    Signature instance = Signature.getInstance("SHA512withRSA");
    instance.initSign(key);
    instance.update(text.getBytes());
    return Base64.getEncoder().encodeToString(instance.sign());
  }
}
"#;
        let got = purposes("src/Signer.java", java);
        assert!(got.iter().any(|(l, _)| *l == 5), "KeyFactory line: {got:?}");
        assert!(
            got.iter().all(|(_, p)| p == "Digital signature"),
            "signing code mislabelled: {got:?}"
        );
    }

    #[test]
    fn keys_in_files_that_encrypt_keep_their_label() {
        let java = r#"import javax.crypto.Cipher;
class Box {
  byte[] seal(byte[] der, byte[] msg) throws Exception {
    KeyFactory keyFactory = KeyFactory.getInstance("RSA");
    Signature s = Signature.getInstance("SHA256withRSA");
    Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    return c.doFinal(msg);
  }
}
"#;
        let got = purposes("src/Box.java", java);
        assert!(got.iter().any(|(l, _)| *l == 4), "KeyFactory line: {got:?}");
        assert!(
            !got.iter().any(|(l, p)| *l == 4 && p == "Digital signature"),
            "a file that encrypts with RSA is not signing-only: {got:?}"
        );
        // Nothing in the file says what the key is for: the line's own label stays.
        let keygen =
            "KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(2048);\n";
        let got = purposes("src/Keys.java", keygen);
        assert!(!got.is_empty());
        assert!(
            got.iter().all(|(_, p)| AMBIGUOUS.contains(&p.as_str())),
            "{got:?}"
        );
    }

    #[test]
    fn a_bare_algorithm_name_follows_the_algorithm() {
        // Before: every KeyFactory/KeyPairGenerator algorithm name was "Key exchange", Ed25519 included.
        let java = "KeyFactory ec = KeyFactory.getInstance(\"Ed25519\");\nKeyAgreement ka = KeyAgreement.getInstance(\"X25519\");\n";
        let hits = crate::detect::detect_in_file("src/K.java", java);
        let ed = hits.iter().find(|a| a.line == Some(1)).expect("Ed25519");
        assert_eq!(ed.purpose, "Digital signature");
        assert!(hits
            .iter()
            .filter(|a| a.line == Some(2))
            .all(|a| a.purpose == "Key exchange"));
    }
}
