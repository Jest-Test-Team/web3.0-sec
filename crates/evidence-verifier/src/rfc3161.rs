//! RFC 3161 time-stamp token verification (CMS SignedData with an id-ct-TSTInfo payload).
//!
//! Checks:
//! - the token's messageImprint equals the expected digest (SHA-256);
//! - the signed attribute messageDigest equals SHA-256 of the TSTInfo;
//! - the SignerInfo signature over the signed attributes verifies with a **pinned** TSA
//!   certificate's public key (ECDSA P-256/SHA-256 or RSA PKCS#1 v1.5/SHA-256).
//!
//! Limitations: certificate path building, revocation and ESSCertIDv2 binding are out of scope.
//! Pinning the TSA certificate is the trust decision.

use crate::der::{self, DerError, Tlv};
use serde::Serialize;
use sha2::{Digest, Sha256};

const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_RSA: &str = "1.2.840.113549.1.1.1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TimestampInfo {
    pub gen_time: String,
    pub policy: String,
    pub serial: String,
    /// SHA-256 (hex) of the signing certificate's SubjectPublicKeyInfo.
    pub tsa_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsError {
    Der(DerError),
    Format(&'static str),
    ImprintMismatch,
    DigestMismatch,
    UntrustedSigner,
    BadSignature,
}

impl std::fmt::Display for TsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TsError::Der(e) => write!(f, "{e}"),
            TsError::Format(m) => write!(f, "token format: {m}"),
            TsError::ImprintMismatch => write!(f, "token timestamps a different digest"),
            TsError::DigestMismatch => write!(f, "messageDigest attribute does not match TSTInfo"),
            TsError::UntrustedSigner => write!(f, "no pinned TSA certificate verifies the token"),
            TsError::BadSignature => write!(f, "TSA signature is invalid"),
        }
    }
}

impl From<DerError> for TsError {
    fn from(e: DerError) -> Self {
        TsError::Der(e)
    }
}

fn f(m: &'static str) -> TsError {
    TsError::Format(m)
}

fn child<'a>(v: &[Tlv<'a>], i: usize) -> Result<Tlv<'a>, TsError> {
    v.get(i).copied().ok_or(f("missing element"))
}

/// Child `i` that must carry `tag`.
fn tagged<'a>(v: &[Tlv<'a>], i: usize, tag: u8) -> Result<Tlv<'a>, TsError> {
    let t = child(v, i)?;
    if t.tag != tag {
        return Err(f("unexpected tag"));
    }
    Ok(t)
}

fn oid_at(v: &[Tlv<'_>], i: usize) -> Result<String, TsError> {
    Ok(der::oid_string(tagged(v, i, der::OID)?.value))
}

/// Parse a complete DER value: nothing may follow it.
fn whole(data: &[u8], tag: u8) -> Result<Tlv<'_>, TsError> {
    let (t, rest) = der::expect(data, tag)?;
    if !rest.is_empty() {
        return Err(f("trailing data"));
    }
    Ok(t)
}

struct Parsed<'a> {
    tst_info: &'a [u8],
    certs: Vec<&'a [u8]>,
    signed_attrs: Tlv<'a>,
    signature: &'a [u8],
}

fn parse_signed_data(token: &[u8]) -> Result<Parsed<'_>, TsError> {
    let ci = der::children(whole(token, der::SEQUENCE)?.value)?;
    if oid_at(&ci, 0)? != OID_SIGNED_DATA {
        return Err(f("not CMS SignedData"));
    }
    let explicit = child(&ci, 1)?;
    if explicit.tag != 0xa0 {
        return Err(f("missing [0] content"));
    }
    let sd = der::children(whole(explicit.value, der::SEQUENCE)?.value)?;
    if tagged(&sd, 0, der::INTEGER)?.value != [3] {
        return Err(f("SignedData version must be 3"));
    }
    tagged(&sd, 1, der::SET)?;
    let encap = der::children(tagged(&sd, 2, der::SEQUENCE)?.value)?;
    if oid_at(&encap, 0)? != OID_TST_INFO {
        return Err(f("payload is not TSTInfo"));
    }
    let econtent = tagged(&encap, 1, 0xa0)?;
    let octets = whole(econtent.value, der::OCTET_STRING)?;
    let mut certs = vec![];
    let mut signer_infos = None;
    for el in &sd[3..] {
        match el.tag {
            0xa0 => certs = der::children(el.value)?.into_iter().map(|c| c.raw).collect(),
            0xa1 => {}
            der::SET => signer_infos = Some(el.value),
            _ => return Err(f("unexpected SignedData field")),
        }
    }
    let sis = der::children(signer_infos.ok_or(f("no signerInfos"))?)?;
    if sis.len() != 1 {
        return Err(f("exactly one SignerInfo expected"));
    }
    // SignerInfo: version, sid, digestAlgorithm, [0] signedAttrs, signatureAlgorithm, signature, [1]?
    let si = der::children(tagged(&sis, 0, der::SEQUENCE)?.value)?;
    tagged(&si, 0, der::INTEGER)?;
    let dalg = der::children(tagged(&si, 2, der::SEQUENCE)?.value)?;
    if oid_at(&dalg, 0)? != OID_SHA256 {
        return Err(f("SignerInfo digest algorithm must be SHA-256"));
    }
    let signed_attrs = tagged(&si, 3, 0xa0)?;
    tagged(&si, 4, der::SEQUENCE)?;
    let signature = tagged(&si, 5, der::OCTET_STRING)?;
    if si.len() > 7 || si.get(6).is_some_and(|t| t.tag != 0xa1) {
        return Err(f("unexpected SignerInfo fields"));
    }
    Ok(Parsed { tst_info: octets.value, certs, signed_attrs, signature: signature.value })
}

fn spki_of(cert: &[u8]) -> Result<&[u8], TsError> {
    let (c, _) = der::expect(cert, der::SEQUENCE)?;
    let c = der::children(c.value)?;
    let tbs = der::children(child(&c, 0)?.value)?;
    let off = usize::from(tbs.first().is_some_and(|t| t.tag == 0xa0)); // optional [0] version
    Ok(child(&tbs, off + 5)?.raw)
}

fn verify_sig(spki: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, TsError> {
    let (s, _) = der::expect(spki, der::SEQUENCE)?;
    let s = der::children(s.value)?;
    let alg = der::children(child(&s, 0)?.value)?;
    let bits = child(&s, 1)?;
    if bits.tag != der::BIT_STRING || bits.value.first() != Some(&0) {
        return Err(f("bad SPKI bit string"));
    }
    let key = &bits.value[1..];
    match der::oid_string(child(&alg, 0)?.value).as_str() {
        OID_EC_PUBLIC_KEY => {
            use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
            let vk = VerifyingKey::from_sec1_bytes(key).map_err(|_| f("bad EC key"))?;
            let s = Signature::from_der(sig).map_err(|_| f("bad ECDSA signature encoding"))?;
            // TSAs may emit high-S signatures; accept both forms here.
            let s = s.normalize_s();
            Ok(vk.verify(msg, &s).is_ok())
        }
        OID_RSA => {
            use rsa::pkcs1v15::{Signature, VerifyingKey};
            use rsa::signature::Verifier;
            let (k, _) = der::expect(key, der::SEQUENCE)?;
            let k = der::children(k.value)?;
            let n = rsa::BoxedUint::from_be_slice_vartime(child(&k, 0)?.value);
            let e = rsa::BoxedUint::from_be_slice_vartime(child(&k, 1)?.value);
            let pk = rsa::PublicKey::new(n, e).map_err(|_| f("bad RSA key"))?;
            let vk = VerifyingKey::<Sha256>::new(pk);
            let s = Signature::try_from(sig).map_err(|_| f("bad RSA signature"))?;
            Ok(vk.verify(msg, &s).is_ok())
        }
        _ => Err(f("unsupported TSA key algorithm")),
    }
}

/// Verify `token` (DER) timestamps `digest` (raw 32-byte SHA-256) and is signed by one of
/// `trusted_certs` (DER X.509).
pub fn verify(token: &[u8], digest: &[u8; 32], trusted_certs: &[Vec<u8>]) -> Result<TimestampInfo, TsError> {
    let p = parse_signed_data(token)?;
    // TSTInfo: version, policy, messageImprint, serialNumber, genTime, ...
    let tst = der::children(whole(p.tst_info, der::SEQUENCE)?.value)?;
    if tagged(&tst, 0, der::INTEGER)?.value != [1] {
        return Err(f("TSTInfo version must be 1"));
    }
    let policy = oid_at(&tst, 1)?;
    let imprint = der::children(tagged(&tst, 2, der::SEQUENCE)?.value)?;
    let alg = der::children(tagged(&imprint, 0, der::SEQUENCE)?.value)?;
    if oid_at(&alg, 0)? != OID_SHA256 {
        return Err(f("imprint hash must be SHA-256"));
    }
    if tagged(&imprint, 1, der::OCTET_STRING)?.value != digest {
        return Err(TsError::ImprintMismatch);
    }
    let serial = hex::encode(tagged(&tst, 3, der::INTEGER)?.value);
    let gt = child(&tst, 4)?;
    if gt.tag != der::GENERALIZED_TIME {
        return Err(f("genTime"));
    }
    let gen_time = String::from_utf8_lossy(gt.value).into_owned();

    // signed attributes: messageDigest == SHA-256(TSTInfo)
    let attrs = der::children(p.signed_attrs.value)?;
    let mut md = None;
    for a in attrs {
        if a.tag != der::SEQUENCE {
            return Err(f("attribute must be a SEQUENCE"));
        }
        let a = der::children(a.value)?;
        if oid_at(&a, 0)? == OID_MESSAGE_DIGEST {
            if md.is_some() {
                return Err(f("duplicate messageDigest"));
            }
            let vals = der::children(tagged(&a, 1, der::SET)?.value)?;
            md = Some(tagged(&vals, 0, der::OCTET_STRING)?.value.to_vec());
        }
    }
    if md.as_deref() != Some(Sha256::digest(p.tst_info).as_slice()) {
        return Err(TsError::DigestMismatch);
    }
    // signature input: signed attributes re-tagged as SET
    let mut signed = p.signed_attrs.raw.to_vec();
    signed[0] = der::SET;
    let trusted: Vec<&[u8]> = trusted_certs.iter().map(|c| spki_of(c)).collect::<Result<_, _>>()?;
    let candidates: Vec<&[u8]> = p
        .certs
        .iter()
        .map(|c| spki_of(c))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|s| trusted.contains(s))
        .chain(trusted.iter().copied())
        .collect();
    let mut any_trusted = false;
    for spki in candidates {
        any_trusted = true;
        if verify_sig(spki, &signed, p.signature)? {
            return Ok(TimestampInfo { gen_time, policy, serial, tsa_key: hex::encode(Sha256::digest(spki)) });
        }
    }
    Err(if any_trusted { TsError::BadSignature } else { TsError::UntrustedSigner })
}

/// Decode PEM or DER certificate bytes to DER.
pub fn cert_der(bytes: &[u8]) -> Result<Vec<u8>, TsError> {
    if bytes.starts_with(b"-----BEGIN") {
        use base64::Engine as _;
        let s = std::str::from_utf8(bytes).map_err(|_| f("PEM is not UTF-8"))?;
        let b64: String = s.lines().filter(|l| !l.starts_with("-----")).collect();
        base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|_| f("bad PEM base64"))
    } else {
        Ok(bytes.to_vec())
    }
}
