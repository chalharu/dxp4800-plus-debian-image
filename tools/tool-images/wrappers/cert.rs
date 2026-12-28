//! Minimal PEM / DER / X.509 / time helpers for the distroless wrappers.
//!
//! Pure `std` only: the runtime image carries no openssl(1), so the
//! read-backs the old shell entrypoints did with
//! `openssl x509 -ext subjectAltName`, `openssl x509 -checkend 0`,
//! `openssl x509 -pubkey` and `openssl pkey -text` live here instead.
//! Only the shapes the wrappers need are parsed: a leaf certificate
//! (SAN dNSNames, validity window, subject public point) and an EC
//! private key (SEC1 or PKCS#8: curve OID plus public point).
//!
//! Anything outside those shapes is a loud parse error, never a silent
//! skip: a certificate the parser cannot fully walk must not be served.

use std::time::{SystemTime, UNIX_EPOCH};

/// Content bytes of the secp384r1 (P-384) curve OID 1.3.132.0.34
/// (tag 0x06 and length stripped; 132 needs long-form base-128).
pub const SECP384R1_OID: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
/// Content bytes of the subjectAltName extension OID 2.5.29.17.
const SAN_OID: &[u8] = &[0x55, 0x1D, 0x11];

/// What the wrappers need from a leaf certificate. One shared parser
/// serves all binaries, and each binary reads the subset its read-back
/// needs (lego: sans + not_after; versitygw: sans + not_after +
/// spki_point). The unread-here fields stay: dropping them would split
/// a single DER walk per consumer, and the unit tests pin them. The
/// allows below scope that contract so a per-binary dead-code lint
/// does not fire on the shared shape.
#[derive(Debug)]
pub struct CertInfo {
    pub sans: Vec<String>,
    #[allow(dead_code)]
    pub not_before: i64,
    pub not_after: i64,
    /// Raw uncompressed EC point from the subjectPublicKey BIT STRING
    /// (the leading unused-bits byte removed).
    #[allow(dead_code)]
    pub spki_point: Vec<u8>,
}

/// Current Unix time (seconds). A clock behind the epoch is a loud
/// error, not a wraparound.
pub fn now_unix() -> Result<i64, String> {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("system clock is behind the Unix epoch: {e}"))?;
    Ok(d.as_secs() as i64)
}

/// Decode standard-base64 (PEM alphabet) with whitespace stripped.
/// Anything outside the alphabet is a loud error.
pub fn base64_decode(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let mut buf: u32 = 0;
    let mut nbits = 0u32;
    let mut pad_seen = 0usize;
    for &c in input {
        if c == b'\r' || c == b'\n' || c == b' ' || c == b'\t' {
            continue;
        }
        if c == b'=' {
            pad_seen += 1;
            if pad_seen > 2 {
                return Err("base64: too much padding".to_string());
            }
            buf <<= 6;
            nbits += 6;
            continue;
        }
        if pad_seen > 0 {
            return Err("base64: data after padding".to_string());
        }
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(format!("base64: invalid byte 0x{c:02x}")),
        } as u32;
        buf = (buf << 6) | v;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((buf >> nbits) as u8);
            buf &= (1 << nbits) - 1;
        }
    }
    if nbits >= 8 || (buf != 0 && pad_seen == 0 && nbits > 0) {
        // Trailing bits must be zero (canonical encoding).
        if buf != 0 {
            return Err("base64: non-zero trailing bits".to_string());
        }
    }
    Ok(out)
}

/// Extract the first PEM block with the given label (e.g.
/// "CERTIFICATE", "EC PRIVATE KEY", "PRIVATE KEY").
pub fn pem_block(pem: &[u8], label: &str) -> Result<Vec<u8>, String> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let text = std::str::from_utf8(pem).map_err(|_| "PEM is not UTF-8".to_string())?;
    let s = text
        .find(begin.as_str())
        .ok_or_else(|| format!("PEM has no {label} block"))?;
    let rest = &text[s + begin.len()..];
    let e = rest
        .find(end.as_str())
        .ok_or_else(|| format!("PEM {label} block is unterminated"))?;
    base64_decode(&rest.as_bytes()[..e])
}

struct Cursor<'a> {
    d: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(d: &'a [u8]) -> Self {
        Cursor { d, pos: 0 }
    }
    fn rest(&self) -> &'a [u8] {
        &self.d[self.pos..]
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.pos + n > self.d.len() {
            return Err("DER: truncated".to_string());
        }
        let s = &self.d[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    /// Read one tag-length-value triple. Returns (tag, value bytes).
    fn tlv(&mut self) -> Result<(u8, &'a [u8]), String> {
        let tag = *self.d.get(self.pos).ok_or("DER: truncated tag")?;
        self.pos += 1;
        let first = *self.d.get(self.pos).ok_or("DER: truncated length")?;
        self.pos += 1;
        let len = if first & 0x80 == 0 {
            first as usize
        } else {
            let n = (first & 0x7F) as usize;
            if n == 0 || n > 4 {
                return Err("DER: bad long-form length".to_string());
            }
            let mut len = 0usize;
            for _ in 0..n {
                let b = *self.d.get(self.pos).ok_or("DER: truncated length")?;
                self.pos += 1;
                len = (len << 8) | (b as usize);
            }
            len
        };
        self.take(len).map(|v| (tag, v))
    }
    fn expect(&mut self, tag: u8) -> Result<&'a [u8], String> {
        let (t, v) = self.tlv()?;
        if t != tag {
            return Err(format!("DER: want tag 0x{tag:02x}, got 0x{t:02x}"));
        }
        Ok(v)
    }
    fn seq(&mut self) -> Result<Cursor<'a>, String> {
        Ok(Cursor::new(self.expect(0x30)?))
    }
    fn end(&self) -> bool {
        self.pos >= self.d.len()
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    // Howard Hinnant's algorithm (proleptic Gregorian).
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn parse_time(tag: u8, v: &[u8]) -> Result<i64, String> {
    let s = std::str::from_utf8(v).map_err(|_| "X.509: time is not ASCII".to_string())?;
    if !s.ends_with('Z') {
        return Err("X.509: only UTC (Zulu) times are accepted".to_string());
    }
    let t = &s[..s.len() - 1];
    let (year, rest) = if tag == 0x17 {
        // UTCTime YYMMDDHHMMSSZ (RFC 5280 50/50 split).
        if t.len() != 12 {
            return Err("X.509: bad UTCTime length".to_string());
        }
        let yy: i64 = t[..2].parse().map_err(|_| "X.509: bad UTCTime year")?;
        (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &t[2..])
    } else if tag == 0x18 {
        // GeneralizedTime YYYYMMDDHHMMSSZ.
        if t.len() != 14 {
            return Err("X.509: bad GeneralizedTime length".to_string());
        }
        (
            t[..4]
                .parse()
                .map_err(|_| "X.509: bad GeneralizedTime year")?,
            &t[4..],
        )
    } else {
        return Err(format!("X.509: bad time tag 0x{tag:02x}"));
    };
    if rest.len() != 10 {
        return Err("X.509: bad time body".to_string());
    }
    let num = |i: usize| {
        rest[i..i + 2]
            .parse::<i64>()
            .map_err(|_| "X.509: bad time field".to_string())
    };
    let (mo, day, hh, mm, ss) = (num(0)?, num(2)?, num(4)?, num(6)?, num(8)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&day) || hh > 23 || mm > 59 || ss > 60 {
        return Err("X.509: time field out of range".to_string());
    }
    Ok(days_from_civil(year, mo, day) * 86400 + hh * 3600 + mm * 60 + ss)
}

/// Parse the first CERTIFICATE block of `pem` into its SAN set,
/// validity window and subject public point.
pub fn parse_pem_cert(pem: &[u8]) -> Result<CertInfo, String> {
    let der = pem_block(pem, "CERTIFICATE")?;
    parse_der_cert(&der, true)
}

/// Parse any X.509 certificate PEM — leaf or CA/intermediate — without
/// requiring SAN dNSNames. CA certificates legitimately carry no SANs
/// (the field caught a chain check wrongly demanding them); the SAN
/// requirement is leaf-specific (see [`parse_pem_cert`]). The real
/// chain-of-trust proof happens at the consumer via TLS verification;
/// this check only establishes that the staged chain file is a
/// structurally valid, unexpired certificate.
#[allow(dead_code)] // lego-only: per-bin dead-code analysis flags shared helpers
pub fn parse_pem_cert_any(pem: &[u8]) -> Result<CertInfo, String> {
    let der = pem_block(pem, "CERTIFICATE")?;
    parse_der_cert(&der, false)
}

fn parse_der_cert(der: &[u8], require_sans: bool) -> Result<CertInfo, String> {
    let mut top = Cursor::new(der);
    let mut cert = top.seq()?;
    let mut tbs = cert.seq()?;
    // Optional [0] EXPLICIT version.
    if tbs.rest().first() == Some(&0xA0) {
        let _ = tbs.tlv()?;
    }
    let _serial = tbs.expect(0x02)?; // INTEGER serial
    let _sig = tbs.seq()?; // signature algorithm
    let _issuer = tbs.tlv()?; // issuer RDNSequence (opaque here)
                              // Validity: two time values.
    let mut validity = Cursor::new(tbs.expect(0x30)?);
    let (t1, v1) = validity.tlv()?;
    let (t2, v2) = validity.tlv()?;
    let not_before = parse_time(t1, v1)?;
    let not_after = parse_time(t2, v2)?;
    let _subject = tbs.tlv()?; // subject RDNSequence (opaque here)
                               // SubjectPublicKeyInfo: keep the raw EC point.
    let mut spki = tbs.seq()?;
    let _alg = spki.seq()?;
    let pub_bits = spki.expect(0x03)?;
    if pub_bits.is_empty() || pub_bits[0] != 0 {
        return Err("X.509: subjectPublicKey is not byte-aligned".to_string());
    }
    let spki_point = pub_bits[1..].to_vec();
    // Extensions live in [3] EXPLICIT (0xA3) if present at all.
    let mut sans = Vec::new();
    while !tbs.end() {
        let (tag, value) = tbs.tlv()?;
        if tag != 0xA3 {
            continue;
        }
        let mut exts = Cursor::new(value).seq()?;
        while !exts.end() {
            let mut ext = exts.seq()?;
            let oid = ext.expect(0x06)?;
            // Optional critical BOOLEAN.
            if ext.rest().first() == Some(&0x01) {
                let _ = ext.tlv()?;
            }
            let octets = ext.expect(0x04)?;
            if oid == SAN_OID {
                let mut names = Cursor::new(octets).seq()?;
                while !names.end() {
                    let (ntag, nval) = names.tlv()?;
                    // GeneralName dNSName is [2] primitive (0x82).
                    if ntag == 0x82 {
                        let s = std::str::from_utf8(nval)
                            .map_err(|_| "X.509: SAN is not ASCII".to_string())?;
                        sans.push(s.to_string());
                    }
                }
            }
        }
    }
    if sans.is_empty() && require_sans {
        return Err("X.509: leaf carries no SAN dNSName".to_string());
    }
    Ok(CertInfo {
        sans,
        not_before,
        not_after,
        spki_point,
    })
}

/// Parse an EC private key PEM (SEC1 "EC PRIVATE KEY" or PKCS#8
/// "PRIVATE KEY"). Returns the raw uncompressed public point (None
/// only when the encoding omits the optional SEC1 [1] field — lego's
/// SEC1 keys always carry it) and whether the curve OID is secp384r1.
pub fn parse_ec_key(pem: &[u8]) -> Result<(Option<Vec<u8>>, bool), String> {
    let (der, sec1) = if let Ok(d) = pem_block(pem, "EC PRIVATE KEY") {
        (d, true)
    } else if let Ok(d) = pem_block(pem, "PRIVATE KEY") {
        (d, false)
    } else {
        return Err("key: neither EC PRIVATE KEY nor PRIVATE KEY block found".to_string());
    };
    let inner: Vec<u8>;
    let sec1_der: &[u8] = if sec1 {
        &der
    } else {
        // PKCS#8: SEQ { INT, SEQ { OID ecPublicKey, OID curve }, OCTET STRING (SEC1) }.
        let mut top = Cursor::new(&der);
        let mut pk = top.seq()?;
        let _ver = pk.expect(0x02)?;
        let mut alg = pk.seq()?;
        let _key_oid = alg.expect(0x06)?;
        let curve_oid = alg.expect(0x06)?.to_vec();
        let octets = pk.expect(0x04)?.to_vec();
        // OpenSSL keywrap keeps only ver+priv inside (no [0]/[1]),
        // so the curve comes from the algorithm parameters above.
        inner = octets;
        let (point, inner_curve) = sec1_parts(&inner)?;
        if let Some(inner_curve) = inner_curve {
            if inner_curve != curve_oid {
                return Err("key: PKCS#8 curve disagrees with inner SEC1 curve".to_string());
            }
        }
        return Ok((point, curve_oid == SECP384R1_OID));
    };
    let (point, curve_oid) = sec1_parts(sec1_der)?;
    match curve_oid {
        Some(oid) => Ok((point, oid == SECP384R1_OID)),
        None => Err("key: SEC1 carries no curve OID".to_string()),
    }
}

/// A split SEC1 body: optional public point plus optional curve OID.
type Sec1Parts = (Option<Vec<u8>>, Option<Vec<u8>>);

/// Split a SEC1 ECPrivateKey body into (public point, curve OID).
/// Both context fields are optional in the encoding; callers that must
/// compare against a certificate fail loud on None instead of
/// recomputing the point.
fn sec1_parts(der: &[u8]) -> Result<Sec1Parts, String> {
    let mut top = Cursor::new(der);
    let mut key = top.seq()?;
    let _ver = key.expect(0x02)?;
    let _priv = key.expect(0x04)?;
    let mut curve_oid: Option<Vec<u8>> = None;
    let mut point: Option<Vec<u8>> = None;
    while !key.end() {
        let (tag, value) = key.tlv()?;
        match tag {
            0xA0 => {
                // [0] EXPLICIT curve OID.
                let mut c = Cursor::new(value);
                curve_oid = Some(c.expect(0x06)?.to_vec());
            }
            0xA1 => {
                // [1] EXPLICIT public-key BIT STRING.
                let mut c = Cursor::new(value);
                let bits = c.expect(0x03)?;
                if bits.is_empty() || bits[0] != 0 {
                    return Err("key: public key is not byte-aligned".to_string());
                }
                point = Some(bits[1..].to_vec());
            }
            _ => return Err(format!("key: unexpected SEC1 field 0x{tag:02x}")),
        }
    }
    Ok((point, curve_oid))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Throwaway P-384 fixtures (generated with openssl, committed as
    // test vectors only — no production trust rides on them).
    const P384_SEC1: &str = include_str!("testdata/p384-sec1.pem");
    const P384_PKCS8: &str = include_str!("testdata/p384-pkcs8.pem");
    const P384_CERT: &str = include_str!("testdata/p384-cert.pem");
    const P256_SEC1: &str = include_str!("testdata/p256-sec1.pem");

    #[test]
    fn base64_round_trip_vectors() {
        assert_eq!(base64_decode(b"TWFu").unwrap(), b"Man");
        assert_eq!(base64_decode(b"TWE=").unwrap(), b"Ma");
        assert_eq!(base64_decode(b"TQ==").unwrap(), b"M");
        assert!(base64_decode(b"***").is_err());
        assert!(base64_decode(b"TQ==TQ==").is_err());
    }

    #[test]
    fn sec1_key_is_p384_with_point() {
        let (point, is_p384) = parse_ec_key(P384_SEC1.as_bytes()).unwrap();
        assert!(is_p384, "fixture key must read as P-384");
        let point = point.expect("SEC1 fixture must carry its public point");
        assert_eq!(point.len(), 97, "uncompressed P-384 point is 1+96 bytes");
        assert_eq!(point[0], 0x04);
    }

    #[test]
    fn pkcs8_key_agrees_with_sec1() {
        // OpenSSL PKCS#8 keywrap drops the SEC1 [0] curve (it rides in
        // the PKCS#8 algorithm parameters) but keeps the [1] public
        // key, so both encodings of the same key must agree.
        let (sec1_point, sec1_p384) = parse_ec_key(P384_SEC1.as_bytes()).unwrap();
        let (p8_point, p8_p384) = parse_ec_key(P384_PKCS8.as_bytes()).unwrap();
        assert!(sec1_p384 && p8_p384, "same P-384 key in both encodings");
        assert_eq!(sec1_point, p8_point, "public points must agree");
        assert!(p8_point.is_some(), "PKCS#8 fixture keeps its public point");
    }

    #[test]
    fn p256_key_is_not_p384() {
        let (point, is_p384) = parse_ec_key(P256_SEC1.as_bytes()).unwrap();
        assert!(!is_p384, "P-256 must not read as P-384");
        assert_eq!(point.expect("SEC1 P-256 carries its point").len(), 65);
    }

    #[test]
    fn cert_sans_and_validity() {
        let info = parse_pem_cert(P384_CERT.as_bytes()).unwrap();
        assert_eq!(info.sans, vec!["smoke.test".to_string()]);
        assert!(info.not_before < info.not_after);
        // The fixture is minted at test-authoring time with a 10-year
        // life so the suite stays green without regeneration.
        assert!(info.not_after > now_unix().unwrap());
    }

    #[test]
    fn cert_point_matches_key() {
        let info = parse_pem_cert(P384_CERT.as_bytes()).unwrap();
        let (point, _) = parse_ec_key(P384_SEC1.as_bytes()).unwrap();
        assert_eq!(
            info.spki_point,
            point.expect("SEC1 fixture carries its point"),
            "fixture cert was minted from the fixture key"
        );
    }

    #[test]
    fn garbage_is_loud() {
        assert!(parse_pem_cert(b"not a pem").is_err());
        assert!(
            parse_ec_key(b"-----BEGIN CERTIFICATE-----\nTQ==\n-----END CERTIFICATE-----\n")
                .is_err()
        );
    }
}
