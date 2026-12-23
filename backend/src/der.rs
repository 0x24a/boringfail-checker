use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv {
    pub start: usize,
    pub tag: u8,
    pub content: usize,
    pub len: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct DerError(pub &'static str);

impl fmt::Display for DerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "der: {}", self.0)
    }
}

impl std::error::Error for DerError {}

type Result<T> = std::result::Result<T, DerError>;

fn read_tlv(d: &[u8], off: usize) -> Result<Tlv> {
    if off + 2 > d.len() {
        return Err(DerError("truncated DER TLV"));
    }
    let tag = d[off];
    let mut p = off + 1;
    let mut length = d[p] as usize;
    p += 1;
    if length & 0x80 != 0 {
        let n = length & 0x7f;
        if n == 0 || n > 4 || p + n > d.len() {
            return Err(DerError("unsupported DER length"));
        }
        length = d[p..p + n]
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | *b as usize);
        p += n;
    }
    if p + length > d.len() {
        return Err(DerError("DER TLV exceeds buffer"));
    }
    Ok(Tlv {
        start: off,
        tag,
        content: p,
        len: length,
    })
}

fn children(d: &[u8], start: usize, end: usize) -> Result<Vec<Tlv>> {
    let mut out = Vec::new();
    let mut p = start;
    while p < end {
        let t = read_tlv(d, p)?;
        out.push(t);
        p = t.content + t.len;
    }
    if p != end {
        return Err(DerError("DER children do not align with parent length"));
    }
    Ok(out)
}

pub fn corrupt_validity_times(der: &[u8]) -> Result<Vec<u8>> {
    let mut d = der.to_vec();

    let top = read_tlv(&d, 0)?;
    if top.tag != 0x30 {
        return Err(DerError("certificate is not a DER SEQUENCE"));
    }
    let top = children(&d, top.content, top.content + top.len)?;
    let tbs = top
        .first()
        .filter(|t| t.tag == 0x30)
        .ok_or(DerError("missing TBSCertificate"))?;
    let kids = children(&d, tbs.content, tbs.content + tbs.len)?;
    let idx = usize::from(kids.first().is_some_and(|k| k.tag == 0xA0));
    if kids.len() <= idx + 3 {
        return Err(DerError("TBSCertificate has no validity field"));
    }
    let validity = kids[idx + 3];
    if validity.tag != 0x30 {
        return Err(DerError("validity is not a SEQUENCE"));
    }
    let times = children(&d, validity.content, validity.content + validity.len)?;
    if times.len() < 2 {
        return Err(DerError("validity has fewer than two times"));
    }
    for t in &times[..2] {
        if t.tag != 0x17 && t.tag != 0x18 {
            return Err(DerError("unexpected time tag"));
        }
        if t.len == 0 {
            return Err(DerError("zero-length time"));
        }
        d[t.content..t.content + t.len].fill(b'X');
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair, SanType, PKCS_ECDSA_P256_SHA256};
    use time::{Duration, OffsetDateTime};

    fn leaf_der(not_after: OffsetDateTime) -> Vec<u8> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        params
            .subject_alt_names
            .push(SanType::DnsName(rcgen::string::Ia5String::try_from("checker.test").unwrap()));
        params.not_before = not_after - Duration::days(30);
        params.not_after = not_after;
        let cert = params.self_signed(&key).unwrap();
        cert.der().as_ref().to_vec()
    }

    fn diff_ranges(orig: &[u8], corrupted: &[u8]) -> Vec<(usize, usize)> {
        assert_eq!(orig.len(), corrupted.len(), "length must be preserved");
        let mut ranges = Vec::new();
        let mut i = 0;
        while i < orig.len() {
            if orig[i] != corrupted[i] {
                let start = i;
                while i < orig.len() && orig[i] != corrupted[i] {
                    i += 1;
                }
                ranges.push((start, i));
            } else {
                i += 1;
            }
        }
        ranges
    }

    #[test]
    fn corrupts_exactly_the_two_time_contents() {
        let orig = leaf_der(OffsetDateTime::now_utc() + Duration::days(90));
        let c = corrupt_validity_times(&orig).unwrap();
        let ranges = diff_ranges(&orig, &c);
        assert_eq!(ranges.len(), 2, "exactly the two time contents differ");
        for (s, e) in &ranges {
            assert!(*e > *s, "every corrupted range is non-empty");
            assert!(c[*s..*e].iter().all(|&b| b == b'X'), "contents are 'X'");
        }
    }

    #[test]
    fn generalised_time_is_corrupted_too() {
        let orig = leaf_der(OffsetDateTime::now_utc() + Duration::days(40 * 365));
        let c = corrupt_validity_times(&orig).unwrap();
        let ranges = diff_ranges(&orig, &c);
        assert_eq!(ranges.len(), 2);
        assert!(c[ranges[1].0..ranges[1].1]
            .iter()
            .all(|&b| b == b'X'));
    }

    #[test]
    fn corruption_is_idempotent_and_structurally_sound() {
        let orig = leaf_der(OffsetDateTime::now_utc() + Duration::days(90));
        let once = corrupt_validity_times(&orig).unwrap();
        let twice = corrupt_validity_times(&once).unwrap();
        assert_eq!(once, twice);
        let top = read_tlv(&twice, 0).unwrap();
        assert_eq!(top.tag, 0x30);
        let top_kids = children(&twice, top.content, top.content + top.len).unwrap();
        let tbs = &top_kids[0];
        let kids = children(&twice, tbs.content, tbs.content + tbs.len).unwrap();
        let idx = usize::from(kids[0].tag == 0xA0);
        let validity = kids[idx + 3];
        assert_eq!(validity.tag, 0x30);
        let times = children(&twice, validity.content, validity.content + validity.len).unwrap();
        assert_eq!(times.len(), 2);
        assert_eq!(times[0].tag, 0x17);
        assert!(twice[times[0].content..times[0].content + times[0].len]
            .iter()
            .all(|&b| b == b'X'));
        assert!(twice[times[1].content..times[1].content + times[1].len]
            .iter()
            .all(|&b| b == b'X'));
    }

    #[test]
    fn negative_fixtures() {
        assert!(corrupt_validity_times(&[]).is_err());
        assert!(corrupt_validity_times(&[0x31, 0x00]).is_err()); // not a SEQUENCE
        assert!(corrupt_validity_times(&[0x30, 0x00]).is_err()); // empty -> no TBS
        assert!(corrupt_validity_times(&[0x30, 0x05, 0x00]).is_err()); // overlong outer
        assert!(corrupt_validity_times(&[0x30, 0x80]).is_err()); // truncated length
        assert!(corrupt_validity_times(&[0x0a; 64]).is_err()); // junk
        assert!(corrupt_validity_times(&[0x30, 0x00, 0x30, 0x00]).is_err());
    }
}
