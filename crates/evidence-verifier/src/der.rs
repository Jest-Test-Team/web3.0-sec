//! Minimal, strict DER reader: just enough to walk CMS SignedData, TSTInfo and X.509.
//! Supports definite lengths only (DER), tag numbers < 31, bounded nesting via explicit calls.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerError(pub &'static str);

impl std::fmt::Display for DerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "der: {}", self.0)
    }
}

/// One TLV element.
#[derive(Debug, Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    /// Value bytes.
    pub value: &'a [u8],
    /// Full encoding including tag and length.
    pub raw: &'a [u8],
}

pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const OID: u8 = 0x06;
pub const GENERALIZED_TIME: u8 = 0x18;

/// Read one TLV from the front of `data`, returning it and the remainder.
pub fn read(data: &[u8]) -> Result<(Tlv<'_>, &[u8]), DerError> {
    if data.len() < 2 {
        return Err(DerError("truncated header"));
    }
    let tag = data[0];
    if tag & 0x1f == 0x1f {
        return Err(DerError("high tag numbers unsupported"));
    }
    let (len, hdr) = match data[1] {
        l if l < 0x80 => (l as usize, 2),
        0x80 => return Err(DerError("indefinite length not allowed in DER")),
        l => {
            let n = (l & 0x7f) as usize;
            if n > 4 || data.len() < 2 + n {
                return Err(DerError("bad length"));
            }
            if data[2] == 0 {
                return Err(DerError("non-minimal length"));
            }
            let len = data[2..2 + n].iter().fold(0usize, |a, &b| (a << 8) | b as usize);
            if len < 0x80 {
                return Err(DerError("non-minimal length"));
            }
            (len, 2 + n)
        }
    };
    let end = hdr.checked_add(len).ok_or(DerError("length overflow"))?;
    if data.len() < end {
        return Err(DerError("truncated value"));
    }
    Ok((Tlv { tag, value: &data[hdr..end], raw: &data[..end] }, &data[end..]))
}

/// Read a TLV that must have `tag`.
pub fn expect(data: &[u8], tag: u8) -> Result<(Tlv<'_>, &[u8]), DerError> {
    let (t, rest) = read(data)?;
    if t.tag != tag {
        return Err(DerError("unexpected tag"));
    }
    Ok((t, rest))
}

/// All children of a constructed value.
pub fn children(value: &[u8]) -> Result<Vec<Tlv<'_>>, DerError> {
    let mut out = Vec::new();
    let mut rest = value;
    while !rest.is_empty() {
        let (t, r) = read(rest)?;
        out.push(t);
        rest = r;
        if out.len() > 4096 {
            return Err(DerError("too many elements"));
        }
    }
    Ok(out)
}

/// Encode an OID's dotted form from DER content bytes.
pub fn oid_string(v: &[u8]) -> String {
    if v.is_empty() {
        return String::new();
    }
    let mut parts = vec![(v[0] / 40) as u64, (v[0] % 40) as u64];
    let mut acc: u64 = 0;
    for &b in &v[1..] {
        acc = (acc << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            parts.push(acc);
            acc = 0;
        }
    }
    parts.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(".")
}
