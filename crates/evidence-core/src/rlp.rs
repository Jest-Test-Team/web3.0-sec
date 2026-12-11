//! Recursive Length Prefix encoding (Ethereum Yellow Paper, Appendix B).

/// An RLP item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Bytes(Vec<u8>),
    List(Vec<Item>),
}

impl Item {
    pub fn bytes(b: impl Into<Vec<u8>>) -> Self {
        Item::Bytes(b.into())
    }

    /// Unsigned integer as minimal big-endian bytes (0 encodes as the empty string).
    pub fn uint(v: u64) -> Self {
        Item::Bytes(trim(&v.to_be_bytes()))
    }

    /// Big-endian bytes with leading zeros stripped (for quantities).
    pub fn quantity(be: &[u8]) -> Self {
        Item::Bytes(trim(be))
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Item::Bytes(b) => Some(b),
            Item::List(_) => None,
        }
    }

    pub fn as_list(&self) -> Option<&[Item]> {
        match self {
            Item::List(l) => Some(l),
            Item::Bytes(_) => None,
        }
    }
}

fn trim(b: &[u8]) -> Vec<u8> {
    let i = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    b[i..].to_vec()
}

fn len_prefix(out: &mut Vec<u8>, len: usize, short: u8, long: u8) {
    if len < 56 {
        out.push(short + len as u8);
    } else {
        let lb = trim(&(len as u64).to_be_bytes());
        out.push(long + lb.len() as u8);
        out.extend_from_slice(&lb);
    }
}

/// Encode an item.
pub fn encode(item: &Item) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(item, &mut out);
    out
}

fn encode_into(item: &Item, out: &mut Vec<u8>) {
    match item {
        Item::Bytes(b) if b.len() == 1 && b[0] < 0x80 => out.push(b[0]),
        Item::Bytes(b) => {
            len_prefix(out, b.len(), 0x80, 0xb7);
            out.extend_from_slice(b);
        }
        Item::List(items) => {
            let mut payload = Vec::new();
            for i in items {
                encode_into(i, &mut payload);
            }
            len_prefix(out, payload.len(), 0xc0, 0xf7);
            out.extend_from_slice(&payload);
        }
    }
}

/// Decoding error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError(pub &'static str);

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "rlp: {}", self.0)
    }
}

impl std::error::Error for DecodeError {}

/// Maximum nesting depth accepted by the decoder (defends against stack exhaustion).
pub const MAX_DEPTH: usize = 64;

/// Decode exactly one item spanning all of `data`. Non-canonical encodings are rejected.
pub fn decode(data: &[u8]) -> Result<Item, DecodeError> {
    let (item, rest) = decode_one(data, 0)?;
    if !rest.is_empty() {
        return Err(DecodeError("trailing bytes"));
    }
    Ok(item)
}

fn read_len(data: &[u8], n: usize) -> Result<usize, DecodeError> {
    if n == 0 || n > 8 || data.len() < n {
        return Err(DecodeError("bad length of length"));
    }
    if data[0] == 0 {
        return Err(DecodeError("non-canonical length (leading zero)"));
    }
    let mut v: u64 = 0;
    for &b in &data[..n] {
        v = (v << 8) | b as u64;
    }
    if v < 56 {
        return Err(DecodeError("non-canonical long length"));
    }
    usize::try_from(v).map_err(|_| DecodeError("length overflow"))
}

fn take(data: &[u8], start: usize, len: usize) -> Result<(&[u8], &[u8]), DecodeError> {
    let end = start.checked_add(len).ok_or(DecodeError("length overflow"))?;
    if data.len() < end {
        return Err(DecodeError("truncated"));
    }
    Ok((&data[start..end], &data[end..]))
}

fn decode_one(data: &[u8], depth: usize) -> Result<(Item, &[u8]), DecodeError> {
    if depth > MAX_DEPTH {
        return Err(DecodeError("too deeply nested"));
    }
    let (&b0, _) = data.split_first().ok_or(DecodeError("empty input"))?;
    match b0 {
        0x00..=0x7f => Ok((Item::Bytes(vec![b0]), &data[1..])),
        0x80..=0xb7 => {
            let len = (b0 - 0x80) as usize;
            let (b, rest) = take(data, 1, len)?;
            if len == 1 && b[0] < 0x80 {
                return Err(DecodeError("non-canonical single byte"));
            }
            Ok((Item::Bytes(b.to_vec()), rest))
        }
        0xb8..=0xbf => {
            let n = (b0 - 0xb7) as usize;
            let len = read_len(&data[1..], n)?;
            let (b, rest) = take(data, 1 + n, len)?;
            Ok((Item::Bytes(b.to_vec()), rest))
        }
        0xc0..=0xf7 => {
            let (payload, rest) = take(data, 1, (b0 - 0xc0) as usize)?;
            Ok((Item::List(decode_list(payload, depth)?), rest))
        }
        0xf8..=0xff => {
            let n = (b0 - 0xf7) as usize;
            let len = read_len(&data[1..], n)?;
            let (payload, rest) = take(data, 1 + n, len)?;
            Ok((Item::List(decode_list(payload, depth)?), rest))
        }
    }
}

fn decode_list(mut payload: &[u8], depth: usize) -> Result<Vec<Item>, DecodeError> {
    let mut items = Vec::new();
    while !payload.is_empty() {
        let (i, rest) = decode_one(payload, depth + 1)?;
        items.push(i);
        payload = rest;
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yellow_paper_vectors() {
        assert_eq!(encode(&Item::bytes(b"dog".to_vec())), b"\x83dog");
        assert_eq!(
            encode(&Item::List(vec![Item::bytes(b"cat".to_vec()), Item::bytes(b"dog".to_vec())])),
            b"\xc8\x83cat\x83dog"
        );
        assert_eq!(encode(&Item::bytes(vec![])), b"\x80");
        assert_eq!(encode(&Item::List(vec![])), b"\xc0");
        assert_eq!(encode(&Item::uint(0)), b"\x80");
        assert_eq!(encode(&Item::uint(15)), b"\x0f");
        assert_eq!(encode(&Item::uint(1024)), b"\x82\x04\x00");
        // set-theoretic representation of three
        let three = Item::List(vec![
            Item::List(vec![]),
            Item::List(vec![Item::List(vec![])]),
            Item::List(vec![Item::List(vec![]), Item::List(vec![Item::List(vec![])])]),
        ]);
        assert_eq!(encode(&three), b"\xc7\xc0\xc1\xc0\xc3\xc0\xc1\xc0");
        let lorem = b"Lorem ipsum dolor sit amet, consectetur adipisicing elit".to_vec();
        let enc = encode(&Item::bytes(lorem.clone()));
        assert_eq!(&enc[..2], b"\xb8\x38");
        assert_eq!(decode(&enc).unwrap(), Item::bytes(lorem));
    }

    #[test]
    fn roundtrip_and_rejects_noncanonical() {
        let item = Item::List(vec![Item::uint(1), Item::bytes(vec![0xff; 100]), Item::List(vec![Item::bytes(vec![])])]);
        assert_eq!(decode(&encode(&item)).unwrap(), item);
        assert!(decode(b"\x81\x05").is_err(), "single byte < 0x80 must be bare");
        assert!(decode(b"\xb8\x05hello").is_err(), "short string in long form");
        assert!(decode(b"\x83do").is_err(), "truncated");
        assert!(decode(b"\x83dogX").is_err(), "trailing");
        assert!(decode(b"\xb9\x00\x40").is_err(), "leading zero length");
        let mut deep = vec![0xc0u8];
        for _ in 0..100 {
            deep = [vec![0xc0 + deep.len() as u8], deep].concat();
            if deep.len() > 50 {
                break;
            }
        }
        assert!(decode(&deep).is_ok());
    }
}
