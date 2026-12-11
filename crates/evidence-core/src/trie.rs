//! Ethereum Modified Merkle-Patricia Trie: root computation, proof generation and proof
//! verification (inclusion and exclusion), as used for transactions, receipts and state.

use crate::keccak256;
use crate::rlp::{self, Item};
use std::collections::HashMap;

/// keccak256(rlp("")) — the root of an empty trie.
pub const EMPTY_ROOT: [u8; 32] = [
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e, 0x5b, 0x48, 0xe0,
    0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21,
];

fn nibbles(key: &[u8]) -> Vec<u8> {
    key.iter().flat_map(|b| [b >> 4, b & 0x0f]).collect()
}

/// Hex-prefix encoding of a nibble path.
fn hex_prefix(path: &[u8], leaf: bool) -> Vec<u8> {
    let flag = if leaf { 2 } else { 0 };
    let mut out = Vec::with_capacity(path.len() / 2 + 1);
    let mut rest = path;
    if path.len() % 2 == 1 {
        out.push(((flag + 1) << 4) | path[0]);
        rest = &path[1..];
    } else {
        out.push(flag << 4);
    }
    for pair in rest.chunks(2) {
        out.push((pair[0] << 4) | pair[1]);
    }
    out
}

fn decode_hex_prefix(b: &[u8]) -> Option<(Vec<u8>, bool)> {
    let (&first, rest) = b.split_first()?;
    let flag = first >> 4;
    if flag > 3 {
        return None;
    }
    let leaf = flag >= 2;
    let mut path = Vec::new();
    if flag % 2 == 1 {
        path.push(first & 0x0f);
    } else if first & 0x0f != 0 {
        return None;
    }
    path.extend(nibbles(rest));
    Some((path, leaf))
}

/// Reference to a child: inline item when its encoding is < 32 bytes, else its hash.
fn child_ref(enc: &[u8]) -> Item {
    if enc.len() < 32 { rlp::decode(enc).expect("own encoding") } else { Item::bytes(keccak256(enc).to_vec()) }
}

struct Builder<'a> {
    target: Option<&'a [u8]>,
    proof: Vec<Vec<u8>>,
}

impl Builder<'_> {
    /// Encode the node for `items` (sorted, unique, all sharing the first `depth` nibbles).
    fn node(&mut self, items: &[(Vec<u8>, &[u8])], depth: usize, on_path: bool) -> Vec<u8> {
        let enc = self.node_inner(items, depth, on_path);
        if on_path && (enc.len() >= 32 || depth == 0) {
            self.proof.push(enc.clone());
        }
        enc
    }

    fn on_target(&self, prefix_from: &[u8]) -> bool {
        self.target.is_some_and(|t| t.starts_with(prefix_from))
    }

    fn node_inner(&mut self, items: &[(Vec<u8>, &[u8])], depth: usize, on_path: bool) -> Vec<u8> {
        if items.is_empty() {
            return rlp::encode(&Item::bytes(vec![]));
        }
        if items.len() == 1 {
            let (k, v) = &items[0];
            return rlp::encode(&Item::List(vec![Item::bytes(hex_prefix(&k[depth..], true)), Item::bytes(v.to_vec())]));
        }
        // longest common prefix beyond depth
        let first = &items[0].0;
        let mut lcp = first.len() - depth;
        for (k, _) in &items[1..] {
            let n = k[depth..].iter().zip(&first[depth..]).take_while(|(a, b)| a == b).count();
            lcp = lcp.min(n);
        }
        if lcp > 0 {
            let child_path = on_path && self.on_target(&first[..depth + lcp]);
            let child = self.node(items, depth + lcp, child_path);
            return rlp::encode(&Item::List(vec![
                Item::bytes(hex_prefix(&first[depth..depth + lcp], false)),
                child_ref(&child),
            ]));
        }
        let mut branch: Vec<Item> = Vec::with_capacity(17);
        let mut value = Item::bytes(vec![]);
        let mut start = 0;
        if items[0].0.len() == depth {
            value = Item::bytes(items[0].1.to_vec());
            start = 1;
        }
        let rest = &items[start..];
        for nib in 0u8..16 {
            let lo = rest.partition_point(|(k, _)| k[depth] < nib);
            let hi = rest.partition_point(|(k, _)| k[depth] <= nib);
            let group = &rest[lo..hi];
            if group.is_empty() {
                branch.push(Item::bytes(vec![]));
            } else {
                let child_path = on_path
                    && self
                        .target
                        .is_some_and(|t| t.len() > depth && t[..depth] == group[0].0[..depth] && t[depth] == nib);
                let child = self.node(group, depth + 1, child_path);
                branch.push(child_ref(&child));
            }
        }
        branch.push(value);
        rlp::encode(&Item::List(branch))
    }
}

fn prepare(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<(Vec<u8>, &[u8])> {
    let mut items: Vec<(Vec<u8>, &[u8])> = entries.iter().map(|(k, v)| (nibbles(k), v.as_slice())).collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));
    items.dedup_by(|a, b| a.0 == b.0);
    items
}

/// Root hash of a trie holding `entries` (keys must be unique; empty values are not allowed).
pub fn root(entries: &[(Vec<u8>, Vec<u8>)]) -> [u8; 32] {
    let items = prepare(entries);
    let enc = Builder { target: None, proof: vec![] }.node(&items, 0, false);
    keccak256(&enc)
}

/// Root plus the proof nodes (root first) for `key`.
pub fn prove(entries: &[(Vec<u8>, Vec<u8>)], key: &[u8]) -> ([u8; 32], Vec<Vec<u8>>) {
    let items = prepare(entries);
    let target = nibbles(key);
    let mut b = Builder { target: Some(&target), proof: vec![] };
    let enc = b.node(&items, 0, true);
    let mut proof = b.proof;
    proof.reverse(); // nodes were pushed post-order; root first
    (keccak256(&enc), proof)
}

/// Proof verification error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofError {
    MissingNode(String),
    Malformed(&'static str),
}

impl std::fmt::Display for ProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProofError::MissingNode(h) => write!(f, "proof is missing node 0x{h}"),
            ProofError::Malformed(m) => write!(f, "malformed proof: {m}"),
        }
    }
}

impl std::error::Error for ProofError {}

/// Verify a proof and return the value stored at `key`, or `None` if the proof shows absence.
/// Every node is authenticated by hash starting from `root`; extra nodes are ignored.
pub fn verify_proof(root: &[u8; 32], key: &[u8], proof: &[Vec<u8>]) -> Result<Option<Vec<u8>>, ProofError> {
    let db: HashMap<[u8; 32], &Vec<u8>> = proof.iter().map(|n| (keccak256(n), n)).collect();
    let path = nibbles(key);
    if *root == EMPTY_ROOT {
        return Ok(None);
    }
    let mut node: Item = {
        let enc = db.get(root).ok_or_else(|| ProofError::MissingNode(hex::encode(root)))?;
        rlp::decode(enc).map_err(|_| ProofError::Malformed("node is not RLP"))?
    };
    let mut pos = 0usize;
    for _ in 0..(path.len() * 2 + 2) {
        let list = node.as_list().ok_or(ProofError::Malformed("node is not a list"))?;
        let next: Item = match list.len() {
            17 => {
                if pos == path.len() {
                    let v = list[16].as_bytes().ok_or(ProofError::Malformed("branch value"))?;
                    return Ok(if v.is_empty() { None } else { Some(v.to_vec()) });
                }
                let c = list[path[pos] as usize].clone();
                pos += 1;
                c
            }
            2 => {
                let hp = list[0].as_bytes().ok_or(ProofError::Malformed("hex prefix"))?;
                let (seg, leaf) = decode_hex_prefix(hp).ok_or(ProofError::Malformed("hex prefix"))?;
                if leaf {
                    let v = list[1].as_bytes().ok_or(ProofError::Malformed("leaf value"))?;
                    return Ok(if path[pos..] == seg[..] { Some(v.to_vec()) } else { None });
                }
                if !path[pos..].starts_with(&seg) {
                    return Ok(None);
                }
                pos += seg.len();
                list[1].clone()
            }
            _ => return Err(ProofError::Malformed("node has wrong arity")),
        };
        node = match &next {
            Item::List(_) => next, // inline child
            Item::Bytes(b) if b.is_empty() => return Ok(None),
            Item::Bytes(b) if b.len() == 32 => {
                let h: [u8; 32] = b.as_slice().try_into().expect("32 bytes");
                let enc = db.get(&h).ok_or_else(|| ProofError::MissingNode(hex::encode(h)))?;
                rlp::decode(enc).map_err(|_| ProofError::Malformed("node is not RLP"))?
            }
            Item::Bytes(_) => return Err(ProofError::Malformed("child reference")),
        };
    }
    Err(ProofError::Malformed("path too long"))
}

/// Trie key for list position `i` (transactions, receipts, withdrawals): rlp(i).
pub fn index_key(i: u64) -> Vec<u8> {
    rlp::encode(&Item::uint(i))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv(pairs: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
        pairs.iter().map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec())).collect()
    }

    #[test]
    fn empty_root() {
        assert_eq!(root(&[]), EMPTY_ROOT);
        assert_eq!(keccak256(&rlp::encode(&Item::bytes(vec![]))), EMPTY_ROOT);
    }

    // Vectors from ethereum/tests TrieTests/trieanyorder.json
    #[test]
    fn ethereum_test_vectors() {
        let cases: &[(&[(&str, &str)], &str)] = &[
            (
                &[("doe", "reindeer"), ("dog", "puppy"), ("dogglesworth", "cat")],
                "8aad789dff2f538bca5d8ea56e8abe10f4c7ba3a5dea95fea4cd6e7c3a1168d3",
            ),
            (
                &[("do", "verb"), ("dog", "puppy"), ("doge", "coin"), ("horse", "stallion")],
                "5991bb8c6514148a29db676a14ac506cd2cd5775ace63c30a4fe457715e9ac84",
            ),
            (&[("foo", "bar"), ("food", "bass")], "17beaa1648bafa633cda809c90c04af50fc8aed3cb40d16efbddee6fdf63c4c3"),
            (
                &[("be", "e"), ("dog", "puppy"), ("bed", "d")],
                "3f67c7a47520f79faa29255d2d3c084a7a6df0453116ed7232ff10277a8be68b",
            ),
            (&[("test", "test"), ("te", "testy")], "8452568af70d8d140f58d941338542f645fcca50094b20f3c3d8c3df49337928"),
        ];
        for (pairs, want) in cases {
            assert_eq!(hex::encode(root(&kv(pairs))), *want, "{pairs:?}");
        }
    }

    #[test]
    fn proofs_inclusion_and_exclusion() {
        // index-keyed trie like a block's transactions; mix of short and long values
        let entries: Vec<(Vec<u8>, Vec<u8>)> =
            (0u64..300).map(|i| (index_key(i), vec![(i % 251) as u8; if i % 3 == 0 { 5 } else { 70 }])).collect();
        let r = root(&entries);
        for i in [0u64, 1, 2, 15, 16, 127, 128, 129, 255, 299] {
            let (pr, proof) = prove(&entries, &index_key(i));
            assert_eq!(pr, r);
            let got = verify_proof(&r, &index_key(i), &proof).unwrap();
            assert_eq!(got.as_deref(), Some(entries[i as usize].1.as_slice()), "index {i}");
        }
        // absence proof for a key not in the trie
        let (_, proof) = prove(&entries, &index_key(1000));
        assert_eq!(verify_proof(&r, &index_key(1000), &proof).unwrap(), None);
    }

    #[test]
    fn tampered_proofs_fail() {
        let entries = kv(&[("do", "verb"), ("dog", "puppy"), ("doge", "coin"), ("horse", "stallion")]);
        let entries: Vec<_> = entries.into_iter().map(|(k, v)| (k, v.repeat(10))).collect();
        let r = root(&entries);
        let (_, proof) = prove(&entries, b"doge");
        assert_eq!(verify_proof(&r, b"doge", &proof).unwrap().unwrap(), b"coin".repeat(10));
        // flip a byte in any node: either a hash lookup misses or the value changes
        for n in 0..proof.len() {
            let mut bad = proof.clone();
            let last = bad[n].len() - 1;
            bad[n][last] ^= 1;
            let res = verify_proof(&r, b"doge", &bad);
            assert!(res.is_err() || res.unwrap() != Some(b"coin".repeat(10)), "node {n}");
        }
        // wrong root
        assert!(verify_proof(&[1u8; 32], b"doge", &proof).is_err());
    }
}
