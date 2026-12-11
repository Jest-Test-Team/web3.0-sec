//! Signed file manifests for software releases, agent binaries and evidence exports.

use crate::{Error, Signature, SigningKey, TrustStore, VerifyPolicy, VerifyReport, sha256_hex};
use serde::{Deserialize, Serialize};

/// Signing context for manifests.
pub const CONTEXT: &str = "file-manifest";

/// One file entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    /// Forward-slash relative path.
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

/// A manifest of files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    /// What the manifest describes, e.g. "ceg-agent v0.1.0 linux-amd64".
    pub subject: String,
    pub created_at: String,
    /// Sorted by path.
    pub files: Vec<FileEntry>,
}

/// A manifest with detached signatures over its canonical JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedManifest {
    pub manifest: Manifest,
    pub signatures: Vec<Signature>,
}

/// Differences between a manifest and actual files.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Diff {
    pub modified: Vec<String>,
    pub missing: Vec<String>,
    pub unexpected: Vec<String>,
}

impl Diff {
    pub fn is_clean(&self) -> bool {
        self.modified.is_empty() && self.missing.is_empty() && self.unexpected.is_empty()
    }
}

impl Manifest {
    /// Build from in-memory (path, bytes) pairs.
    pub fn from_entries<'a>(
        subject: &str,
        created_at: &str,
        files: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    ) -> Self {
        let mut files: Vec<FileEntry> = files
            .into_iter()
            .map(|(p, b)| FileEntry { path: p.replace('\\', "/"), sha256: sha256_hex(b), size: b.len() as u64 })
            .collect();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        Manifest { version: 1, subject: subject.into(), created_at: created_at.into(), files }
    }

    /// Compare against observed (path, sha256) pairs.
    pub fn diff(&self, observed: &[FileEntry]) -> Diff {
        use std::collections::BTreeMap;
        let want: BTreeMap<_, _> = self.files.iter().map(|f| (f.path.as_str(), f)).collect();
        let have: BTreeMap<_, _> = observed.iter().map(|f| (f.path.as_str(), f)).collect();
        let mut d = Diff::default();
        for (p, f) in &want {
            match have.get(p) {
                None => d.missing.push(p.to_string()),
                Some(o) if o.sha256 != f.sha256 || o.size != f.size => d.modified.push(p.to_string()),
                _ => {}
            }
        }
        d.unexpected = have.keys().filter(|p| !want.contains_key(*p)).map(|p| p.to_string()).collect();
        d
    }

    pub fn sign(self, keys: &[&SigningKey]) -> Result<SignedManifest, Error> {
        let signatures = keys.iter().map(|k| crate::sign_json(k, CONTEXT, &self)).collect::<Result<_, _>>()?;
        Ok(SignedManifest { manifest: self, signatures })
    }
}

impl SignedManifest {
    /// Verify signatures under a trust policy (does not touch the filesystem).
    pub fn verify(&self, trust: &TrustStore, policy: &VerifyPolicy) -> Result<VerifyReport, Error> {
        let payload = ceg_jcs::to_vec(&self.manifest)?;
        Ok(trust.verify_set(CONTEXT, &payload, &self.signatures, policy))
    }

    /// Add a co-signature (e.g. a post-quantum signature added during migration).
    pub fn cosign(&mut self, key: &SigningKey) -> Result<(), Error> {
        self.signatures.push(crate::sign_json(key, CONTEXT, &self.manifest)?);
        Ok(())
    }
}

#[cfg(feature = "fs")]
mod fs_impl {
    use super::*;
    use std::path::Path;

    /// Hash every regular file under `root` (symlinks are not followed).
    pub fn scan(root: &Path) -> Result<Vec<FileEntry>, Error> {
        let mut out = Vec::new();
        walk(root, root, &mut out)?;
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    fn walk(root: &Path, dir: &Path, out: &mut Vec<FileEntry>) -> Result<(), Error> {
        let io = |e: std::io::Error| Error::Io(e.to_string());
        for entry in std::fs::read_dir(dir).map_err(io)? {
            let entry = entry.map_err(io)?;
            let ft = entry.file_type().map_err(io)?;
            let p = entry.path();
            if ft.is_dir() {
                walk(root, &p, out)?;
            } else if ft.is_file() {
                let bytes = std::fs::read(&p).map_err(io)?;
                let rel = p.strip_prefix(root).expect("under root").to_string_lossy().replace('\\', "/");
                out.push(FileEntry { path: rel, sha256: sha256_hex(&bytes), size: bytes.len() as u64 });
            }
        }
        Ok(())
    }

    impl Manifest {
        pub fn from_dir(subject: &str, created_at: &str, root: &Path) -> Result<Self, Error> {
            Ok(Manifest { version: 1, subject: subject.into(), created_at: created_at.into(), files: scan(root)? })
        }
    }
}

#[cfg(feature = "fs")]
pub use fs_impl::scan;
