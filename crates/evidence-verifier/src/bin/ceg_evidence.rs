//! `ceg-evidence`: collect, seal, sign, timestamp, export and verify blockchain evidence bundles.
use base64::Engine as _;
use ceg_evidence::build::{BundleBuilder, append_custody, sign_bundle};
use ceg_evidence::bundle::*;
use ceg_evidence::case_uco;
use ceg_evidence_verifier::{Anchor, Status, VerifyOptions, der, rfc3161, verify};
use ceg_signing::{KeyFile, TrustStore, VerifyPolicy};
use ceg_types::SourceProvenance;
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "ceg-evidence", version, about = "Verifiable blockchain evidence bundles (ChainEvidence Guard N1)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum Action {
    Transferred,
    Accessed,
    Exported,
    Verified,
}

#[derive(Subcommand)]
enum Cmd {
    /// Collect transactions/accounts from an EVM JSON-RPC node into a sealed bundle.
    Collect {
        #[arg(long, env = "CEG_EVM_RPC_URL")]
        rpc: String,
        #[arg(long = "tx")]
        txs: Vec<String>,
        /// Account to prove at the block of the first transaction (or --block).
        #[arg(long = "account")]
        accounts: Vec<String>,
        /// Block number/hash for account proofs when no --tx is given.
        #[arg(long)]
        block: Option<String>,
        #[arg(long)]
        case_id: String,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "examiner")]
        examiner: String,
        /// Chain name recorded in items.
        #[arg(long, default_value = "ethereum")]
        chain: String,
        /// JSON files with intel results ({"op": ..., "data": ..., "provenance": [...]}) to include as observed claims.
        #[arg(long = "intel")]
        intel: Vec<PathBuf>,
        /// Signing key file (ceg-sign keygen) to sign the sealed bundle.
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long, short)]
        out: PathBuf,
    },
    /// Verify a bundle offline. Exit 0 = valid, 1 = invalid, 2 = usage error.
    Verify {
        bundle: PathBuf,
        /// Trusted block hash: chain_id:0xhash[:source]
        #[arg(long = "anchor")]
        anchors: Vec<Anchor>,
        /// Fetch anchors for the bundle's blocks from these RPCs; all must agree (online step).
        #[arg(long = "anchor-rpc")]
        anchor_rpcs: Vec<String>,
        /// Trust store JSON (ceg-signing TrustStore).
        #[arg(long)]
        trust: Option<PathBuf>,
        /// Trusted public key file(s).
        #[arg(long = "trust-key")]
        trust_keys: Vec<PathBuf>,
        #[arg(long, default_value_t = 1)]
        min_signatures: usize,
        /// Pinned TSA certificate (PEM or DER).
        #[arg(long = "tsa-cert")]
        tsa_certs: Vec<PathBuf>,
        /// Attached file content: name=path
        #[arg(long = "file")]
        files: Vec<String>,
        #[arg(long)]
        require_anchor: bool,
        #[arg(long)]
        require_signature: bool,
        #[arg(long)]
        require_timestamp: bool,
        /// Shorthand for all --require-* flags.
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        json: bool,
    },
    /// Add a signature (and signed custody event) to a sealed bundle.
    Sign {
        bundle: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        actor: String,
    },
    /// Append a chain-of-custody event.
    Custody {
        bundle: PathBuf,
        #[arg(long, value_enum)]
        action: Action,
        #[arg(long)]
        actor: String,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Request an RFC 3161 timestamp for the bundle digest from a TSA URL (sends only the digest).
    Timestamp {
        bundle: PathBuf,
        #[arg(long)]
        tsa_url: String,
    },
    /// Attach an existing RFC 3161 token (DER) over the bundle digest.
    AttachTimestamp {
        bundle: PathBuf,
        #[arg(long)]
        token: PathBuf,
        #[arg(long)]
        tsa: String,
    },
    /// Print the bundle digest a TSA should timestamp (hex SHA-256).
    Digest { bundle: PathBuf },
    /// Export CASE/UCO JSON-LD.
    ExportCase {
        bundle: PathBuf,
        #[arg(long, short)]
        out: Option<PathBuf>,
    },
    /// Get a block hash from several RPCs and print it as an anchor if they all agree.
    Anchor {
        #[arg(long = "rpc", required = true)]
        rpcs: Vec<String>,
        /// Block number, hash or tag (finalized, safe, latest).
        #[arg(long, default_value = "finalized")]
        block: String,
    },
}

type R<T> = Result<T, String>;

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

fn now() -> String {
    let secs =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // civil-from-days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

fn read_bundle(p: &Path) -> R<EvidenceBundle> {
    let s = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    serde_json::from_str(&s).map_err(|e| format!("{}: {e}", p.display()))
}

fn write_json(p: &Path, v: &impl serde::Serialize) -> R<()> {
    std::fs::write(p, serde_json::to_string_pretty(v).map_err(|e| e.to_string())? + "\n")
        .map_err(|e| format!("{}: {e}", p.display()))
}

fn load_key(p: &Path) -> R<ceg_signing::SigningKey> {
    let kf: KeyFile = serde_json::from_str(&std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?)
        .map_err(|e| e.to_string())?;
    kf.signing_key().map_err(|e| e.to_string())
}

struct Rpc {
    url: String,
    agent: ureq::Agent,
}

impl Rpc {
    fn new(url: &str) -> Self {
        let agent =
            ureq::Agent::config_builder().timeout_global(Some(std::time::Duration::from_secs(30))).build().into();
        Rpc { url: url.into(), agent }
    }
    fn call(&self, method: &str, params: Value) -> R<Value> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let mut resp = self.agent.post(&self.url).send_json(&body).map_err(|e| format!("{method}: {e}"))?;
        let v: Value = resp.body_mut().read_json().map_err(|e| format!("{method}: {e}"))?;
        if let Some(err) = v.get("error") {
            return Err(format!("{method}: {err}"));
        }
        Ok(v["result"].clone())
    }
    fn block(&self, id: &str) -> R<Value> {
        let b = if id.len() == 66 && id.starts_with("0x") {
            self.call("eth_getBlockByHash", json!([id, false]))?
        } else {
            let tag = match id.parse::<u64>() {
                Ok(n) => format!("0x{n:x}"),
                Err(_) => id.to_string(),
            };
            self.call("eth_getBlockByNumber", json!([tag, false]))?
        };
        if b.is_null() { Err(format!("block {id} not found")) } else { Ok(b) }
    }
    fn number(&self, tag: &str) -> Option<u64> {
        self.call("eth_getBlockByNumber", json!([tag, false]))
            .ok()
            .and_then(|b| b["number"].as_str().and_then(|n| ceg_evidence::eth::qty_u64(n).ok()))
    }
    fn prov(&self, method: &str, at: &str, resp: &Value) -> Vec<SourceProvenance> {
        let host = self.url.split('/').nth(2).unwrap_or("rpc").split('@').next_back().unwrap_or("rpc").to_string();
        vec![SourceProvenance {
            provider: format!("rpc:{host}"),
            method: method.into(),
            request_id: None,
            retrieved_at: at.into(),
            response_sha256: ceg_jcs::to_vec(resp).ok().map(|b| ceg_signing::sha256_hex(&b)),
            credit_cost: None,
            credit_remaining: None,
        }]
    }
}

fn run(cli: Cli) -> R<ExitCode> {
    match cli.cmd {
        Cmd::Collect { rpc, txs, accounts, block, case_id, title, examiner, chain, intel, key, out } => {
            let rpc = Rpc::new(&rpc);
            let at = now();
            let chain_id =
                ceg_evidence::eth::qty_u64(rpc.call("eth_chainId", json!([]))?.as_str().ok_or("eth_chainId")?)
                    .map_err(|e| e.to_string())?;
            let mut b = BundleBuilder::new(
                &format!("{case_id}-{}", at.replace([':', '-'], "")),
                CaseInfo { case_id: case_id.clone(), title, examiner: Some(examiner.clone()), organization: None },
                &at,
                ToolInfo { name: "ceg-evidence".into(), version: env!("CARGO_PKG_VERSION").into(), build: None },
                &examiner,
            );
            b.custody(CustodyAction::Collected, &at, Some(&format!("collected from chain {chain_id}")))
                .map_err(|e| e.to_string())?;
            let (head, safe, fin) = (rpc.number("latest"), rpc.number("safe"), rpc.number("finalized"));
            let mut blocks: Vec<Value> = vec![];
            let add_block = |b: &mut BundleBuilder, blk: &Value| -> R<String> {
                let n =
                    ceg_evidence::eth::qty_u64(blk["number"].as_str().ok_or("number")?).map_err(|e| e.to_string())?;
                b.add_block(
                    &chain,
                    chain_id,
                    blk,
                    Finality::classify(n, head, safe, fin, &at),
                    rpc.prov("eth_getBlockByHash", &at, blk),
                    &at,
                )
                .map_err(|e| e.to_string())
            };
            for tx in &txs {
                let rc = rpc.call("eth_getTransactionReceipt", json!([tx]))?;
                let bh = rc["blockHash"].as_str().ok_or_else(|| format!("{tx}: not mined"))?.to_string();
                let blk = rpc.block(&bh)?;
                add_block(&mut b, &blk)?;
                let hashes = blk["transactions"].as_array().ok_or("transactions")?;
                let raw = hashes
                    .iter()
                    .map(|h| {
                        rpc.call("eth_getRawTransactionByHash", json!([h]))
                            .and_then(|r| r.as_str().map(String::from).ok_or_else(|| "raw tx".into()))
                    })
                    .collect::<R<Vec<_>>>()?;
                let receipts: Vec<Value> =
                    rpc.call("eth_getBlockReceipts", json!([bh]))?.as_array().ok_or("eth_getBlockReceipts")?.clone();
                b.add_transaction(
                    &chain,
                    chain_id,
                    &bh,
                    &raw,
                    &receipts,
                    tx,
                    rpc.prov("eth_getRawTransactionByHash", &at, &rc),
                    &at,
                )
                .map_err(|e| e.to_string())?;
                blocks.push(blk);
            }
            if !accounts.is_empty() {
                let blk = match (&block, blocks.first()) {
                    (Some(id), _) => rpc.block(id)?,
                    (None, Some(b)) => b.clone(),
                    (None, None) => rpc.block("finalized").or_else(|_| rpc.block("latest"))?,
                };
                add_block(&mut b, &blk)?;
                let bh = blk["hash"].as_str().ok_or("hash")?;
                for a in &accounts {
                    let p = rpc.call("eth_getProof", json!([a, [], blk["number"]]))?;
                    b.add_account(&chain, chain_id, bh, &p, rpc.prov("eth_getProof", &at, &p), &at)
                        .map_err(|e| e.to_string())?;
                }
            }
            for f in &intel {
                let v: Value = serde_json::from_str(&std::fs::read_to_string(f).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
                let prov: Vec<SourceProvenance> = serde_json::from_value(v["provenance"].clone()).unwrap_or_default();
                b.add_intel(v["op"].as_str().ok_or("intel file needs op")?, v["data"].clone(), prov, &at)
                    .map_err(|e| e.to_string())?;
            }
            let mut bundle = b.seal(&at).map_err(|e| e.to_string())?;
            if let Some(k) = key {
                sign_bundle(&mut bundle, &load_key(&k)?, &examiner, &at).map_err(|e| e.to_string())?;
            }
            write_json(&out, &bundle)?;
            eprintln!("sealed {} items, digest {}", bundle.items.len(), bundle.digest.as_deref().unwrap_or(""));
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Verify {
            bundle,
            mut anchors,
            anchor_rpcs,
            trust,
            trust_keys,
            min_signatures,
            tsa_certs,
            files,
            require_anchor,
            require_signature,
            require_timestamp,
            strict,
            json,
        } => {
            let b = read_bundle(&bundle)?;
            if !anchor_rpcs.is_empty() {
                for it in &b.items {
                    if let ItemKind::BlockHeader { chain_id, number, .. } = &it.kind {
                        let hash = agree(&anchor_rpcs, &number.to_string())?;
                        anchors.push(Anchor {
                            chain_id: *chain_id,
                            block_hash: hash,
                            source: format!("{} RPC endpoints agreed", anchor_rpcs.len()),
                        });
                    }
                }
            }
            let mut store: Option<TrustStore> = match trust {
                Some(p) => Some(
                    serde_json::from_str(&std::fs::read_to_string(&p).map_err(|e| e.to_string())?)
                        .map_err(|e| format!("trust store: {e}"))?,
                ),
                None => None,
            };
            for k in &trust_keys {
                let kf: KeyFile = serde_json::from_str(&std::fs::read_to_string(k).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
                store
                    .get_or_insert_with(TrustStore::new)
                    .add(&kf, &k.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default())
                    .map_err(|e| e.to_string())?;
            }
            let opts = VerifyOptions {
                anchors,
                trust: store,
                policy: VerifyPolicy { min_signatures, ..Default::default() },
                tsa_certs: tsa_certs
                    .iter()
                    .map(|p| {
                        std::fs::read(p)
                            .map_err(|e| e.to_string())
                            .and_then(|b| rfc3161::cert_der(&b).map_err(|e| e.to_string()))
                    })
                    .collect::<R<_>>()?,
                files: files
                    .iter()
                    .map(|f| {
                        let (n, p) = f.split_once('=').ok_or("--file expects name=path")?;
                        Ok((n.to_string(), std::fs::read(p).map_err(|e| format!("{p}: {e}"))?))
                    })
                    .collect::<R<_>>()?,
                require_anchor: require_anchor || strict,
                require_signature: require_signature || strict,
                require_timestamp: require_timestamp || strict,
            };
            let r = verify(&b, &opts);
            if json {
                println!("{}", serde_json::to_string_pretty(&r).map_err(|e| e.to_string())?);
            } else {
                for c in &r.checks {
                    let mark = match c.status {
                        Status::Pass => "PASS",
                        Status::Warn => "WARN",
                        Status::Fail => "FAIL",
                    };
                    println!("{mark}  {:<14} {:<40} {}", c.check, c.subject, c.detail);
                }
                println!(
                    "\n{}: anchored={} signed={} timestamped={} facts={} inferences={} observed_claims={}",
                    if r.valid { "VALID" } else { "INVALID" },
                    r.anchored,
                    r.signed,
                    r.timestamped,
                    r.facts,
                    r.inferences,
                    r.observed_claims
                );
            }
            Ok(if r.valid { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
        Cmd::Sign { bundle, key, actor } => {
            let mut b = read_bundle(&bundle)?;
            sign_bundle(&mut b, &load_key(&key)?, &actor, &now()).map_err(|e| e.to_string())?;
            write_json(&bundle, &b)?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Custody { bundle, action, actor, note, key } => {
            let mut b = read_bundle(&bundle)?;
            let action = match action {
                Action::Transferred => CustodyAction::Transferred,
                Action::Accessed => CustodyAction::Accessed,
                Action::Exported => CustodyAction::Exported,
                Action::Verified => CustodyAction::Verified,
            };
            let key = key.map(|k| load_key(&k)).transpose()?;
            append_custody(&mut b, &actor, action, &now(), note.as_deref(), key.as_ref()).map_err(|e| e.to_string())?;
            write_json(&bundle, &b)?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Digest { bundle } => {
            let b = read_bundle(&bundle)?;
            println!("{}", b.compute_digest().map_err(|e| e.to_string())?);
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Timestamp { bundle, tsa_url } => {
            let mut b = read_bundle(&bundle)?;
            let digest = b.digest.clone().ok_or("bundle is not sealed")?;
            let mut d = [0u8; 32];
            hex::decode_to_slice(&digest, &mut d).map_err(|e| e.to_string())?;
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .timeout_global(Some(std::time::Duration::from_secs(30)))
                .http_status_as_error(false)
                .build()
                .into();
            let mut resp = agent
                .post(&tsa_url)
                .header("Content-Type", "application/timestamp-query")
                .send(&ts_request(&d)[..])
                .map_err(|e| e.to_string())?;
            let body = resp.body_mut().read_to_vec().map_err(|e| e.to_string())?;
            let token = ts_response_token(&body)?;
            b.timestamps.push(TimestampToken {
                kind: "rfc3161".into(),
                tsa: tsa_url,
                token: base64::engine::general_purpose::STANDARD.encode(token),
            });
            write_json(&bundle, &b)?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::AttachTimestamp { bundle, token, tsa } => {
            let mut b = read_bundle(&bundle)?;
            let t = std::fs::read(&token).map_err(|e| e.to_string())?;
            b.timestamps.push(TimestampToken {
                kind: "rfc3161".into(),
                tsa,
                token: base64::engine::general_purpose::STANDARD.encode(t),
            });
            write_json(&bundle, &b)?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::ExportCase { bundle, out } => {
            let doc = case_uco::export(&read_bundle(&bundle)?);
            match out {
                Some(p) => write_json(&p, &doc)?,
                None => println!("{}", serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?),
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Anchor { rpcs, block } => {
            let rpc = Rpc::new(&rpcs[0]);
            let chain_id =
                ceg_evidence::eth::qty_u64(rpc.call("eth_chainId", json!([]))?.as_str().ok_or("eth_chainId")?)
                    .map_err(|e| e.to_string())?;
            // resolve tags to a number on the first endpoint so all endpoints compare one height
            let number = ceg_evidence::eth::qty_u64(rpc.block(&block)?["number"].as_str().ok_or("number")?)
                .map_err(|e| e.to_string())?;
            let hash = agree(&rpcs, &number.to_string())?;
            println!("{chain_id}:{hash}");
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Block hash at `id` from every RPC; error unless all agree.
fn agree(rpcs: &[String], id: &str) -> R<String> {
    let mut hashes =
        rpcs.iter().map(|u| Rpc::new(u).block(id).map(|b| b["hash"].as_str().unwrap_or_default().to_ascii_lowercase()));
    let first = hashes.next().ok_or("no RPC endpoints")??;
    for h in hashes {
        if h? != first {
            return Err(format!("RPC endpoints disagree on block {id}: possible reorg or malicious node"));
        }
    }
    Ok(first)
}

/// DER TimeStampReq { version 1, messageImprint { sha256, digest }, certReq TRUE }.
fn ts_request(digest: &[u8; 32]) -> Vec<u8> {
    let alg = [0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00];
    let mut imprint = vec![0x30, (alg.len() + 34) as u8];
    imprint.extend_from_slice(&alg);
    imprint.extend_from_slice(&[0x04, 0x20]);
    imprint.extend_from_slice(digest);
    let mut body = vec![0x02, 0x01, 0x01];
    body.extend_from_slice(&imprint);
    body.extend_from_slice(&[0x01, 0x01, 0xff]);
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}

/// Extract the TimeStampToken from a granted TimeStampResp.
fn ts_response_token(resp: &[u8]) -> R<Vec<u8>> {
    let (seq, _) = der::expect(resp, der::SEQUENCE).map_err(|e| e.to_string())?;
    let parts = der::children(seq.value).map_err(|e| e.to_string())?;
    let status = der::children(parts.first().ok_or("empty response")?.value).map_err(|e| e.to_string())?;
    let code = status.first().map(|s| s.value.to_vec()).unwrap_or_default();
    if !(code == [0] || code == [1]) {
        return Err(format!("TSA refused the request (status {code:?})"));
    }
    Ok(parts.get(1).ok_or("granted response has no token")?.raw.to_vec())
}
