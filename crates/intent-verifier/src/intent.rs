//! Intent vs payload comparison.
//!
//! An [`Intent`] states what the user means to do ("send 100 USDC to bob"). [`verify`] decodes the
//! payload, optionally renders it with an ERC-7730 descriptor, folds in proxy and simulation
//! results supplied by the host, and returns a [`Verdict`]: `approved`, `review` or `rejected`
//! with machine-readable reason codes.

use crate::abi::{DecodedCall, Function, Token, decode_call, parse_abi};
use crate::eip712::TypedData;
use crate::erc7730::{ClearSign, Registry, Subject, render};
use crate::proxy::Resolution;
use crate::simulate::{Effects, NATIVE};
use crate::tx::Tx;
use crate::util::{addr_eq, is_unlimited, norm_addr, parse_uint, sha256, to_base_units, uint_from_json};
use num_bigint::{BigInt, BigUint};
use num_traits::Zero;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// What the user intends.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    /// transfer | approve | revoke | swap | contract_call | sign_typed
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<u64>,
    /// Signer address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Token contract, or "native".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Token decimals for `amount` (whole units). Use `amount_raw` for base units.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decimals: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_raw: Option<String>,
    /// Transfer recipient.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient: Option<String>,
    /// Approval spender.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spender: Option<String>,
    #[serde(default)]
    pub allow_unlimited: bool,
    /// Expected call target (contract_call, swap, sign_typed verifyingContract).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract: Option<String>,
    /// Expected function name or signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    /// Pinned implementation for proxy targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_implementation: Option<String>,
    /// Swap: what may leave and the minimum that must arrive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_spend: Option<AssetAmount>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_receive: Option<AssetAmount>,
    /// Native value the user accepts sending (whole units, 18 decimals). Defaults to 0 unless the
    /// action is a native transfer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_native: Option<String>,
    /// sign_typed: expected primaryType.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_type: Option<String>,
    /// Longest acceptable deadline/expiry from `now` for permits and orders, seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_validity_secs: Option<u64>,
    #[serde(default)]
    pub allow_delegatecall: bool,
    #[serde(default)]
    pub allow_privileged: bool,
    #[serde(default)]
    pub allow_eip7702: bool,
    /// Treat a missing ERC-7730 match or hidden parameters as rejection rather than review.
    #[serde(default)]
    pub require_clear_signing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AssetAmount {
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decimals: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_raw: Option<String>,
}

impl AssetAmount {
    fn base(&self) -> Result<BigUint, String> {
        base_amount(self.amount.as_deref(), self.amount_raw.as_deref(), self.decimals, &self.token)
    }
    fn token_addr(&self) -> String {
        token_id(&self.token)
    }
}

fn token_id(t: &str) -> String {
    if t.eq_ignore_ascii_case("native") || t.eq_ignore_ascii_case("eth") {
        NATIVE.into()
    } else {
        norm_addr(t).unwrap_or_else(|_| t.to_lowercase())
    }
}

fn base_amount(amount: Option<&str>, raw: Option<&str>, decimals: Option<u32>, token: &str) -> Result<BigUint, String> {
    match (raw, amount) {
        (Some(r), _) => parse_uint(r),
        (None, Some(a)) => {
            let d = decimals
                .or(if token_id(token) == NATIVE { Some(18) } else { None })
                .ok_or("amount in whole units needs decimals (or use amount_raw)")?;
            to_base_units(a, d)
        }
        (None, None) => Err("no amount".into()),
    }
}

impl Intent {
    pub fn hash(&self) -> Result<String, String> {
        let c = ceg_jcs::to_vec(self).map_err(|e| e.to_string())?;
        Ok(format!("sha256:{}", hex::encode(sha256(&c))))
    }

    fn amount_base(&self) -> Result<Option<BigUint>, String> {
        if self.amount.is_none() && self.amount_raw.is_none() {
            return Ok(None);
        }
        base_amount(
            self.amount.as_deref(),
            self.amount_raw.as_deref(),
            self.decimals,
            self.token.as_deref().unwrap_or(""),
        )
        .map(Some)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Approved,
    Review,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Reason {
    pub code: String,
    /// "review" | "reject"
    pub severity: String,
    pub message: String,
}

/// The payload: a transaction or EIP-712 typed data.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Payload {
    Tx(Box<Tx>),
    TypedData(Value),
}

impl Payload {
    /// Accepts `{"tx": {...}}`, `{"typed_data": {...}}` or a bare tx / typed-data object.
    pub fn from_json(v: &Value) -> Result<Payload, String> {
        if let Some(t) = v.get("tx") {
            return Ok(Payload::Tx(Box::new(serde_json::from_value(t.clone()).map_err(|e| format!("tx: {e}"))?)));
        }
        if let Some(t) = v.get("typed_data") {
            return Ok(Payload::TypedData(t.clone()));
        }
        if v.get("primaryType").is_some() {
            return Ok(Payload::TypedData(v.clone()));
        }
        Ok(Payload::Tx(Box::new(serde_json::from_value(v.clone()).map_err(|e| format!("tx: {e}"))?)))
    }

    /// `sha256:<hex>` for transactions, `eip712:<digest>` for typed data.
    pub fn hash(&self) -> Result<String, String> {
        match self {
            Payload::Tx(t) => t.payload_hash(),
            Payload::TypedData(v) => Ok(format!("eip712:{}", TypedData::from_json(v)?.hash()?.digest)),
        }
    }
}

/// Everything [`verify`] takes. Proxy and simulation results come from the host.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub intent: Intent,
    pub payload: Value,
    /// ABI (JSON ABI or human-readable signatures) for the target.
    #[serde(default)]
    pub abi: Option<Value>,
    /// ERC-7730 descriptors to try.
    #[serde(default)]
    pub descriptors: Vec<Value>,
    #[serde(default)]
    pub registry: Registry,
    #[serde(default)]
    pub proxy: Option<Resolution>,
    #[serde(default)]
    pub simulation: Option<Effects>,
    /// Unix seconds, for deadline checks. Hosts pass the wall clock.
    #[serde(default)]
    pub now: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Verdict {
    pub decision: Decision,
    pub reasons: Vec<Reason>,
    pub payload_hash: String,
    pub intent_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded: Option<DecodedCall>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typed_data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clear_sign: Option<ClearSign>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub simulation: Option<Effects>,
    /// One-line human summary of what the payload actually does.
    pub summary: String,
}

struct Ctx {
    reasons: Vec<Reason>,
}

impl Ctx {
    fn reject(&mut self, code: &str, msg: impl Into<String>) {
        self.reasons.push(Reason { code: code.into(), severity: "reject".into(), message: msg.into() });
    }
    fn review(&mut self, code: &str, msg: impl Into<String>) {
        self.reasons.push(Reason { code: code.into(), severity: "review".into(), message: msg.into() });
    }
}

fn name_matches(want: &str, call: &DecodedCall) -> bool {
    if want.contains('(') {
        Function::parse(want).map(|f| f.signature() == call.signature).unwrap_or(false)
    } else {
        want == call.name
    }
}

/// The effective call: unwraps Safe execTransaction (and single-call multicall) to the inner call.
fn effective(call: &DecodedCall, outer_to: &str) -> (String, BigUint, DecodedCall, Option<u8>) {
    if call.name == "execTransaction" {
        if let Some(inner) = call.inner.first() {
            if let Some(d) = &inner.decoded {
                return (
                    inner.to.clone(),
                    parse_uint(&inner.value).unwrap_or_default(),
                    (**d).clone(),
                    Some(inner.operation),
                );
            }
        }
    }
    (outer_to.to_string(), BigUint::zero(), call.clone(), None)
}

fn check_tx(
    intent: &Intent,
    tx: &Tx,
    req: &Request,
    cx: &mut Ctx,
) -> Result<(Option<DecodedCall>, Option<ClearSign>, String), String> {
    if let (Some(want), Some(got)) = (intent.chain_id, tx.chain_id()) {
        if want != got {
            cx.reject("CHAIN_MISMATCH", format!("transaction is for chain {got}, intent is chain {want}"));
        }
    } else if intent.chain_id.is_some() && tx.chain_id().is_none() {
        cx.review("CHAIN_UNSPECIFIED", "transaction does not pin a chainId");
    }
    if let (Some(f), Some(tf)) = (&intent.from, &tx.from) {
        if !addr_eq(f, tf) {
            cx.reject("SIGNER_MISMATCH", format!("transaction is from {tf}, intent signer is {f}"));
        }
    }
    if !tx.authorization_list.is_empty() && !intent.allow_eip7702 {
        let to: Vec<&str> = tx.authorization_list.iter().map(|a| a.address.as_str()).collect();
        cx.reject("EIP7702_DELEGATION", format!("transaction delegates the account's code to {}", to.join(", ")));
    }
    let to = tx.to_addr()?.ok_or("contract creation is not supported by intent verification")?;
    let value = tx.value()?;
    let data = tx.data_bytes()?;
    let abi = match &req.abi {
        Some(a) => parse_abi(a)?,
        None => vec![],
    };
    let max_native = match &intent.max_native {
        Some(m) => to_base_units(m, 18)?,
        None => BigUint::zero(),
    };

    // Proxy pinning applies to the outer target.
    if let Some(p) = &req.proxy {
        if !addr_eq(&p.address, &to) {
            cx.review("PROXY_TARGET_MISMATCH", "proxy resolution is for a different address");
        } else if let Some(exp) = &intent.expected_implementation {
            if !addr_eq(exp, &p.implementation) {
                cx.reject(
                    "IMPLEMENTATION_MISMATCH",
                    format!("{to} now delegates to {}, expected {exp}", p.implementation),
                );
            }
        } else if p.is_proxy {
            cx.review(
                "UPGRADEABLE_TARGET",
                format!(
                    "{to} is an upgradeable proxy ({}) currently pointing at {}",
                    p.chain[0].kind, p.implementation
                ),
            );
        }
    }

    // Native transfer (no calldata).
    if data.is_empty() {
        let summary = format!("send {value} wei to {to}");
        if intent.action != "transfer" || intent.token.as_deref().map(token_id).as_deref() != Some(NATIVE) {
            cx.reject("ACTION_MISMATCH", format!("payload is a plain native transfer, intent is {}", intent.action));
        } else {
            if let Some(r) = &intent.recipient {
                if !addr_eq(r, &to) {
                    cx.reject("RECIPIENT_MISMATCH", format!("sends to {to}, intent recipient is {r}"));
                }
            }
            if let Some(a) = intent.amount_base()? {
                if value != a {
                    cx.reject("AMOUNT_MISMATCH", format!("sends {value} wei, intent is {a}"));
                }
            }
        }
        return Ok((None, None, summary));
    }

    let call = match decode_call(&abi, &to, &data) {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("calldata cannot be decoded ({e}): the signer cannot know what it does");
            if intent.require_clear_signing {
                cx.reject("UNDECODED_CALLDATA", msg)
            } else {
                cx.review("UNDECODED_CALLDATA", msg)
            }
            if value > max_native {
                cx.reject("UNEXPECTED_NATIVE_VALUE", format!("sends {value} wei with an undecoded call"));
            }
            return Ok((None, None, format!("call {} on {to}", crate::util::hex0x(&data[..4.min(data.len())]))));
        }
    };

    // Clear signing.
    let mut cs = None;
    if !req.descriptors.is_empty() {
        let subject =
            Subject::Call { chain_id: tx.chain_id(), from: tx.from.as_deref(), to: &to, value: &value, call: &call };
        let rendered = req.descriptors.iter().map(|d| render(d, &subject, &req.registry)).find(|c| c.matched);
        match &rendered {
            None => {
                let m = "no ERC-7730 descriptor matches this call: it would be blind-signed";
                if intent.require_clear_signing {
                    cx.reject("NO_CLEAR_SIGNING", m)
                } else {
                    cx.review("NO_CLEAR_SIGNING", m)
                }
            }
            Some(c) if !c.hidden.is_empty() => {
                let m = format!("parameters not shown to the signer: {}", c.hidden.join(", "));
                if intent.require_clear_signing {
                    cx.reject("HIDDEN_PARAMETERS", m)
                } else {
                    cx.review("HIDDEN_PARAMETERS", m)
                }
            }
            _ => {}
        }
        cs = rendered;
    } else if intent.require_clear_signing {
        cx.reject("NO_CLEAR_SIGNING", "clear signing required but no ERC-7730 descriptor supplied");
    }

    let (eff_to, inner_value, eff, op) = effective(&call, &to);
    if op == Some(1) && !intent.allow_delegatecall {
        cx.reject(
            "DELEGATECALL",
            format!("Safe transaction delegatecalls into {eff_to}: the target runs with the Safe's full authority"),
        );
    }
    if !matches!(intent.action.as_str(), "contract_call" | "swap") && value > max_native {
        cx.reject("UNEXPECTED_NATIVE_VALUE", format!("call also sends {value} wei"));
    }
    let native_intent = intent.action == "transfer" && intent.token.as_deref().map(token_id).as_deref() == Some(NATIVE);
    let safe_native = call
        .inner
        .first()
        .filter(|i| call.name == "execTransaction" && i.data == "0x")
        .map(|i| parse_uint(&i.value).unwrap_or_default());
    if let Some(v) = safe_native.filter(|v| v > &max_native && !native_intent) {
        cx.reject("UNEXPECTED_NATIVE_VALUE", format!("Safe transaction sends {v} wei"));
    }
    if inner_value > max_native && !native_intent {
        cx.reject("UNEXPECTED_NATIVE_VALUE", format!("Safe transaction sends {inner_value} wei"));
    }
    let addr_arg = |n: &str| eff.arg(n).and_then(Token::as_address).map(String::from);
    let uint_arg = |n: &str| eff.arg(n).and_then(Token::as_uint).cloned();
    let mut summary = format!("{} on {eff_to}", eff.signature);

    match intent.action.as_str() {
        "transfer" => {
            let native = intent.token.as_deref().map(token_id).as_deref() == Some(NATIVE);
            if native {
                // A native transfer with calldata is only legitimate as a Safe execTransaction
                // whose inner call carries no data.
                match call.inner.first().filter(|i| call.name == "execTransaction" && i.data == "0x") {
                    Some(inner) => {
                        let v = parse_uint(&inner.value).unwrap_or_default();
                        summary = format!("Safe sends {v} wei to {}", inner.to);
                        if let Some(r) = &intent.recipient {
                            if !addr_eq(r, &inner.to) {
                                cx.reject(
                                    "RECIPIENT_MISMATCH",
                                    format!("sends to {}, intent recipient is {r}", inner.to),
                                );
                            }
                        }
                        if let Some(a) = intent.amount_base()? {
                            if v != a {
                                cx.reject("AMOUNT_MISMATCH", format!("sends {v} wei, intent is {a}"));
                            }
                        }
                    }
                    None => cx.reject(
                        "ACTION_MISMATCH",
                        format!("payload calls {}, intent is a native transfer", eff.signature),
                    ),
                }
            } else {
                let (recipient, amount) = match eff.signature.as_str() {
                    "transfer(address,uint256)" => (addr_arg("to"), uint_arg("amount")),
                    "transferFrom(address,address,uint256)" => (addr_arg("to"), uint_arg("amount")),
                    "safeTransferFrom(address,address,uint256)" | "safeTransferFrom(address,address,uint256,bytes)" => {
                        (addr_arg("to"), uint_arg("tokenId"))
                    }
                    _ => {
                        cx.reject(
                            "ACTION_MISMATCH",
                            format!("payload calls {}, intent is a token transfer", eff.signature),
                        );
                        (None, None)
                    }
                };
                if let Some(t) = &intent.token {
                    if !addr_eq(t, &eff_to) {
                        cx.reject("TOKEN_MISMATCH", format!("transfer is on {eff_to}, intent token is {t}"));
                    }
                }
                if let (Some(want), Some(got)) = (&intent.recipient, &recipient) {
                    if !addr_eq(want, got) {
                        cx.reject("RECIPIENT_MISMATCH", format!("sends to {got}, intent recipient is {want}"));
                    }
                }
                if let (Some(want), Some(got)) = (intent.amount_base()?, &amount) {
                    if &want != got {
                        cx.reject("AMOUNT_MISMATCH", format!("transfers {got} base units, intent is {want}"));
                    }
                }
                if let (Some(r), Some(a)) = (&recipient, &amount) {
                    summary = format!("transfer {a} of {eff_to} to {r}");
                }
            }
        }
        "approve" | "revoke" => match eff.signature.as_str() {
            "approve(address,uint256)" | "increaseAllowance(address,uint256)" => {
                let spender = addr_arg("spender").unwrap_or_default();
                let amount = uint_arg("amount").or_else(|| uint_arg("addedValue")).unwrap_or_default();
                summary = format!(
                    "approve {spender} to spend {} of {eff_to}",
                    if is_unlimited(&amount) { "UNLIMITED".into() } else { amount.to_str_radix(10) }
                );
                if let Some(t) = &intent.token {
                    if !addr_eq(t, &eff_to) {
                        cx.reject("TOKEN_MISMATCH", format!("approval is on {eff_to}, intent token is {t}"));
                    }
                }
                if let Some(s) = &intent.spender {
                    if !addr_eq(s, &spender) {
                        cx.reject("SPENDER_MISMATCH", format!("approves {spender}, intent spender is {s}"));
                    }
                }
                if intent.action == "revoke" {
                    if !amount.is_zero() {
                        cx.reject("AMOUNT_MISMATCH", format!("revoke intent but approves {amount}"));
                    }
                } else {
                    if is_unlimited(&amount) && !intent.allow_unlimited {
                        cx.reject("UNLIMITED_APPROVAL", format!("grants {spender} an unlimited allowance"));
                    }
                    if let Some(max) = intent.amount_base()? {
                        if amount > max && !(is_unlimited(&amount) && intent.allow_unlimited) {
                            cx.reject(
                                "AMOUNT_EXCEEDS_INTENT",
                                format!("approves {amount}, intent allows at most {max}"),
                            );
                        }
                    }
                }
            }
            "setApprovalForAll(address,bool)" => {
                let op_addr = addr_arg("operator").unwrap_or_default();
                let on = matches!(eff.arg("approved"), Some(Token::Bool(true)));
                summary =
                    format!("{} operator {op_addr} for all tokens of {eff_to}", if on { "grant" } else { "revoke" });
                if on && intent.action == "revoke" {
                    cx.reject("AMOUNT_MISMATCH", "revoke intent but grants operator approval");
                }
                if on && !intent.allow_unlimited {
                    cx.reject(
                        "SET_APPROVAL_FOR_ALL",
                        format!("grants {op_addr} control of every token in the collection"),
                    );
                }
                if let Some(s) = &intent.spender {
                    if !addr_eq(s, &op_addr) {
                        cx.reject("SPENDER_MISMATCH", format!("operator {op_addr}, intent spender is {s}"));
                    }
                }
            }
            other => cx.reject("ACTION_MISMATCH", format!("payload calls {other}, intent is an approval")),
        },
        "swap" | "contract_call" => {
            if let Some(c) = &intent.contract {
                if !addr_eq(c, &eff_to) {
                    cx.reject("TARGET_MISMATCH", format!("calls {eff_to}, intent contract is {c}"));
                }
            }
            if let Some(f) = &intent.function {
                if !name_matches(f, &eff) {
                    cx.reject("FUNCTION_MISMATCH", format!("calls {}, intent function is {f}", eff.signature));
                }
            }
            if value > max_native {
                cx.reject("UNEXPECTED_NATIVE_VALUE", format!("sends {value} wei, intent allows {max_native}"));
            }
            // Approvals hidden inside a generic call are a classic drainer pattern.
            for c in std::iter::once(&eff).chain(eff.inner.iter().filter_map(|i| i.decoded.as_deref())) {
                if matches!(c.name.as_str(), "approve" | "setApprovalForAll" | "increaseAllowance" | "permit") {
                    cx.review("EMBEDDED_APPROVAL", format!("call contains {}", c.signature));
                }
            }
        }
        "sign_typed" => cx.reject("ACTION_MISMATCH", "intent is a typed-data signature but payload is a transaction"),
        other => return Err(format!("unknown intent action {other:?}")),
    }

    if matches!(
        eff.name.as_str(),
        "addOwnerWithThreshold"
            | "removeOwner"
            | "changeThreshold"
            | "enableModule"
            | "setGuard"
            | "upgradeTo"
            | "upgradeToAndCall"
    ) && !intent.allow_privileged
    {
        cx.reject("PRIVILEGED_CALL", format!("{} changes control of {eff_to}", eff.signature));
    }
    Ok((Some(call), cs, summary))
}

fn check_typed(intent: &Intent, v: &Value, req: &Request, cx: &mut Ctx) -> Result<(Option<ClearSign>, String), String> {
    let td = TypedData::from_json(v)?;
    let is_3009 = matches!(td.primary_type.as_str(), "TransferWithAuthorization" | "ReceiveWithAuthorization");
    if intent.action != "sign_typed" && intent.action != "approve" && !(is_3009 && intent.action == "transfer") {
        cx.reject(
            "ACTION_MISMATCH",
            format!("payload is an EIP-712 {} signature, intent is {}", td.primary_type, intent.action),
        );
    }
    if let (Some(want), Some(got)) = (intent.chain_id, td.chain_id()) {
        if want != got {
            cx.reject("CHAIN_MISMATCH", format!("domain chainId {got}, intent chain {want}"));
        }
    }
    if td.chain_id().is_none() {
        cx.review("DOMAIN_NO_CHAIN", "typed-data domain has no chainId: the signature may replay on other chains");
    }
    let vc = td.verifying_contract();
    if let Some(c) = intent.contract.as_ref().or(intent.token.as_ref()) {
        match &vc {
            Some(got) if addr_eq(c, got) => {}
            Some(got) => cx.reject("DOMAIN_MISMATCH", format!("verifyingContract {got}, intent contract {c}")),
            None => cx.review("DOMAIN_NO_CONTRACT", "typed-data domain has no verifyingContract"),
        }
    }
    if let Some(p) = &intent.primary_type {
        if p != &td.primary_type {
            cx.reject("PRIMARY_TYPE_MISMATCH", format!("signs {}, intent expects {p}", td.primary_type));
        }
    }
    let m = &td.message;
    let pt = td.primary_type.as_str();
    let is_permit = matches!(
        pt,
        "Permit"
            | "PermitSingle"
            | "PermitBatch"
            | "PermitTransferFrom"
            | "PermitBatchTransferFrom"
            | "PermitWitnessTransferFrom"
    );
    let mut summary = format!("sign {pt} for {}", vc.clone().unwrap_or_else(|| "?".into()));
    if is_permit {
        let spender = m.get("spender").and_then(Value::as_str).map(String::from);
        let amount = m
            .get("value")
            .or_else(|| m.pointer("/details/amount"))
            .or_else(|| m.pointer("/permitted/amount"))
            .and_then(|v| uint_from_json(v).ok());
        summary = format!(
            "permit {} to spend {} via {pt}",
            spender.clone().unwrap_or("?".into()),
            amount
                .as_ref()
                .map(|a| if is_unlimited(a) { "UNLIMITED".into() } else { a.to_str_radix(10) })
                .unwrap_or("?".into())
        );
        if intent.action != "approve" && intent.primary_type.as_deref() != Some(pt) {
            cx.reject(
                "PERMIT_SIGNATURE",
                format!("{pt} signature authorizes token spending ({summary}), which the intent does not mention"),
            );
        }
        if let (Some(want), Some(got)) = (&intent.spender, &spender) {
            if !addr_eq(want, got) {
                cx.reject("SPENDER_MISMATCH", format!("permit spender {got}, intent spender {want}"));
            }
        }
        if let Some(a) = &amount {
            if is_unlimited(a) && !intent.allow_unlimited {
                cx.reject("UNLIMITED_APPROVAL", "permit grants an unlimited allowance");
            }
            if let Some(max) = intent.amount_base()? {
                if a > &max && !(is_unlimited(a) && intent.allow_unlimited) {
                    cx.reject("AMOUNT_EXCEEDS_INTENT", format!("permit amount {a}, intent allows at most {max}"));
                }
            }
        }
    }
    if is_3009 {
        // EIP-3009: the signature itself moves tokens (x402 "exact" EVM payments use this).
        let field = |k: &str| m.get(k).and_then(Value::as_str).map(String::from);
        let to = field("to");
        let value = m.get("value").and_then(|v| uint_from_json(v).ok());
        summary = format!(
            "transfer {} of {} to {} by EIP-3009 {pt}",
            value.as_ref().map(|v| v.to_str_radix(10)).unwrap_or("?".into()),
            vc.clone().unwrap_or("?".into()),
            to.clone().unwrap_or("?".into())
        );
        if intent.action != "transfer" && intent.primary_type.as_deref() != Some(pt) {
            cx.reject(
                "TRANSFER_AUTHORIZATION",
                format!("{pt} signature moves tokens ({summary}), which the intent does not mention"),
            );
        }
        match (&intent.recipient, &to) {
            (Some(want), Some(got)) if !addr_eq(want, got) => {
                cx.reject("RECIPIENT_MISMATCH", format!("authorizes payment to {got}, intent recipient is {want}"))
            }
            (None, _) => cx.review("RECIPIENT_UNSPECIFIED", "intent does not name the payee"),
            _ => {}
        }
        if let (Some(want), Some(got)) = (&intent.from, field("from")) {
            if !addr_eq(want, &got) {
                cx.reject("SIGNER_MISMATCH", format!("authorization is from {got}, intent signer is {want}"));
            }
        }
        if let Some(v) = &value {
            if let Some(want) = intent.amount_base()? {
                if v != &want {
                    cx.reject("AMOUNT_MISMATCH", format!("authorizes {v} base units, intent is {want}"));
                }
            }
            if let Some(ms) = &intent.max_spend {
                if v > &ms.base()? {
                    cx.reject(
                        "AMOUNT_EXCEEDS_INTENT",
                        format!("authorizes {v} base units, intent allows at most {}", ms.base()?),
                    );
                }
            }
        }
    }
    // Deadlines / expirations anywhere in the message.
    if let (Some(max), Some(now)) = (intent.max_validity_secs, req.now) {
        for p in [
            "/deadline",
            "/expiry",
            "/expiration",
            "/details/expiration",
            "/sigDeadline",
            "/endTime",
            "/validTo",
            "/validBefore",
        ] {
            if let Some(d) = m.pointer(p).and_then(|v| uint_from_json(v).ok()) {
                let limit = BigUint::from(now + max);
                if d > limit {
                    cx.reject("VALIDITY_TOO_LONG", format!("{} is {d}, more than {max}s from now", &p[1..]));
                }
            }
        }
    }
    let mut cs = None;
    if !req.descriptors.is_empty() {
        let r =
            req.descriptors.iter().map(|d| render(d, &Subject::Typed { data: &td }, &req.registry)).find(|c| c.matched);
        match &r {
            None => {
                let msg = "no ERC-7730 descriptor matches this typed data";
                if intent.require_clear_signing {
                    cx.reject("NO_CLEAR_SIGNING", msg)
                } else {
                    cx.review("NO_CLEAR_SIGNING", msg)
                }
            }
            Some(c) if !c.hidden.is_empty() => {
                let msg = format!("fields not shown to the signer: {}", c.hidden.join(", "));
                if intent.require_clear_signing {
                    cx.reject("HIDDEN_PARAMETERS", msg)
                } else {
                    cx.review("HIDDEN_PARAMETERS", msg)
                }
            }
            _ => {}
        }
        cs = r;
    } else if intent.require_clear_signing {
        cx.reject("NO_CLEAR_SIGNING", "clear signing required but no ERC-7730 descriptor supplied");
    }
    Ok((cs, summary))
}

fn check_simulation(intent: &Intent, sim: &Effects, signer: Option<&str>, cx: &mut Ctx) -> Result<(), String> {
    if !sim.success {
        cx.reject(
            "SIMULATION_REVERTED",
            format!("simulation reverted: {}", sim.revert_reason.clone().unwrap_or_default()),
        );
        return Ok(());
    }
    if !sim.privileged.is_empty() && !intent.allow_privileged {
        cx.reject("PRIVILEGED_EFFECT", sim.privileged.join("; "));
    }
    let Some(signer) = signer else {
        cx.review("SIMULATION_NO_SIGNER", "signer unknown: cannot attribute simulated asset changes");
        return Ok(());
    };
    // What may leave the signer's account.
    let mut allowed: Vec<(String, BigUint)> = Vec::new();
    match intent.action.as_str() {
        "transfer" => {
            if let (Some(t), Some(a)) = (&intent.token, intent.amount_base()?) {
                allowed.push((token_id(t), a));
            }
        }
        "swap" | "contract_call" => {
            if let Some(ms) = &intent.max_spend {
                allowed.push((ms.token_addr(), ms.base()?));
            }
        }
        _ => {}
    }
    if let Some(m) = &intent.max_native {
        let a = to_base_units(m, 18)?;
        match allowed.iter_mut().find(|(t, _)| t == NATIVE) {
            Some(e) => e.1 += a,
            None => allowed.push((NATIVE.into(), a)),
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    for d in sim.outflows(signer) {
        if !seen.insert(d.asset.token.clone()) {
            continue;
        }
        let lost: BigUint = (-sim.delta_of(signer, &d.asset.token)).to_biguint().unwrap_or_default();
        if lost.is_zero() {
            continue;
        }
        match allowed.iter().find(|(t, _)| *t == d.asset.token) {
            None => cx.reject(
                "UNEXPECTED_OUTFLOW",
                format!(
                    "simulation: signer loses {lost} of {} ({}), not part of the intent",
                    d.asset.token, d.asset.standard
                ),
            ),
            Some((_, max)) if &lost > max => cx.reject(
                "OUTFLOW_EXCEEDS_INTENT",
                format!("simulation: signer loses {lost} of {}, intent allows {max}", d.asset.token),
            ),
            _ => {}
        }
    }
    if intent.action == "transfer" {
        if let (Some(r), Some(t)) = (&intent.recipient, &intent.token) {
            if let Some(a) = intent.amount_base()? {
                let got = sim.delta_of(r, &token_id(t));
                if got < BigInt::from(a.clone()) {
                    cx.reject("RECIPIENT_UNDERPAID", format!("simulation: recipient receives {got}, intent is {a}"));
                }
            }
        }
    }
    if let Some(mr) = &intent.min_receive {
        let got = sim.delta_of(signer, &mr.token_addr());
        let want = BigInt::from(mr.base()?);
        if got < want {
            cx.reject(
                "RECEIVE_BELOW_MINIMUM",
                format!("simulation: signer receives {got} of {}, intent minimum {want}", mr.token),
            );
        }
    }
    for a in &sim.approvals {
        if !addr_eq(&a.owner, signer) || a.amount == "0" || a.amount == "revoked" {
            continue;
        }
        let expected = matches!(intent.action.as_str(), "approve")
            && intent.spender.as_deref().is_none_or(|s| addr_eq(s, &a.spender));
        if !expected {
            cx.reject(
                "UNEXPECTED_APPROVAL",
                format!("simulation: signer grants {} an allowance of {} on {}", a.spender, a.amount, a.token),
            );
        }
    }
    Ok(())
}

/// Verifies a payload against an intent.
pub fn verify(req: &Request) -> Result<Verdict, String> {
    let payload = Payload::from_json(&req.payload)?;
    let mut cx = Ctx { reasons: vec![] };
    let intent = &req.intent;
    let (decoded, typed, cs, summary, signer) = match &payload {
        Payload::Tx(tx) => {
            let (d, cs, s) = check_tx(intent, tx, req, &mut cx)?;
            (d, None, cs, s, tx.from.clone().or(intent.from.clone()))
        }
        Payload::TypedData(v) => {
            let (cs, s) = check_typed(intent, v, req, &mut cx)?;
            (None, Some(json!(TypedData::from_json(v)?.hash()?)), cs, s, intent.from.clone())
        }
    };
    if let Some(sim) = &req.simulation {
        check_simulation(intent, sim, signer.as_deref(), &mut cx)?;
    } else if matches!(payload, Payload::Tx(_)) && matches!(intent.action.as_str(), "swap" | "contract_call") {
        cx.review("NOT_SIMULATED", "generic contract call was not simulated: effects are unverified");
    }
    let decision = if cx.reasons.iter().any(|r| r.severity == "reject") {
        Decision::Rejected
    } else if cx.reasons.is_empty() {
        Decision::Approved
    } else {
        Decision::Review
    };
    Ok(Verdict {
        decision,
        reasons: cx.reasons,
        payload_hash: payload.hash()?,
        intent_hash: intent.hash()?,
        decoded,
        typed_data: typed,
        clear_sign: cs,
        simulation: req.simulation.clone(),
        summary,
    })
}
