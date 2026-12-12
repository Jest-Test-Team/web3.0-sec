//! ERC-7730 clear-signing descriptors: matching, rendering and lint.
//!
//! A descriptor binds a contract (or an EIP-712 domain) to display formats: for each function
//! (or primary type) an `intent` label and the `fields` a wallet must show. Rendering resolves
//! field paths against decoded calldata (`#.` data root, `@.` container: to/from/value/chainId,
//! `$.` the descriptor itself) and formats values (tokenAmount, addressName, date, ...).
//! Parameters that no field displays and that are not `excluded` are reported as hidden:
//! a signer cannot see them, which is exactly what blind-signing attacks exploit.

use crate::abi::{DecodedCall, Function, ParamType, parse_abi};
use crate::eip712::TypedData;
use crate::util::{addr_eq, checksum, format_units, norm_addr, uint_from_json};
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Token metadata for amount formatting.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenInfo {
    pub symbol: String,
    pub decimals: u32,
}

/// What is being rendered.
pub enum Subject<'a> {
    Call { chain_id: Option<u64>, from: Option<&'a str>, to: &'a str, value: &'a BigUint, call: &'a DecodedCall },
    Typed { data: &'a TypedData },
}

/// Lookups available to the renderer.
#[derive(Default, Clone, Debug, Serialize, Deserialize)]
pub struct Registry {
    /// Lowercase token address -> metadata.
    #[serde(default)]
    pub tokens: BTreeMap<String, TokenInfo>,
    /// Lowercase address -> trusted local name.
    #[serde(default)]
    pub address_book: BTreeMap<String, String>,
}

impl Registry {
    pub fn token(&self, addr: &str) -> Option<&TokenInfo> {
        norm_addr(addr).ok().and_then(|a| self.tokens.get(&a))
    }
    pub fn name(&self, addr: &str) -> Option<&String> {
        norm_addr(addr).ok().and_then(|a| self.address_book.get(&a))
    }
}

/// One displayed field.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RenderedField {
    pub label: String,
    pub value: String,
    pub path: String,
    pub format: String,
}

/// The clear-signing screen.
#[derive(Debug, Clone, Serialize, Default)]
pub struct ClearSign {
    pub matched: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intent: Option<String>,
    pub fields: Vec<RenderedField>,
    /// Parameters neither displayed nor excluded.
    pub hidden: Vec<String>,
    pub warnings: Vec<String>,
}

fn native_symbol(chain: Option<u64>) -> &'static str {
    match chain {
        Some(137) => "POL",
        Some(56) => "BNB",
        Some(43114) => "AVAX",
        Some(100) => "xDAI",
        _ => "ETH",
    }
}

fn deployments_match(ctx: &Value, chain: Option<u64>, addr: Option<&str>) -> bool {
    let Some(deps) = ctx.get("deployments").and_then(Value::as_array) else { return true };
    deps.iter().any(|d| {
        let c_ok = match (d.get("chainId").and_then(Value::as_u64), chain) {
            (Some(c), Some(want)) => c == want,
            _ => true,
        };
        let a_ok = match (d.get("address").and_then(Value::as_str), addr) {
            (Some(a), Some(want)) => addr_eq(a, want),
            _ => true,
        };
        c_ok && a_ok
    })
}

/// Finds the display format for the subject. Returns (key, format object).
pub fn find_format<'a>(desc: &'a Value, subject: &Subject) -> Option<(String, &'a Value)> {
    let formats = desc.pointer("/display/formats")?.as_object()?;
    match subject {
        Subject::Call { chain_id, to, call, .. } => {
            let ctx = desc.pointer("/context/contract")?;
            if !deployments_match(ctx, *chain_id, Some(to)) {
                return None;
            }
            formats
                .iter()
                .find(|(k, _)| {
                    Function::parse(k).map(|f| crate::util::hex0x(&f.selector()) == call.selector).unwrap_or(false)
                })
                .map(|(k, v)| (k.clone(), v))
        }
        Subject::Typed { data } => {
            let ctx = desc.pointer("/context/eip712")?;
            if !deployments_match(ctx, data.chain_id(), data.verifying_contract().as_deref()) {
                return None;
            }
            let et = data.encode_type(&data.primary_type);
            formats
                .iter()
                .find(|(k, _)| {
                    *k == &et || *k == &data.primary_type || k.split('(').next() == Some(data.primary_type.as_str())
                })
                .map(|(k, v)| (k.clone(), v))
        }
    }
}

/// Resolves `$ref` against the descriptor and merges the field's own keys over it.
fn resolve_ref(desc: &Value, field: &Value) -> Value {
    let Some(r) = field.get("$ref").and_then(Value::as_str) else { return field.clone() };
    let ptr = r.trim_start_matches("$.").replace('.', "/");
    let mut base = desc.pointer(&format!("/{ptr}")).cloned().unwrap_or(json!({}));
    if let (Some(b), Some(f)) = (base.as_object_mut(), field.as_object()) {
        for (k, v) in f {
            if k == "$ref" {
                continue;
            }
            if k == "params" {
                if let (Some(bp), Some(fp)) = (b.entry("params").or_insert(json!({})).as_object_mut(), v.as_object()) {
                    for (pk, pv) in fp {
                        bp.insert(pk.clone(), pv.clone());
                    }
                    continue;
                }
            }
            b.insert(k.clone(), v.clone());
        }
    }
    base
}

/// Path roots.
struct Roots<'a> {
    data: Value,
    container: Value,
    desc: &'a Value,
}

/// Resolves a path to zero or more values (`[]` expands arrays).
fn resolve(roots: &Roots, path: &str, prefix: &str) -> Vec<Value> {
    let (root, rest) = if let Some(r) = path.strip_prefix("@.") {
        (&roots.container, r.to_string())
    } else if let Some(r) = path.strip_prefix("$.") {
        (roots.desc, r.to_string())
    } else {
        let r = path.strip_prefix("#.").unwrap_or(path);
        (&roots.data, if prefix.is_empty() { r.to_string() } else { format!("{prefix}.{r}") })
    };
    let mut cur = vec![root.clone()];
    for seg in split_path(&rest) {
        let mut next = Vec::new();
        for v in cur {
            match seg.as_str() {
                "[]" => {
                    if let Some(a) = v.as_array() {
                        next.extend(a.iter().cloned());
                    }
                }
                s if s.starts_with('[') && s.ends_with(']') => {
                    if let (Some(a), Ok(i)) = (v.as_array(), s[1..s.len() - 1].parse::<i64>()) {
                        let idx = if i < 0 { a.len() as i64 + i } else { i };
                        if let Some(x) = usize::try_from(idx).ok().and_then(|i| a.get(i)) {
                            next.push(x.clone());
                        }
                    }
                }
                s => {
                    if let Some(x) = v.get(s) {
                        next.push(x.clone());
                    }
                }
            }
        }
        cur = next;
    }
    cur
}

fn split_path(p: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in p.split('.').filter(|s| !s.is_empty()) {
        // "recipients[]" or "items[0]" -> "recipients", "[]"
        if let Some(i) = part.find('[') {
            if i > 0 {
                out.push(part[..i].to_string());
            }
            let mut rest = &part[i..];
            while let Some(end) = rest.find(']') {
                out.push(rest[..=end].to_string());
                rest = &rest[end + 1..];
            }
        } else {
            out.push(part.to_string());
        }
    }
    out
}

fn top_level(path: &str) -> Option<String> {
    if path.starts_with("@.") || path.starts_with("$.") {
        return None;
    }
    split_path(path.strip_prefix("#.").unwrap_or(path)).into_iter().next().filter(|s| !s.starts_with('['))
}

fn short(addr: &str) -> String {
    checksum(addr).unwrap_or_else(|_| addr.to_string())
}

fn fmt_duration(secs: &BigUint) -> String {
    let Some(mut s) = secs.to_u64_digits().first().copied().or(Some(0)) else { return secs.to_string() };
    if secs.bits() > 64 {
        return format!("{secs} s");
    }
    let mut parts = Vec::new();
    for (unit, n) in [("d", 86400u64), ("h", 3600), ("m", 60), ("s", 1)] {
        if s >= n {
            parts.push(format!("{}{unit}", s / n));
            s %= n;
        }
    }
    if parts.is_empty() { "0s".into() } else { parts.join(" ") }
}

fn fmt_timestamp(secs: &BigUint) -> String {
    let Some(t) = secs.to_u64_digits().first().copied().or(Some(0)).filter(|_| secs.bits() <= 40) else {
        return secs.to_string();
    };
    // Civil-from-days (Howard Hinnant), UTC.
    let days = (t / 86400) as i64;
    let rem = t % 86400;
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

struct Renderer<'a> {
    desc: &'a Value,
    reg: &'a Registry,
    roots: Roots<'a>,
    chain: Option<u64>,
    contract: Option<String>,
    warnings: Vec<String>,
    used: BTreeSet<String>,
}

impl Renderer<'_> {
    fn token_for(&self, params: &Value, prefix: &str) -> Option<(String, TokenInfo)> {
        let addr = if let Some(p) = params.get("tokenPath").and_then(Value::as_str) {
            resolve(&self.roots, p, prefix).into_iter().next().and_then(|v| v.as_str().map(String::from))
        } else {
            params.get("token").and_then(Value::as_str).map(String::from)
        }?;
        if let Some(natives) = params.get("nativeCurrencyAddress") {
            let list: Vec<&str> = match natives {
                Value::String(s) => vec![s.as_str()],
                Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
                _ => vec![],
            };
            if list.iter().any(|n| addr_eq(n, &addr)) {
                return Some((addr, TokenInfo { symbol: native_symbol(self.chain).into(), decimals: 18 }));
            }
        }
        if let Some(t) = self.reg.token(&addr) {
            return Some((addr, t.clone()));
        }
        // The descriptor's own token metadata applies to its own contract.
        if let (Some(c), Some(meta)) = (&self.contract, self.desc.pointer("/metadata/token")) {
            if addr_eq(c, &addr) {
                let symbol =
                    meta.get("ticker").or(meta.get("symbol")).and_then(Value::as_str).unwrap_or("?").to_string();
                let decimals = meta.get("decimals").and_then(Value::as_u64).unwrap_or(0) as u32;
                return Some((addr, TokenInfo { symbol, decimals }));
            }
        }
        None
    }

    fn format_value(&mut self, v: &Value, format: &str, params: &Value, prefix: &str, path: &str) -> String {
        let as_uint = || uint_from_json(v).ok();
        match format {
            "addressName" | "address" => {
                let a = v.as_str().unwrap_or_default();
                match self.reg.name(a) {
                    Some(n) => format!("{n} ({})", short(a)),
                    None => short(a),
                }
            }
            "amount" => match as_uint() {
                Some(u) => format!("{} {}", format_units(&u, 18), native_symbol(self.chain)),
                None => v.to_string(),
            },
            "tokenAmount" => {
                let Some(u) = as_uint() else { return v.to_string() };
                if let Some(th) = params.get("threshold").and_then(|t| uint_from_json(t).ok()) {
                    if u >= th {
                        return params.get("message").and_then(Value::as_str).unwrap_or("Unlimited").to_string();
                    }
                }
                match self.token_for(params, prefix) {
                    Some((_, t)) => format!("{} {}", format_units(&u, t.decimals), t.symbol),
                    None => {
                        self.warnings.push(format!("{path}: unknown token, amount shown in base units"));
                        format!("{u} (unknown token)")
                    }
                }
            }
            "date" => match (as_uint(), params.get("encoding").and_then(Value::as_str)) {
                (Some(u), Some("blockheight")) => format!("block {u}"),
                (Some(u), _) => fmt_timestamp(&u),
                _ => v.to_string(),
            },
            "duration" => as_uint().map(|u| fmt_duration(&u)).unwrap_or_else(|| v.to_string()),
            "unit" => match as_uint() {
                Some(u) => {
                    let d = params.get("decimals").and_then(Value::as_u64).unwrap_or(0) as u32;
                    format!("{}{}", format_units(&u, d), params.get("base").and_then(Value::as_str).unwrap_or(""))
                }
                None => v.to_string(),
            },
            "enum" => {
                let r = params.get("$ref").and_then(Value::as_str).unwrap_or_default();
                let table = self
                    .desc
                    .pointer(&format!("/{}", r.trim_start_matches("$.").replace('.', "/")))
                    .cloned()
                    .unwrap_or(json!({}));
                let key = match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                table.get(&key).and_then(Value::as_str).map(String::from).unwrap_or_else(|| {
                    self.warnings.push(format!("{path}: value {key} not in enum"));
                    key
                })
            }
            "nftName" => {
                let coll = params
                    .get("collectionPath")
                    .and_then(Value::as_str)
                    .and_then(|p| resolve(&self.roots, p, prefix).into_iter().next())
                    .and_then(|v| v.as_str().map(short));
                format!(
                    "{} #{}",
                    coll.unwrap_or_else(|| "NFT".into()),
                    v.as_str().map(String::from).unwrap_or_else(|| v.to_string())
                )
            }
            "calldata" => {
                let callee = params
                    .get("calleePath")
                    .and_then(Value::as_str)
                    .and_then(|p| resolve(&self.roots, p, prefix).into_iter().next())
                    .and_then(|v| v.as_str().map(short))
                    .unwrap_or_else(|| "?".into());
                let data = v.as_str().unwrap_or_default();
                format!("call to {callee}: {}", &data[..data.len().min(10)])
            }
            "raw" => match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            },
            other => {
                self.warnings.push(format!("{path}: unsupported format {other:?}, shown raw"));
                match v {
                    Value::String(s) => s.clone(),
                    o => o.to_string(),
                }
            }
        }
    }

    fn render_fields(&mut self, fields: &[Value], prefix: &str, out: &mut Vec<RenderedField>) {
        for f in fields {
            let f = resolve_ref(self.desc, f);
            let path = f.get("path").and_then(Value::as_str).unwrap_or_default().to_string();
            if let Some(nested) = f.get("fields").and_then(Value::as_array) {
                let p = path.strip_prefix("#.").unwrap_or(&path);
                let np = if prefix.is_empty() { p.to_string() } else { format!("{prefix}.{p}") };
                if let Some(t) = top_level(&path) {
                    self.used.insert(if prefix.is_empty() {
                        t
                    } else {
                        prefix.split('.').next().unwrap_or_default().to_string()
                    });
                }
                self.render_fields(nested, &np, out);
                continue;
            }
            let label = f.get("label").and_then(Value::as_str).unwrap_or(&path).to_string();
            let format = f.get("format").and_then(Value::as_str).unwrap_or("raw").to_string();
            let params = f.get("params").cloned().unwrap_or(json!({}));
            if let Some(t) = top_level(&path) {
                self.used.insert(if prefix.is_empty() {
                    t
                } else {
                    prefix.split('.').next().unwrap_or_default().to_string()
                });
            }
            let values = resolve(&self.roots, &path, prefix);
            if values.is_empty() {
                self.warnings.push(format!("field {label:?}: path {path:?} not found"));
                continue;
            }
            let shown: Vec<String> =
                values.iter().map(|v| self.format_value(v, &format, &params, prefix, &path)).collect();
            out.push(RenderedField {
                label,
                value: shown.join(", "),
                path: if prefix.is_empty() { path } else { format!("{prefix}.{path}") },
                format,
            });
        }
    }
}

/// Renders the subject with a descriptor. If no format matches, `matched` is false and the
/// caller should treat the payload as blind-signed.
pub fn render(desc: &Value, subject: &Subject, reg: &Registry) -> ClearSign {
    let Some((key, fmt)) = find_format(desc, subject) else {
        return ClearSign {
            warnings: vec!["no ERC-7730 format matches this payload: it would be blind-signed".into()],
            ..Default::default()
        };
    };
    let (data, container, chain, contract, params): (Value, Value, Option<u64>, Option<String>, Vec<String>) =
        match subject {
            Subject::Call { chain_id, from, to, value, call } => (
                call.args_json(),
                json!({"to": to, "from": from, "value": value.to_str_radix(10), "chainId": chain_id}),
                *chain_id,
                Some(to.to_string()),
                call.args.iter().map(|a| a.name.clone()).collect(),
            ),
            Subject::Typed { data } => (
                data.message.clone(),
                json!({"to": data.verifying_contract(), "chainId": data.chain_id()}),
                data.chain_id(),
                data.verifying_contract(),
                data.types
                    .get(&data.primary_type)
                    .map(|fs| fs.iter().map(|f| f.name.clone()).collect())
                    .unwrap_or_default(),
            ),
        };
    let mut r = Renderer {
        desc,
        reg,
        roots: Roots { data, container, desc },
        chain,
        contract,
        warnings: vec![],
        used: BTreeSet::new(),
    };
    let mut fields = Vec::new();
    r.render_fields(fmt.get("fields").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]), "", &mut fields);
    let excluded: BTreeSet<String> = fmt
        .get("excluded")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).filter_map(top_level).collect())
        .unwrap_or_default();
    let hidden: Vec<String> = params.into_iter().filter(|p| !r.used.contains(p) && !excluded.contains(p)).collect();
    for req in fmt.get("required").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
        if let Some(t) = top_level(req) {
            if !r.used.contains(&t) {
                r.warnings.push(format!("required field {req:?} is not displayed"));
            }
        }
    }
    ClearSign {
        matched: true,
        format_key: Some(key),
        intent: fmt.get("intent").map(|i| match i {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        }),
        fields,
        hidden,
        warnings: r.warnings,
    }
}

/// Lint severity.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

/// A lint finding, located by JSON pointer.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Diagnostic {
    pub severity: Severity,
    pub pointer: String,
    pub message: String,
}

const FORMATS: &[&str] =
    &["raw", "addressName", "calldata", "amount", "tokenAmount", "nftName", "date", "duration", "unit", "enum"];

fn ptr_escape(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}

fn param_type<'a>(inputs: &'a [(String, ParamType)], path: &str) -> Option<&'a ParamType> {
    let segs = split_path(path.strip_prefix("#.").unwrap_or(path));
    let mut cur: Option<&ParamType> = None;
    let mut list = inputs;
    for s in segs {
        if s.starts_with('[') {
            cur = match cur? {
                ParamType::Array(t) | ParamType::FixedArray(t, _) => Some(t.as_ref()),
                _ => return None,
            };
            if let Some(ParamType::Tuple(items)) = cur {
                list = items;
            }
            continue;
        }
        cur = Some(&list.iter().find(|(n, _)| *n == s)?.1);
        if let Some(ParamType::Tuple(items)) = cur {
            list = items;
        }
    }
    cur
}

/// Lints a descriptor: structure, deployments, format keys against the inline ABI, field paths,
/// format/type compatibility, `$ref`s, required and hidden parameters.
pub fn lint(desc: &Value) -> Vec<Diagnostic> {
    let mut d = Vec::new();
    let mut push = |sev, ptr: String, msg: String| d.push(Diagnostic { severity: sev, pointer: ptr, message: msg });
    let Some(obj) = desc.as_object() else {
        push(Severity::Error, "".into(), "descriptor must be a JSON object".into());
        return d;
    };
    for k in obj.keys() {
        if !["$schema", "context", "metadata", "display", "includes", "$id"].contains(&k.as_str()) {
            push(Severity::Warning, format!("/{}", ptr_escape(k)), format!("unknown top-level key {k:?}"));
        }
    }
    let contract = desc.pointer("/context/contract");
    let eip712 = desc.pointer("/context/eip712");
    if contract.is_none() && eip712.is_none() {
        push(Severity::Error, "/context".into(), "context must contain contract or eip712".into());
    }
    let ctx_ptr = if contract.is_some() { "/context/contract" } else { "/context/eip712" };
    if let Some(deps) = desc.pointer(&format!("{ctx_ptr}/deployments")).and_then(Value::as_array) {
        for (i, dep) in deps.iter().enumerate() {
            if dep.get("chainId").and_then(Value::as_u64).is_none() {
                push(
                    Severity::Error,
                    format!("{ctx_ptr}/deployments/{i}/chainId"),
                    "chainId must be an integer".into(),
                );
            }
            if dep.get("address").and_then(Value::as_str).map(|a| norm_addr(a).is_err()).unwrap_or(true) {
                push(
                    Severity::Error,
                    format!("{ctx_ptr}/deployments/{i}/address"),
                    "address must be a 20-byte hex address".into(),
                );
            }
        }
    } else {
        push(
            Severity::Warning,
            format!("{ctx_ptr}/deployments"),
            "no deployments: the descriptor would match any contract".into(),
        );
    }
    let abi: Option<Vec<Function>> = match contract.and_then(|c| c.get("abi")) {
        Some(a @ Value::Array(_)) => match parse_abi(a) {
            Ok(f) => Some(f),
            Err(e) => {
                push(Severity::Error, "/context/contract/abi".into(), format!("invalid ABI: {e}"));
                None
            }
        },
        Some(Value::String(url)) => {
            push(
                Severity::Info,
                "/context/contract/abi".into(),
                format!("ABI is referenced by URL ({url}); fields cannot be type-checked offline"),
            );
            None
        }
        _ => None,
    };
    let enums = desc.pointer("/metadata/enums").cloned().unwrap_or(json!({}));
    let Some(formats) = desc.pointer("/display/formats").and_then(Value::as_object) else {
        push(Severity::Error, "/display/formats".into(), "display.formats is required".into());
        return d;
    };
    for (key, fmt) in formats {
        let base = format!("/display/formats/{}", ptr_escape(key));
        let mut inputs: Option<Vec<(String, ParamType)>> = None;
        if contract.is_some() {
            match Function::parse(key) {
                Ok(f) => {
                    if let Some(abi) = &abi {
                        match abi.iter().find(|a| a.selector() == f.selector()) {
                            Some(a) => inputs = Some(a.inputs.iter().map(|p| (p.name.clone(), p.ty.clone())).collect()),
                            None => push(
                                Severity::Error,
                                base.clone(),
                                format!("{} is not in the contract ABI", f.signature()),
                            ),
                        }
                    } else {
                        inputs = Some(f.inputs.iter().map(|p| (p.name.clone(), p.ty.clone())).collect());
                    }
                }
                Err(e) => push(Severity::Error, base.clone(), format!("format key is not a function signature: {e}")),
            }
        }
        if fmt.get("intent").is_none() {
            push(Severity::Warning, format!("{base}/intent"), "no intent label: wallets will show no summary".into());
        }
        let mut shown = BTreeSet::new();
        let fields = fmt.get("fields").and_then(Value::as_array).cloned().unwrap_or_default();
        if fields.is_empty() {
            push(Severity::Warning, format!("{base}/fields"), "no fields displayed".into());
        }
        let mut stack: Vec<(String, Value, String)> =
            fields.iter().enumerate().map(|(i, f)| (format!("{base}/fields/{i}"), f.clone(), String::new())).collect();
        while let Some((ptr, f, prefix)) = stack.pop() {
            if let Some(r) = f.get("$ref").and_then(Value::as_str) {
                if desc.pointer(&format!("/{}", r.trim_start_matches("$.").replace('.', "/"))).is_none() {
                    push(Severity::Error, format!("{ptr}/$ref"), format!("$ref {r:?} does not resolve"));
                    continue;
                }
            }
            let f = resolve_ref(desc, &f);
            let Some(path) = f.get("path").and_then(Value::as_str) else {
                push(Severity::Error, ptr.clone(), "field has no path".into());
                continue;
            };
            let full = if prefix.is_empty() {
                path.strip_prefix("#.").unwrap_or(path).to_string()
            } else {
                format!("{prefix}.{}", path.strip_prefix("#.").unwrap_or(path))
            };
            if let Some(t) = top_level(&full) {
                shown.insert(t);
            }
            if let Some(nested) = f.get("fields").and_then(Value::as_array) {
                for (i, n) in nested.iter().enumerate() {
                    stack.push((format!("{ptr}/fields/{i}"), n.clone(), full.clone()));
                }
                continue;
            }
            if f.get("label").is_none() {
                push(Severity::Warning, format!("{ptr}/label"), "field has no label".into());
            }
            let format = f.get("format").and_then(Value::as_str).unwrap_or("raw");
            if !FORMATS.contains(&format) {
                push(Severity::Error, format!("{ptr}/format"), format!("unknown format {format:?}"));
            }
            if path.starts_with("@.") {
                if !["@.to", "@.from", "@.value", "@.chainId"].contains(&path) {
                    push(Severity::Error, format!("{ptr}/path"), format!("unknown container path {path:?}"));
                }
            } else if let Some(inputs) = &inputs {
                match param_type(inputs, &full) {
                    None => push(
                        Severity::Error,
                        format!("{ptr}/path"),
                        format!("path {full:?} is not a parameter of {key}"),
                    ),
                    Some(t) => {
                        let ok = match format {
                            "addressName" => matches!(t, ParamType::Address),
                            "amount" | "tokenAmount" | "date" | "duration" | "unit" => {
                                matches!(t, ParamType::Uint(_) | ParamType::Int(_))
                            }
                            "calldata" => matches!(t, ParamType::Bytes),
                            _ => true,
                        };
                        if !ok {
                            push(
                                Severity::Error,
                                format!("{ptr}/format"),
                                format!("format {format} does not fit parameter type {}", t.canonical()),
                            );
                        }
                    }
                }
            }
            let params = f.get("params").cloned().unwrap_or(json!({}));
            if format == "tokenAmount" && params.get("tokenPath").is_none() && params.get("token").is_none() {
                push(
                    Severity::Warning,
                    format!("{ptr}/params"),
                    "tokenAmount without tokenPath or token: the token cannot be identified".into(),
                );
            }
            if let (Some(tp), Some(inputs)) = (params.get("tokenPath").and_then(Value::as_str), &inputs) {
                if !tp.starts_with("@.") && !matches!(param_type(inputs, tp), Some(ParamType::Address)) {
                    push(
                        Severity::Error,
                        format!("{ptr}/params/tokenPath"),
                        format!("tokenPath {tp:?} must point to an address parameter"),
                    );
                }
            }
            if format == "enum" {
                let r = params.get("$ref").and_then(Value::as_str).unwrap_or_default();
                let name = r.rsplit('.').next().unwrap_or_default();
                if enums.get(name).is_none() {
                    push(
                        Severity::Error,
                        format!("{ptr}/params/$ref"),
                        format!("enum {r:?} is not defined in metadata.enums"),
                    );
                }
            }
        }
        let excluded: BTreeSet<String> = fmt
            .get("excluded")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).filter_map(top_level).collect())
            .unwrap_or_default();
        for (i, r) in fmt.get("required").and_then(Value::as_array).into_iter().flatten().enumerate() {
            if let Some(t) = r.as_str().and_then(top_level) {
                if !shown.contains(&t) {
                    push(Severity::Error, format!("{base}/required/{i}"), format!("required {t:?} is not displayed"));
                }
            }
        }
        if let Some(inputs) = &inputs {
            for (name, _) in inputs {
                if !shown.contains(name) && !excluded.contains(name) {
                    push(
                        Severity::Warning,
                        base.clone(),
                        format!("parameter {name:?} is neither displayed nor excluded: the signer cannot see it"),
                    );
                }
            }
        }
    }
    d.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.pointer.cmp(&b.pointer)));
    d
}

/// Builds a minimal descriptor skeleton for a function list (a starting point for authors).
pub fn scaffold(chain_id: u64, address: &str, functions: &[Function]) -> Value {
    let mut formats = Map::new();
    for f in functions {
        let fields: Vec<Value> = f
            .inputs
            .iter()
            .map(|p| {
                let fmt = match p.ty {
                    ParamType::Address => "addressName",
                    ParamType::Uint(_) => "raw",
                    _ => "raw",
                };
                json!({"path": p.name, "label": p.name, "format": fmt})
            })
            .collect();
        let sig = format!(
            "{}({})",
            f.name,
            f.inputs.iter().map(|p| format!("{} {}", p.ty.canonical(), p.name)).collect::<Vec<_>>().join(",")
        );
        formats.insert(sig, json!({"intent": f.name, "fields": fields, "required": f.inputs.iter().map(|p| p.name.clone()).collect::<Vec<_>>()}));
    }
    json!({
        "$schema": "https://eips.ethereum.org/assets/eip-7730/erc7730-v1.schema.json",
        "context": {"contract": {"deployments": [{"chainId": chain_id, "address": address}]}},
        "metadata": {"owner": ""},
        "display": {"formats": formats}
    })
}
