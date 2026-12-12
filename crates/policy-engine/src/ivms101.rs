//! IVMS101 (interVASP Messaging Standard) validation over the JSON form used by Travel Rule
//! protocols (TRISA, TRP, OpenVASP). Every issue carries a JSON pointer so editors can underline
//! it. The same validator backs the H8 policy engine and the N5 conformance fuzzer.

use crate::iso::{is_country, is_lei};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Warning,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Issue {
    pub pointer: String,
    pub code: String,
    pub severity: Severity,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Report {
    pub valid: bool,
    pub errors: usize,
    pub warnings: usize,
    pub issues: Vec<Issue>,
}

/// What a message must contain to be complete for a given use.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    /// Require the originator / beneficiary / VASP blocks.
    #[serde(default)]
    pub require_originator: bool,
    #[serde(default)]
    pub require_beneficiary: bool,
    #[serde(default)]
    pub require_vasps: bool,
    /// Today's date (YYYY-MM-DD) for the date-in-past check; omitted skips it.
    #[serde(default)]
    pub today: Option<String>,
}

pub const NATURAL_NAME_TYPES: &[&str] = &["ALIA", "BIRT", "MAID", "LEGL", "MISC"];
pub const LEGAL_NAME_TYPES: &[&str] = &["LEGL", "SHRT", "TRAD"];
pub const ADDRESS_TYPES: &[&str] = &["HOME", "BIZZ", "GEOG"];
pub const NATIONAL_ID_TYPES: &[&str] =
    &["ARNU", "CCPT", "RAID", "DRLC", "FIIN", "TXID", "SOCS", "IDCD", "LEIX", "MISC"];
pub const LEGAL_NATIONAL_ID_TYPES: &[&str] = &["RAID", "MISC", "LEIX", "TXID"];
pub const TRANSLITERATION: &[&str] =
    &["arab", "aran", "armn", "cyrl", "deva", "geor", "grek", "hani", "hebr", "kana", "kore", "thai", "othr"];

struct V<'a> {
    issues: Vec<Issue>,
    o: &'a Options,
}

fn esc(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}

impl V<'_> {
    fn err(&mut self, p: &str, code: &str, msg: impl Into<String>) {
        self.issues.push(Issue {
            pointer: p.into(),
            code: code.into(),
            severity: Severity::Error,
            message: msg.into(),
        });
    }
    fn warn(&mut self, p: &str, code: &str, msg: impl Into<String>) {
        self.issues.push(Issue {
            pointer: p.into(),
            code: code.into(),
            severity: Severity::Warning,
            message: msg.into(),
        });
    }

    fn obj<'v>(&mut self, v: &'v Value, p: &str, allowed: &[&str]) -> Option<&'v Map<String, Value>> {
        let Some(o) = v.as_object() else {
            self.err(p, "TYPE", "expected an object");
            return None;
        };
        for k in o.keys() {
            if !allowed.contains(&k.as_str()) {
                self.warn(&format!("{p}/{}", esc(k)), "UNKNOWN_FIELD", format!("{k:?} is not an IVMS101 field here"));
            }
        }
        Some(o)
    }

    fn arr<'v>(&mut self, o: &'v Map<String, Value>, k: &str, p: &str) -> &'v [Value] {
        match o.get(k) {
            None | Some(Value::Null) => &[],
            Some(Value::Array(a)) => a,
            Some(_) => {
                self.err(&format!("{p}/{k}"), "TYPE", "expected an array");
                &[]
            }
        }
    }

    /// Validates an optional or required string field with a max length (IVMS101 Max*Text).
    fn text(&mut self, o: &Map<String, Value>, k: &str, p: &str, max: usize, required: bool) -> Option<String> {
        let ptr = format!("{p}/{k}");
        match o.get(k) {
            None | Some(Value::Null) => {
                if required {
                    self.err(&ptr, "REQUIRED", format!("{k} is required"));
                }
                None
            }
            Some(Value::String(s)) => {
                self.check_text(&ptr, s, max);
                Some(s.clone())
            }
            Some(_) => {
                self.err(&ptr, "TYPE", "expected a string");
                None
            }
        }
    }

    fn check_text(&mut self, ptr: &str, s: &str, max: usize) {
        let n = s.chars().count();
        if s.trim().is_empty() {
            self.err(ptr, "EMPTY", "must not be empty or whitespace");
        } else if n > max {
            self.err(ptr, "TOO_LONG", format!("{n} characters, maximum {max}"));
        }
        if s.chars().any(|c| c.is_control()) {
            self.err(ptr, "CONTROL_CHARACTER", "contains control characters");
        }
        if s.chars().any(
            |c| matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'),
        ) {
            self.err(ptr, "INVISIBLE_CHARACTER", "contains zero-width or bidirectional control characters");
        }
        if s.nfc().ne(s.chars()) {
            self.warn(ptr, "NOT_NFC", "not in Unicode NFC form; counterparties may fail to match names");
        }
        if s != s.trim() {
            self.warn(ptr, "UNTRIMMED", "leading or trailing whitespace");
        }
    }

    fn enumv(&mut self, o: &Map<String, Value>, k: &str, p: &str, allowed: &[&str], required: bool) -> Option<String> {
        let v = self.text(o, k, p, 4, required)?;
        if !allowed.contains(&v.as_str()) {
            self.err(&format!("{p}/{k}"), "INVALID_CODE", format!("{v:?} is not one of {}", allowed.join(", ")));
        }
        Some(v)
    }

    fn country(&mut self, o: &Map<String, Value>, k: &str, p: &str, required: bool) {
        if let Some(c) = self.text(o, k, p, 2, required) {
            if !is_country(&c) {
                self.err(&format!("{p}/{k}"), "INVALID_COUNTRY", format!("{c:?} is not an ISO 3166-1 alpha-2 code"));
            }
        }
    }

    fn address(&mut self, v: &Value, p: &str) {
        let Some(o) = self.obj(
            v,
            p,
            &[
                "addressType",
                "department",
                "subDepartment",
                "streetName",
                "buildingNumber",
                "buildingName",
                "floor",
                "postBox",
                "room",
                "postcode",
                "townName",
                "townLocationName",
                "districtName",
                "countrySubDivision",
                "addressLine",
                "country",
            ],
        ) else {
            return;
        };
        self.enumv(o, "addressType", p, ADDRESS_TYPES, true);
        for (k, max) in [
            ("department", 50),
            ("subDepartment", 70),
            ("buildingNumber", 16),
            ("buildingName", 35),
            ("floor", 70),
            ("postBox", 16),
            ("room", 70),
            ("postcode", 16),
            ("townLocationName", 35),
            ("districtName", 35),
            ("countrySubDivision", 35),
        ] {
            self.text(o, k, p, max, false);
        }
        let street = self.text(o, "streetName", p, 70, false);
        self.text(o, "townName", p, 35, true);
        self.country(o, "country", p, true);
        let lines = self.arr(o, "addressLine", p);
        if lines.len() > 7 {
            self.err(&format!("{p}/addressLine"), "TOO_MANY", "at most 7 address lines");
        }
        for (i, l) in lines.iter().enumerate() {
            match l.as_str() {
                Some(s) => self.check_text(&format!("{p}/addressLine/{i}"), s, 70),
                None => self.err(&format!("{p}/addressLine/{i}"), "TYPE", "expected a string"),
            }
        }
        let has_building = o.get("buildingName").is_some_and(|v| !v.is_null())
            || o.get("buildingNumber").is_some_and(|v| !v.is_null());
        if lines.is_empty() && !(street.is_some() && has_building) {
            self.err(
                p,
                "INVALID_ADDRESS",
                "an address needs addressLine, or streetName with buildingName or buildingNumber",
            );
        }
    }

    fn national_id(&mut self, v: &Value, p: &str, legal: bool) {
        let Some(o) = self.obj(
            v,
            p,
            &["nationalIdentifier", "nationalIdentifierType", "countryOfIssue", "registrationAuthority"],
        ) else {
            return;
        };
        let id = self.text(o, "nationalIdentifier", p, 35, true);
        let ty = self.enumv(o, "nationalIdentifierType", p, NATIONAL_ID_TYPES, true);
        self.country(o, "countryOfIssue", p, false);
        let ra = self.text(o, "registrationAuthority", p, 8, false);
        if let Some(r) = &ra {
            if !(r.len() == 8 && r.starts_with("RA") && r[2..].chars().all(|c| c.is_ascii_digit())) {
                self.err(
                    &format!("{p}/registrationAuthority"),
                    "INVALID_REGISTRATION_AUTHORITY",
                    "must be a GLEIF RA list code (RA followed by 6 digits)",
                );
            }
        }
        if legal {
            if let Some(t) = &ty {
                if !LEGAL_NATIONAL_ID_TYPES.contains(&t.as_str()) {
                    self.err(
                        &format!("{p}/nationalIdentifierType"),
                        "INVALID_LEGAL_PERSON_ID_TYPE",
                        "a legal person's national identifier type must be RAID, MISC, LEIX or TXID",
                    );
                }
                if t == "LEIX" {
                    if o.get("countryOfIssue").is_some_and(|v| !v.is_null()) {
                        self.err(
                            &format!("{p}/countryOfIssue"),
                            "LEI_COUNTRY_OF_ISSUE",
                            "countryOfIssue must be omitted for an LEI",
                        );
                    }
                    if ra.is_some() {
                        self.err(
                            &format!("{p}/registrationAuthority"),
                            "LEI_REGISTRATION_AUTHORITY",
                            "registrationAuthority must be omitted for an LEI",
                        );
                    }
                } else if ra.is_none() {
                    self.err(
                        p,
                        "REGISTRATION_AUTHORITY_REQUIRED",
                        "a legal person's non-LEI identifier needs a registrationAuthority",
                    );
                }
            }
        }
        if ty.as_deref() == Some("LEIX") {
            if let Some(i) = &id {
                if !is_lei(i) {
                    self.err(
                        &format!("{p}/nationalIdentifier"),
                        "INVALID_LEI",
                        "not a valid ISO 17442 LEI (format or check digits)",
                    );
                }
            }
        }
    }

    fn date(&mut self, s: &str, ptr: &str) {
        let ok = s.len() == 10
            && s.as_bytes()[4] == b'-'
            && s.as_bytes()[7] == b'-'
            && s[..4].parse::<u32>().is_ok_and(|y| y >= 1850)
            && s[5..7].parse::<u32>().is_ok_and(|m| (1..=12).contains(&m))
            && {
                let (y, m) = (s[..4].parse::<u32>().unwrap_or(0), s[5..7].parse::<u32>().unwrap_or(0));
                let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
                let dim = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
                s[8..].parse::<u32>().is_ok_and(|d| d >= 1 && d <= dim[(m.max(1) - 1) as usize])
            };
        if !ok {
            self.err(ptr, "INVALID_DATE", "dateOfBirth must be a valid YYYY-MM-DD date");
        } else if let Some(t) = &self.o.today {
            if s >= t.as_str() {
                self.err(ptr, "DATE_NOT_IN_PAST", "dateOfBirth must be in the past");
            }
        }
    }

    fn name_ids(&mut self, a: &[Value], p: &str, legal: bool, need_legl: bool) {
        let mut has_legl = false;
        for (i, n) in a.iter().enumerate() {
            let np = format!("{p}/{i}");
            if legal {
                let Some(o) = self.obj(n, &np, &["legalPersonName", "legalPersonNameIdentifierType"]) else { continue };
                self.text(o, "legalPersonName", &np, 100, true);
                has_legl |= self.enumv(o, "legalPersonNameIdentifierType", &np, LEGAL_NAME_TYPES, true).as_deref()
                    == Some("LEGL");
            } else {
                let Some(o) = self.obj(n, &np, &["primaryIdentifier", "secondaryIdentifier", "nameIdentifierType"])
                else {
                    continue;
                };
                self.text(o, "primaryIdentifier", &np, 100, true);
                self.text(o, "secondaryIdentifier", &np, 100, false);
                has_legl |=
                    self.enumv(o, "nameIdentifierType", &np, NATURAL_NAME_TYPES, true).as_deref() == Some("LEGL");
            }
        }
        if need_legl && !has_legl {
            self.err(p, "LEGAL_NAME_REQUIRED", "at least one name identifier of type LEGL is required");
        }
    }

    fn person(&mut self, v: &Value, p: &str, originator: bool) {
        let Some(o) = self.obj(v, p, &["naturalPerson", "legalPerson"]) else { return };
        let np = o.get("naturalPerson").filter(|v| !v.is_null());
        let lp = o.get("legalPerson").filter(|v| !v.is_null());
        match (np, lp) {
            (Some(n), None) => self.natural(n, &format!("{p}/naturalPerson"), originator),
            (None, Some(l)) => self.legal(l, &format!("{p}/legalPerson"), originator),
            _ => self.err(p, "ONE_PERSON_TYPE", "a person must be exactly one of naturalPerson or legalPerson"),
        }
    }

    fn natural(&mut self, v: &Value, p: &str, originator: bool) {
        let Some(o) = self.obj(
            v,
            p,
            &[
                "name",
                "geographicAddress",
                "nationalIdentification",
                "customerIdentification",
                "dateAndPlaceOfBirth",
                "countryOfResidence",
            ],
        ) else {
            return;
        };
        match o.get("name") {
            Some(n) => {
                let pn = format!("{p}/name");
                if let Some(no) = self.obj(n, &pn, &["nameIdentifier", "localNameIdentifier", "phoneticNameIdentifier"])
                {
                    let ids = self.arr(no, "nameIdentifier", &pn);
                    if ids.is_empty() {
                        self.err(
                            &format!("{pn}/nameIdentifier"),
                            "REQUIRED",
                            "at least one nameIdentifier is required",
                        );
                    }
                    self.name_ids(ids, &format!("{pn}/nameIdentifier"), false, !ids.is_empty());
                    for k in ["localNameIdentifier", "phoneticNameIdentifier"] {
                        let a = self.arr(no, k, &pn);
                        self.name_ids(a, &format!("{pn}/{k}"), false, false);
                    }
                }
            }
            None => self.err(&format!("{p}/name"), "REQUIRED", "name is required"),
        }
        let addrs = self.arr(o, "geographicAddress", p);
        for (i, a) in addrs.iter().enumerate() {
            self.address(a, &format!("{p}/geographicAddress/{i}"));
        }
        if let Some(n) = o.get("nationalIdentification").filter(|v| !v.is_null()) {
            self.national_id(n, &format!("{p}/nationalIdentification"), false);
        }
        self.text(o, "customerIdentification", p, 50, false);
        if let Some(d) = o.get("dateAndPlaceOfBirth").filter(|v| !v.is_null()) {
            let dp = format!("{p}/dateAndPlaceOfBirth");
            if let Some(dobj) = self.obj(d, &dp, &["dateOfBirth", "placeOfBirth"]) {
                if let Some(s) = self.text(dobj, "dateOfBirth", &dp, 10, true) {
                    self.date(&s, &format!("{dp}/dateOfBirth"));
                }
                self.text(dobj, "placeOfBirth", &dp, 70, true);
            }
        }
        self.country(o, "countryOfResidence", p, false);
        if originator {
            let has = |k: &str| o.get(k).is_some_and(|v| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty()));
            if !(has("geographicAddress")
                || has("customerIdentification")
                || has("nationalIdentification")
                || has("dateAndPlaceOfBirth"))
            {
                self.err(p, "ORIGINATOR_NATURAL_PERSON_INFO", "an originating natural person needs a geographicAddress, customerIdentification, nationalIdentification or dateAndPlaceOfBirth");
            }
        }
    }

    fn legal(&mut self, v: &Value, p: &str, originator: bool) {
        let Some(o) = self.obj(
            v,
            p,
            &["name", "geographicAddress", "customerNumber", "nationalIdentification", "countryOfRegistration"],
        ) else {
            return;
        };
        match o.get("name") {
            Some(n) => {
                let pn = format!("{p}/name");
                if let Some(no) = self.obj(n, &pn, &["nameIdentifier", "localNameIdentifier", "phoneticNameIdentifier"])
                {
                    let ids = self.arr(no, "nameIdentifier", &pn);
                    if ids.is_empty() {
                        self.err(
                            &format!("{pn}/nameIdentifier"),
                            "REQUIRED",
                            "at least one nameIdentifier is required",
                        );
                    }
                    self.name_ids(ids, &format!("{pn}/nameIdentifier"), true, !ids.is_empty());
                    for k in ["localNameIdentifier", "phoneticNameIdentifier"] {
                        let a = self.arr(no, k, &pn);
                        self.name_ids(a, &format!("{pn}/{k}"), true, false);
                    }
                }
            }
            None => self.err(&format!("{p}/name"), "REQUIRED", "name is required"),
        }
        let addrs = self.arr(o, "geographicAddress", p);
        for (i, a) in addrs.iter().enumerate() {
            self.address(a, &format!("{p}/geographicAddress/{i}"));
        }
        self.text(o, "customerNumber", p, 50, false);
        if let Some(n) = o.get("nationalIdentification").filter(|v| !v.is_null()) {
            self.national_id(n, &format!("{p}/nationalIdentification"), true);
        }
        self.country(o, "countryOfRegistration", p, false);
        if originator {
            let has = |k: &str| o.get(k).is_some_and(|v| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty()));
            if !(has("geographicAddress") || has("customerNumber") || has("nationalIdentification")) {
                self.err(
                    p,
                    "ORIGINATOR_LEGAL_PERSON_INFO",
                    "an originating legal person needs a geographicAddress, customerNumber or nationalIdentification",
                );
            }
        }
    }

    fn parties(&mut self, o: &Map<String, Value>, key: &str, persons_key: &str, originator: bool) {
        let p = format!("/{key}");
        let Some(v) = o.get(key).filter(|v| !v.is_null()) else {
            if (originator && self.o.require_originator) || (!originator && self.o.require_beneficiary) {
                self.err(&p, "REQUIRED", format!("{key} is required"));
            }
            return;
        };
        let Some(po) = self.obj(v, &p, &[persons_key, "accountNumber"]) else { return };
        let persons = self.arr(po, persons_key, &p);
        if persons.is_empty() {
            self.err(&format!("{p}/{persons_key}"), "REQUIRED", "at least one person is required");
        }
        for (i, per) in persons.iter().enumerate() {
            self.person(per, &format!("{p}/{persons_key}/{i}"), originator);
        }
        for (i, a) in self.arr(po, "accountNumber", &p).iter().enumerate() {
            match a.as_str() {
                Some(s) => self.check_text(&format!("{p}/accountNumber/{i}"), s, 100),
                None => self.err(&format!("{p}/accountNumber/{i}"), "TYPE", "expected a string"),
            }
        }
    }

    fn vasp(&mut self, o: &Map<String, Value>, key: &str) {
        let p = format!("/{key}");
        let Some(v) = o.get(key).filter(|v| !v.is_null()) else {
            if self.o.require_vasps {
                self.err(&p, "REQUIRED", format!("{key} is required"));
            }
            return;
        };
        let Some(vo) = self.obj(v, &p, &[key]) else { return };
        match vo.get(key).filter(|v| !v.is_null()) {
            Some(per) => {
                self.person(per, &format!("{p}/{key}"), false);
                if per.get("naturalPerson").is_some_and(|v| !v.is_null()) {
                    self.warn(&format!("{p}/{key}"), "VASP_NATURAL_PERSON", "a VASP is normally a legal person");
                }
            }
            None if self.o.require_vasps => self.err(&format!("{p}/{key}"), "REQUIRED", "VASP person is required"),
            None => {}
        }
    }
}

/// Validates an IVMS101 IdentityPayload.
pub fn validate(payload: &Value, opts: &Options) -> Report {
    let mut v = V { issues: vec![], o: opts };
    if let Some(o) = v.obj(
        payload,
        "",
        &["originator", "beneficiary", "originatingVASP", "beneficiaryVASP", "transferPath", "payloadMetadata"],
    ) {
        v.parties(o, "originator", "originatorPersons", true);
        v.parties(o, "beneficiary", "beneficiaryPersons", false);
        v.vasp(o, "originatingVASP");
        v.vasp(o, "beneficiaryVASP");
        if let Some(tp) = o.get("transferPath").filter(|x| !x.is_null()) {
            if let Some(tpo) = v.obj(tp, "/transferPath", &["transferPath"]) {
                let mut seqs = std::collections::BTreeSet::new();
                for (i, hop) in v.arr(tpo, "transferPath", "/transferPath").iter().enumerate() {
                    let hp = format!("/transferPath/transferPath/{i}");
                    let Some(ho) = v.obj(hop, &hp, &["intermediaryVASP", "sequence"]) else { continue };
                    match ho.get("intermediaryVASP") {
                        Some(per) => v.person(per, &format!("{hp}/intermediaryVASP"), false),
                        None => v.err(&format!("{hp}/intermediaryVASP"), "REQUIRED", "intermediaryVASP is required"),
                    }
                    match ho.get("sequence").and_then(Value::as_u64) {
                        Some(s) if seqs.insert(s) => {}
                        Some(_) => {
                            v.err(&format!("{hp}/sequence"), "SEQUENTIAL_INTEGRITY", "duplicate transfer path sequence")
                        }
                        None => v.err(&format!("{hp}/sequence"), "REQUIRED", "sequence must be a non-negative integer"),
                    }
                }
            }
        }
        if let Some(pm) = o.get("payloadMetadata").filter(|x| !x.is_null()) {
            if let Some(pmo) = v.obj(pm, "/payloadMetadata", &["transliterationMethod"]) {
                for (i, t) in v.arr(pmo, "transliterationMethod", "/payloadMetadata").iter().enumerate() {
                    if !t.as_str().is_some_and(|s| TRANSLITERATION.contains(&s)) {
                        v.err(
                            &format!("/payloadMetadata/transliterationMethod/{i}"),
                            "INVALID_CODE",
                            format!("not one of {}", TRANSLITERATION.join(", ")),
                        );
                    }
                }
            }
        }
    }
    let mut issues = v.issues;
    issues.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.pointer.cmp(&b.pointer)));
    let errors = issues.iter().filter(|i| i.severity == Severity::Error).count();
    Report { valid: errors == 0, errors, warnings: issues.len() - errors, issues }
}

/// Replaces every string leaf with `sha256:<first 16 hex>` of its value. Keys and structure stay,
/// so redacted payloads can be logged, diffed and matched without exposing PII.
pub fn redact(v: &Value) -> Value {
    match v {
        Value::String(s) => {
            let h = Sha256::digest(s.nfc().collect::<String>().as_bytes());
            json!(format!("sha256:{}", &hex::encode(h)[..16]))
        }
        Value::Array(a) => Value::Array(a.iter().map(redact).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), redact(x))).collect()),
        other => other.clone(),
    }
}

/// Facts about one party, extracted for the policy engine.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PartyFacts {
    pub present: bool,
    /// "natural" | "legal" | "" when absent.
    pub kind: String,
    pub has_name: bool,
    pub has_account: bool,
    pub has_address: bool,
    pub has_national_id: bool,
    pub has_customer_id: bool,
    pub has_birth: bool,
    pub country: Option<String>,
}

pub fn party_facts(payload: &Value, key: &str, persons_key: &str) -> PartyFacts {
    let Some(p) = payload.get(key).filter(|v| !v.is_null()) else { return PartyFacts::default() };
    let person = p.pointer(&format!("/{persons_key}/0"));
    let (kind, inner) = match person {
        Some(x) if x.get("naturalPerson").is_some_and(|v| !v.is_null()) => ("natural", x.get("naturalPerson")),
        Some(x) if x.get("legalPerson").is_some_and(|v| !v.is_null()) => ("legal", x.get("legalPerson")),
        _ => ("", None),
    };
    let nonempty = |k: &str| {
        inner.and_then(|i| i.get(k)).is_some_and(|v| {
            !v.is_null()
                && v.as_array().is_none_or(|a| !a.is_empty())
                && v.as_str().is_none_or(|s| !s.trim().is_empty())
        })
    };
    let country = inner
        .and_then(|i| {
            i.get("countryOfResidence").or(i.get("countryOfRegistration")).and_then(Value::as_str).map(String::from)
        })
        .or_else(|| {
            inner.and_then(|i| i.pointer("/geographicAddress/0/country")).and_then(Value::as_str).map(String::from)
        });
    PartyFacts {
        present: true,
        kind: kind.into(),
        has_name: inner.and_then(|i| i.pointer("/name/nameIdentifier/0")).is_some(),
        has_account: p.get("accountNumber").and_then(Value::as_array).is_some_and(|a| !a.is_empty()),
        has_address: nonempty("geographicAddress"),
        has_national_id: nonempty("nationalIdentification"),
        has_customer_id: nonempty("customerIdentification") || nonempty("customerNumber"),
        has_birth: nonempty("dateAndPlaceOfBirth"),
        country,
    }
}
