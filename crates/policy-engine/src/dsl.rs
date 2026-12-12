//! A small, total expression language for policy rules.
//!
//! ```text
//! risk.sanctioned == true or counterparty.country in ["KP", "IR"]
//! transfer.value >= threshold.amount and not present(originator.address)
//! beneficiary.wallet == "unhosted" and transfer.value > 1000 and wallet.ownership_verified != true
//! ```
//!
//! Values are null, booleans, exact decimals, strings and lists. Paths read facts (missing paths
//! are `null`). Operators: `== != < <= > >= in` and `not in`, `and`, `or`, `not`, parentheses.
//! Functions: `present(x)`, `missing(x)`, `len(x)`, `lower(s)`, `upper(s)`, `starts_with(s, p)`,
//! `contains(list_or_string, x)`, `any_in(list, list)`. There are no loops, assignments or I/O, so
//! evaluation always terminates; type errors are reported, and the engine treats them as fail-closed.

use crate::decimal::Dec;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Null,
    Bool(bool),
    Num(Dec),
    Str(String),
    List(Vec<Val>),
    Map(BTreeMap<String, Val>),
}

impl Val {
    pub fn from_json(v: &serde_json::Value) -> Val {
        use serde_json::Value as J;
        match v {
            J::Null => Val::Null,
            J::Bool(b) => Val::Bool(*b),
            J::Number(n) => Dec::parse(&n.to_string()).map(Val::Num).unwrap_or(Val::Null),
            J::String(s) => Val::Str(s.clone()),
            J::Array(a) => Val::List(a.iter().map(Val::from_json).collect()),
            J::Object(o) => Val::Map(o.iter().map(|(k, x)| (k.clone(), Val::from_json(x))).collect()),
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        use serde_json::Value as J;
        match self {
            Val::Null => J::Null,
            Val::Bool(b) => J::Bool(*b),
            Val::Num(d) => J::String(d.to_string()),
            Val::Str(s) => J::String(s.clone()),
            Val::List(l) => J::Array(l.iter().map(Val::to_json).collect()),
            Val::Map(m) => J::Object(m.iter().map(|(k, v)| (k.clone(), v.to_json())).collect()),
        }
    }

    fn type_name(&self) -> &'static str {
        match self {
            Val::Null => "null",
            Val::Bool(_) => "bool",
            Val::Num(_) => "number",
            Val::Str(_) => "string",
            Val::List(_) => "list",
            Val::Map(_) => "map",
        }
    }

    fn present(&self) -> bool {
        match self {
            Val::Null => false,
            Val::Str(s) => !s.trim().is_empty(),
            Val::List(l) => !l.is_empty(),
            Val::Map(m) => !m.is_empty(),
            _ => true,
        }
    }

    /// Sets a dotted path, creating maps along the way.
    pub fn set(&mut self, path: &str, v: Val) {
        let mut cur = self;
        let parts: Vec<&str> = path.split('.').collect();
        for (i, p) in parts.iter().enumerate() {
            if !matches!(cur, Val::Map(_)) {
                *cur = Val::Map(BTreeMap::new());
            }
            let Val::Map(m) = cur else { unreachable!() };
            if i == parts.len() - 1 {
                m.insert(p.to_string(), v);
                return;
            }
            cur = m.entry(p.to_string()).or_insert(Val::Map(BTreeMap::new()));
        }
    }

    pub fn get(&self, path: &[String]) -> &Val {
        let mut cur = self;
        for p in path {
            match cur {
                Val::Map(m) => match m.get(p) {
                    Some(v) => cur = v,
                    None => return &Val::Null,
                },
                _ => return &Val::Null,
            }
        }
        cur
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Num(Dec),
    Str(String),
    Ident(String),
    Op(&'static str),
    LParen,
    RParen,
    LBrack,
    RBrack,
    Comma,
}

fn lex(src: &str) -> Result<Vec<(usize, Tok)>, String> {
    let b: Vec<char> = src.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        let c = b[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        let start = i;
        let tok = match c {
            '(' => {
                i += 1;
                Tok::LParen
            }
            ')' => {
                i += 1;
                Tok::RParen
            }
            '[' => {
                i += 1;
                Tok::LBrack
            }
            ']' => {
                i += 1;
                Tok::RBrack
            }
            ',' => {
                i += 1;
                Tok::Comma
            }
            '=' | '!' | '<' | '>' => {
                let two: String = b[i..(i + 2).min(b.len())].iter().collect();
                let op = match two.as_str() {
                    "==" => "==",
                    "!=" => "!=",
                    "<=" => "<=",
                    ">=" => ">=",
                    _ if c == '<' => "<",
                    _ if c == '>' => ">",
                    _ => return Err(format!("unexpected {c:?} at {i}")),
                };
                i += op.len();
                Tok::Op(op)
            }
            '"' | '\'' => {
                let q = c;
                i += 1;
                let mut s = String::new();
                loop {
                    match b.get(i) {
                        None => return Err(format!("unterminated string at {start}")),
                        Some('\\') => {
                            match b.get(i + 1) {
                                Some(&e @ ('"' | '\'' | '\\')) => s.push(e),
                                Some('n') => s.push('\n'),
                                other => return Err(format!("bad escape {other:?} at {i}")),
                            }
                            i += 2;
                        }
                        Some(&ch) if ch == q => {
                            i += 1;
                            break;
                        }
                        Some(&ch) => {
                            s.push(ch);
                            i += 1;
                        }
                    }
                }
                Tok::Str(s)
            }
            c if c.is_ascii_digit() || (c == '-' && b.get(i + 1).is_some_and(|d| d.is_ascii_digit())) => {
                i += 1;
                while i < b.len() && (b[i].is_ascii_digit() || b[i] == '.' || b[i] == '_') {
                    i += 1;
                }
                let s: String = b[start..i].iter().filter(|c| **c != '_').collect();
                Tok::Num(Dec::parse(&s)?)
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == '_' || b[i] == '.') {
                    i += 1;
                }
                Tok::Ident(b[start..i].iter().collect())
            }
            other => return Err(format!("unexpected {other:?} at {i}")),
        };
        out.push((start, tok));
        if out.len() > 4096 {
            return Err("expression too long".into());
        }
    }
    Ok(out)
}

/// Parsed expression.
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Lit(Val),
    Path(Vec<String>),
    List(Vec<Expr>),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Cmp(&'static str, Box<Expr>, Box<Expr>),
    Call(String, Vec<Expr>),
}

const FUNCS: &[(&str, usize)] = &[
    ("present", 1),
    ("missing", 1),
    ("len", 1),
    ("lower", 1),
    ("upper", 1),
    ("starts_with", 2),
    ("contains", 2),
    ("any_in", 2),
];

struct Parser {
    t: Vec<(usize, Tok)>,
    i: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i).map(|x| &x.1)
    }
    fn at(&self) -> usize {
        self.t.get(self.i).map(|x| x.0).unwrap_or(usize::MAX)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.t.get(self.i).map(|x| x.1.clone());
        self.i += 1;
        t
    }
    fn kw(&self, k: &str) -> bool {
        matches!(self.peek(), Some(Tok::Ident(s)) if s == k)
    }
    fn expect(&mut self, t: Tok) -> Result<(), String> {
        let at = self.at();
        match self.next() {
            Some(x) if x == t => Ok(()),
            other => Err(format!("expected {t:?} at {at}, got {other:?}")),
        }
    }
    fn deeper(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > 64 { Err("expression nested too deeply".into()) } else { Ok(()) }
    }

    fn or(&mut self) -> Result<Expr, String> {
        self.deeper()?;
        let mut l = self.and()?;
        while self.kw("or") {
            self.i += 1;
            l = Expr::Or(Box::new(l), Box::new(self.and()?));
        }
        self.depth -= 1;
        Ok(l)
    }
    fn and(&mut self) -> Result<Expr, String> {
        let mut l = self.not()?;
        while self.kw("and") {
            self.i += 1;
            l = Expr::And(Box::new(l), Box::new(self.not()?));
        }
        Ok(l)
    }
    fn not(&mut self) -> Result<Expr, String> {
        if self.kw("not") {
            self.i += 1;
            self.deeper()?;
            let e = self.not()?;
            self.depth -= 1;
            return Ok(Expr::Not(Box::new(e)));
        }
        self.cmp()
    }
    fn cmp(&mut self) -> Result<Expr, String> {
        let l = self.primary()?;
        let op = match self.peek() {
            Some(Tok::Op(o)) => {
                let o = *o;
                self.i += 1;
                o
            }
            Some(Tok::Ident(s)) if s == "in" => {
                self.i += 1;
                "in"
            }
            Some(Tok::Ident(s))
                if s == "not" && matches!(self.t.get(self.i + 1), Some((_, Tok::Ident(x))) if x == "in") =>
            {
                self.i += 2;
                "not in"
            }
            _ => return Ok(l),
        };
        let r = self.primary()?;
        Ok(Expr::Cmp(op, Box::new(l), Box::new(r)))
    }
    fn primary(&mut self) -> Result<Expr, String> {
        let at = self.at();
        match self.next() {
            Some(Tok::Num(n)) => Ok(Expr::Lit(Val::Num(n))),
            Some(Tok::Str(s)) => Ok(Expr::Lit(Val::Str(s))),
            Some(Tok::LParen) => {
                let e = self.or()?;
                self.expect(Tok::RParen)?;
                Ok(e)
            }
            Some(Tok::LBrack) => {
                let mut items = Vec::new();
                if self.peek() != Some(&Tok::RBrack) {
                    loop {
                        items.push(self.or()?);
                        if self.peek() == Some(&Tok::Comma) {
                            self.i += 1;
                        } else {
                            break;
                        }
                    }
                }
                self.expect(Tok::RBrack)?;
                Ok(Expr::List(items))
            }
            Some(Tok::Ident(id)) => match id.as_str() {
                "true" => Ok(Expr::Lit(Val::Bool(true))),
                "false" => Ok(Expr::Lit(Val::Bool(false))),
                "null" => Ok(Expr::Lit(Val::Null)),
                "and" | "or" | "not" | "in" => Err(format!("unexpected keyword {id:?} at {at}")),
                _ if self.peek() == Some(&Tok::LParen) => {
                    let Some((_, arity)) = FUNCS.iter().find(|(n, _)| *n == id) else {
                        return Err(format!("unknown function {id}() at {at}"));
                    };
                    self.i += 1;
                    let mut args = Vec::new();
                    if self.peek() != Some(&Tok::RParen) {
                        loop {
                            args.push(self.or()?);
                            if self.peek() == Some(&Tok::Comma) {
                                self.i += 1;
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(Tok::RParen)?;
                    if args.len() != *arity {
                        return Err(format!("{id}() takes {arity} argument(s), got {}", args.len()));
                    }
                    Ok(Expr::Call(id, args))
                }
                _ => {
                    if id.split('.').any(str::is_empty) {
                        return Err(format!("bad path {id:?} at {at}"));
                    }
                    Ok(Expr::Path(id.split('.').map(String::from).collect()))
                }
            },
            other => Err(format!("unexpected {other:?} at {at}")),
        }
    }
}

/// Parses an expression.
pub fn parse(src: &str) -> Result<Expr, String> {
    let mut p = Parser { t: lex(src)?, i: 0, depth: 0 };
    let e = p.or()?;
    if p.i < p.t.len() {
        return Err(format!("unexpected {:?} at {}", p.t[p.i].1, p.t[p.i].0));
    }
    Ok(e)
}

impl Expr {
    /// Fact paths the expression reads (for linting against known facts).
    pub fn paths(&self, out: &mut Vec<String>) {
        match self {
            Expr::Path(p) => out.push(p.join(".")),
            Expr::List(l) | Expr::Call(_, l) => l.iter().for_each(|e| e.paths(out)),
            Expr::Not(e) => e.paths(out),
            Expr::And(a, b) | Expr::Or(a, b) | Expr::Cmp(_, a, b) => {
                a.paths(out);
                b.paths(out);
            }
            Expr::Lit(_) => {}
        }
    }

    pub fn eval(&self, facts: &Val) -> Result<Val, String> {
        Ok(match self {
            Expr::Lit(v) => v.clone(),
            Expr::Path(p) => facts.get(p).clone(),
            Expr::List(l) => Val::List(l.iter().map(|e| e.eval(facts)).collect::<Result<_, _>>()?),
            Expr::Not(e) => Val::Bool(!truthy(&e.eval(facts)?)?),
            Expr::And(a, b) => Val::Bool(truthy(&a.eval(facts)?)? && truthy(&b.eval(facts)?)?),
            Expr::Or(a, b) => Val::Bool(truthy(&a.eval(facts)?)? || truthy(&b.eval(facts)?)?),
            Expr::Cmp(op, a, b) => Val::Bool(compare(op, &a.eval(facts)?, &b.eval(facts)?)?),
            Expr::Call(f, args) => {
                let a: Vec<Val> = args.iter().map(|e| e.eval(facts)).collect::<Result<_, _>>()?;
                match (f.as_str(), a.as_slice()) {
                    ("present", [x]) => Val::Bool(x.present()),
                    ("missing", [x]) => Val::Bool(!x.present()),
                    ("len", [Val::Str(s)]) => Val::Num(Dec::parse(&s.chars().count().to_string())?),
                    ("len", [Val::List(l)]) => Val::Num(Dec::parse(&l.len().to_string())?),
                    ("len", [Val::Null]) => Val::Num(Dec::zero()),
                    ("lower", [Val::Str(s)]) => Val::Str(s.to_lowercase()),
                    ("upper", [Val::Str(s)]) => Val::Str(s.to_uppercase()),
                    ("lower" | "upper", [Val::Null]) => Val::Null,
                    ("starts_with", [Val::Str(s), Val::Str(p)]) => Val::Bool(s.starts_with(p.as_str())),
                    ("starts_with", [Val::Null, _]) => Val::Bool(false),
                    ("contains", [hay, needle]) => Val::Bool(compare("in", needle, hay)?),
                    ("any_in", [Val::List(a), Val::List(b)]) => Val::Bool(a.iter().any(|x| b.contains(x))),
                    ("any_in", [Val::Null, _]) => Val::Bool(false),
                    (f, a) => {
                        return Err(format!(
                            "{f}() cannot take ({})",
                            a.iter().map(Val::type_name).collect::<Vec<_>>().join(", ")
                        ));
                    }
                }
            }
        })
    }

    /// Evaluates to a boolean (rule conditions).
    pub fn test(&self, facts: &Val) -> Result<bool, String> {
        truthy(&self.eval(facts)?)
    }
}

fn truthy(v: &Val) -> Result<bool, String> {
    match v {
        Val::Bool(b) => Ok(*b),
        Val::Null => Ok(false),
        other => Err(format!("expected a boolean, got {}", other.type_name())),
    }
}

fn compare(op: &str, a: &Val, b: &Val) -> Result<bool, String> {
    match op {
        "==" => Ok(a == b),
        "!=" => Ok(a != b),
        "in" | "not in" => {
            let r = match b {
                Val::List(l) => l.contains(a),
                Val::Str(s) => match a {
                    Val::Str(x) => s.contains(x.as_str()),
                    Val::Null => false,
                    other => return Err(format!("cannot test {} in string", other.type_name())),
                },
                Val::Null => false,
                other => return Err(format!("`in` needs a list or string, got {}", other.type_name())),
            };
            Ok(if op == "in" { r } else { !r })
        }
        _ => {
            let ord = match (a, b) {
                (Val::Num(x), Val::Num(y)) => x.cmp(y),
                (Val::Str(x), Val::Str(y)) => x.cmp(y),
                // Ordering against a missing value is false rather than an error, so absent
                // optional facts do not fire threshold rules.
                (Val::Null, _) | (_, Val::Null) => return Ok(false),
                (x, y) => return Err(format!("cannot order {} and {}", x.type_name(), y.type_name())),
            };
            Ok(match op {
                "<" => ord.is_lt(),
                "<=" => ord.is_le(),
                ">" => ord.is_gt(),
                ">=" => ord.is_ge(),
                _ => unreachable!(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn facts() -> Val {
        let mut f = Val::from_json(
            &json!({"risk": {"score": 80, "sanctioned": false}, "counterparty": {"country": "KP", "protocols": ["trisa"]}, "originator": {"name": "Alice"}}),
        );
        f.set("transfer.value", Val::Num(Dec::parse("1500.50").unwrap()));
        f
    }

    #[test]
    fn evaluates() {
        let f = facts();
        let t = |s: &str| parse(s).unwrap().test(&f).unwrap();
        assert!(t("risk.score >= 75 and transfer.value > 1000"));
        assert!(t("counterparty.country in ['KP', 'IR'] or risk.sanctioned == true"));
        assert!(t("not risk.sanctioned"));
        assert!(t("present(originator.name) and missing(originator.address)"));
        assert!(t("contains(counterparty.protocols, 'trisa') and any_in(counterparty.protocols, ['trp', 'trisa'])"));
        assert!(t("lower(counterparty.country) == 'kp' and len(originator.name) == 5"));
        assert!(t("counterparty.country not in ['US']"));
        assert!(!t("beneficiary.missing.value > 5"), "ordering against null is false");
        assert!(t("transfer.value == 1500.5"));
        assert!(t("1_000 < transfer.value"));
    }

    #[test]
    fn rejects_bad_input() {
        for bad in
            ["risk.score >=", "(a", "foo(1)", "present(a, b)", "a == 'x", "a..b == 1", "and", "a == 1 b", "a ~ b"]
        {
            assert!(parse(bad).is_err(), "{bad} should not parse");
        }
        let deep = format!("{}a{}", "(".repeat(100), ")".repeat(100));
        assert!(parse(&deep).is_err());
        let f = facts();
        assert!(parse("risk.score").unwrap().test(&f).is_err(), "number is not a boolean");
        assert!(parse("risk.score < 'x'").unwrap().test(&f).is_err());
    }
}
