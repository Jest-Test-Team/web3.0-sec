**English** | [繁體中文](README.zh-TW.md)

# ceg-jcs

RFC 8785 JSON Canonicalization Scheme. Same JSON value in, same bytes out, so evidence bundles and
signed manifests hash identically in Rust, Go and TypeScript.

The canonical form:
- sorts object keys by UTF-16 code units;
- escapes strings minimally;
- writes numbers in ECMAScript `Number#toString` form.

Integers outside ±2^53 are **rejected**, because they cannot round-trip through IEEE-754 doubles.
Encode large amounts as strings instead.
