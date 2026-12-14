[English](README.md) | **繁體中文**

# ceg-jcs

RFC 8785 JSON 正規化方案（JSON Canonicalization Scheme）。相同的 JSON 值一定產生相同的位元組，因此證據包與簽署清單在 Rust、Go
與 TypeScript 中的雜湊值完全一致。

正規形式：
- 物件鍵依 UTF-16 code unit 排序；
- 字串只做最少量的跳脫；
- 數字以 ECMAScript `Number#toString` 的格式輸出。

超出 ±2^53 的整數會被**拒絕**，因為它們無法透過 IEEE-754 雙精度浮點數來回轉換而不失真。大數額請改以字串編碼。
