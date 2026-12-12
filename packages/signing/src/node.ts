// Node-only helpers: hash a directory into manifest entries.
import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import type { FileEntry } from "./types.ts";

/** Every regular file under `root`, sorted, with forward-slash paths. Symlinks are skipped, as in the
 * Rust core, so a symlinked file shows up as missing when verifying. */
export function scanDir(root: string): FileEntry[] {
  const out: FileEntry[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir).sort()) {
      const p = join(dir, name);
      const st = lstatSync(p);
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) walk(p);
      else if (st.isFile()) {
        const data = readFileSync(p);
        out.push({ path: relative(root, p).split(sep).join("/"), sha256: createHash("sha256").update(data).digest("hex"), size: data.length });
      }
    }
  };
  walk(root);
  return out.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}
