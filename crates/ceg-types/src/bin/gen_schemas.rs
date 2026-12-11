//! Writes every shared JSON Schema into the directory given as the first argument.
use std::{env, fs, path::PathBuf};

fn main() -> std::io::Result<()> {
    let out = PathBuf::from(env::args().nth(1).unwrap_or_else(|| "schemas".into())).join("common");
    fs::create_dir_all(&out)?;
    for (name, schema) in ceg_types::all_schemas() {
        let mut json = serde_json::to_string_pretty(&schema).expect("schema serializes");
        json.push('\n');
        fs::write(out.join(format!("{name}.schema.json")), json)?;
    }
    Ok(())
}
