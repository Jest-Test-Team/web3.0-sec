//! Writes every shared JSON Schema and conformance fixture under the directory given as the first argument.
use std::{env, fs, path::PathBuf};

fn write_json(path: PathBuf, v: &impl serde::Serialize) -> std::io::Result<()> {
    let mut json = serde_json::to_string_pretty(v).expect("serializes");
    json.push('\n');
    fs::write(path, json)
}

fn main() -> std::io::Result<()> {
    let root = PathBuf::from(env::args().nth(1).unwrap_or_else(|| "schemas".into()));
    let (schemas, fixtures) = (root.join("common"), root.join("fixtures"));
    fs::create_dir_all(&schemas)?;
    fs::create_dir_all(&fixtures)?;
    for (name, schema) in ceg_types::all_schemas() {
        write_json(schemas.join(format!("{name}.schema.json")), &schema)?;
    }
    for (name, value) in ceg_types::fixtures() {
        write_json(fixtures.join(format!("{name}.json")), &value)?;
    }
    Ok(())
}
