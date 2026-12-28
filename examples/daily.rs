//! Offline conversion and differential checks for the daily workflow.
#[path = "daily/compare.rs"]
mod compare;
#[path = "daily/records.rs"]
mod records;
#[path = "daily/snort.rs"]
mod snort;
#[path = "daily/sources.rs"]
mod sources;

#[cfg(feature = "yara")]
#[path = "daily/yara.rs"]
mod yara;

use std::{error::Error, fmt::Write as _, fs, path::Path};

use serde::{Serialize, de::DeserializeOwned};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("decoding {}: {e}", path.display()).into())
}

fn write(path: &Path, value: &impl Serialize) -> Result<()> {
    let temporary = path.with_extension("json.tmp");
    fs::write(&temporary, serde_json::to_vec_pretty(value)?)
        .map_err(|e| format!("writing {}: {e}", temporary.display()))?;
    fs::rename(&temporary, path).map_err(|e| format!("replacing {}: {e}", path.display()).into())
}

fn digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [command, input, output] if command == "convert" => {
            sources::run(Path::new(input), Path::new(output))
        }
        [command, input, output] if command == "compare" => {
            if let Err(error) = compare::run(Path::new(input), Path::new(output)) {
                write(
                    &Path::new(output).join("differential.json"),
                    &serde_json::json!({
                        "status":"failed", "reason":error.to_string(), "errors":[error.to_string()], "rules":[], "counts":{}, "coverage":{}
                    }),
                )?;
            }
            Ok(())
        }
        [command, input] if command == "snort-match" => {
            // No input-derived diagnostics on the public console.
            snort::run(Path::new(input)).map_err(|_| "Snort rulec matching failed".into())
        }
        #[cfg(feature = "yara")]
        [command, input, output] if command == "yara-scan" => {
            yara::scan(Path::new(input), Path::new(output))
        }
        _ => Err("usage: daily <convert|compare> INPUT_DIRECTORY OUTPUT_DIRECTORY".into()),
    }
}
