//! Guard: compile-time includes must stay inside this repository.
//!
//! Catches `include_str!`/`include_bytes!` paths that climb above the
//! repository root (`../../...`), which fail outside this checkout.

use std::fs;
use std::path::{Path, PathBuf};

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read source dir") {
        let entry = entry.expect("read dir entry");
        let path = entry.path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn include_macros_do_not_use_parent_of_repo_paths() {
    let root = crate_root();
    let mut files = Vec::new();
    rust_sources(&root.join("src"), &mut files);
    rust_sources(&root.join("tests"), &mut files);
    let mut offenders = Vec::new();
    for file in files {
        let text = fs::read_to_string(&file).expect("read rust source");
        for (i, line) in text.lines().enumerate() {
            if (line.contains("include_str!") || line.contains("include_bytes!"))
                && line.contains("../..")
            {
                let rel = file.strip_prefix(&root).unwrap_or(&file);
                offenders.push(format!("{}:{}: {}", rel.display(), i + 1, line.trim()));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "include_str!/include_bytes! paths must stay inside the repo; found parent-of-repo paths:\n{}",
        offenders.join("\n")
    );
}
