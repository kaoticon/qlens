// Breadcrumb: crates/qlens-qlg/tests/no_extra_writes.rs — Enforces read-only passthrough `extra` maps across production crates.
//! Scans production source files under `crates/*/src/` to ensure `extra` passthrough maps are
//! never mutated (no `extra.insert(`, `extra.entry(`, `extra.extend(`, or `extra.get_mut(`).

use std::path::{Path, PathBuf};

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).expect("read directory");
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Strips `#[cfg(test)]` trailing module code so unit test fixtures are excluded from the scan.
fn production_prefix(src: &str) -> &str {
    src.find("#[cfg(test)]").map_or(src, |idx| &src[..idx])
}

#[test]
fn production_crates_never_mutate_extra_maps() {
    let crates_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .to_path_buf();
    let forbidden = [
        "extra.insert(",
        "extra.entry(",
        "extra.extend(",
        "extra.get_mut(",
    ];
    let mut violations = Vec::new();

    for entry in std::fs::read_dir(&crates_dir).expect("read crates dir") {
        let crate_path = entry.expect("crate entry").path();
        let src_dir = crate_path.join("src");
        if !src_dir.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        collect_rs_files(&src_dir, &mut files);
        files.sort();
        for file in files {
            let content = std::fs::read_to_string(&file).expect("read rs file");
            let prod = production_prefix(&content);
            for (line_idx, line) in prod.lines().enumerate() {
                let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
                for needle in forbidden {
                    if compact.contains(needle) {
                        violations.push(format!(
                            "{}:{}: forbidden `{needle}`",
                            file.display(),
                            line_idx + 1
                        ));
                    }
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "found forbidden production `extra` mutations:\n{}",
        violations.join("\n")
    );
}
