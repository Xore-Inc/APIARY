//! A run's tools collection (APIARY #4223): operator files placed into the
//! guest before the sample starts, kept apart from the sample.
//!
//! The files are uploaded first (payload_upload.rs `upload_tool`, stored
//! under their SHA-256 in RUN_TOOLS_DIR, which is not a payload directory, so
//! a tool never appears among the samples). A run names them by hash and the
//! name each gets in the guest; this module checks that list. The sandbox host
//! copies each one into the guest offline, before the guest boots:
//! `C:\Analysis\Tools\<name>` on the Windows sandbox, `/opt/honeypot/tools/<name>`
//! on the Linux sandbox. Auto-delete removes a run's tools with the run when
//! no other run still names them (run_purge.rs).

use serde::{Deserialize, Serialize};

pub const MAX_TOOLS: usize = 10;
pub const MAX_TOTAL_BYTES: u64 = 64 << 20;

/// The routes that place a tools collection into their guest: the ones whose
/// capability list says `tools_upload` (run_options.rs).
pub fn route_takes_tools(route: &str) -> bool {
    crate::run_options::route_spec(route)
        .is_some_and(|spec| spec.capabilities.iter().any(|c| c.option == "tools_upload" && c.supported))
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct ToolRef {
    pub sha256: String,
    pub name: String,
    pub size: u64,
    pub kind: String,
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Checks a run's tools against the stored files: each must exist in the
/// tools directory, names are re-sanitized and must be unique (case
/// insensitive, as on NTFS), at most MAX_TOOLS files and MAX_TOTAL_BYTES in
/// all. Returns the list with sizes read from disk, never from the client.
pub fn validate(raw: &[ToolRef], dir: &std::path::Path) -> Result<Vec<ToolRef>, String> {
    if raw.len() > MAX_TOOLS {
        return Err(format!("a tools collection holds at most {MAX_TOOLS} files"));
    }
    let mut out: Vec<ToolRef> = Vec::with_capacity(raw.len());
    let mut total = 0u64;
    for tool in raw {
        let sha = tool.sha256.trim().to_ascii_lowercase();
        if !is_sha256(&sha) {
            return Err("a tool is named by its SHA-256".into());
        }
        let name = crate::upload_store::safe_name(&tool.name);
        if name.is_empty() {
            return Err(format!("tool {} has no usable file name", &sha[..12]));
        }
        if out.iter().any(|t| t.name.eq_ignore_ascii_case(&name)) {
            return Err(format!("two tools are named {name}"));
        }
        let meta = std::fs::metadata(dir.join(&sha)).map_err(|_| format!("tool {} was not uploaded (or was removed)", &sha[..12]))?;
        if !meta.is_file() {
            return Err(format!("tool {} is not a file", &sha[..12]));
        }
        total += meta.len();
        if total > MAX_TOTAL_BYTES {
            return Err(format!("a tools collection is at most {MAX_TOTAL_BYTES} bytes in all"));
        }
        out.push(ToolRef { sha256: sha, name, size: meta.len(), kind: tool.kind.chars().take(40).collect() });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir_with(files: &[(&str, &[u8])]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("run-tools-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, data) in files {
            std::fs::write(dir.join(name), data).unwrap();
        }
        dir
    }

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn stored_tools_validate_with_their_size_from_disk() {
        let dir = dir_with(&[(A, b"12345"), (B, b"x")]);
        let raw = vec![ToolRef { sha256: A.into(), name: "../procmon.exe".into(), size: 999, kind: "pe-exe".into() }];
        let out = validate(&raw, &dir).unwrap();
        assert_eq!(out[0].name, "procmon.exe");
        assert_eq!(out[0].size, 5);
    }

    #[test]
    fn missing_duplicate_and_oversized_lists_are_refused() {
        let dir = dir_with(&[(A, b"1"), (B, b"2")]);
        let t = |sha: &str, name: &str| ToolRef { sha256: sha.into(), name: name.into(), ..Default::default() };
        assert!(validate(&[t(&"c".repeat(64), "x.exe")], &dir).is_err(), "not uploaded");
        assert!(validate(&[t("../etc", "x.exe")], &dir).is_err(), "not a hash");
        assert!(validate(&[t(A, "Tool.exe"), t(B, "tool.EXE")], &dir).is_err(), "same name");
        assert!(validate(&[t(A, "...")], &dir).is_err(), "no name");
        let many: Vec<ToolRef> = (0..=MAX_TOOLS).map(|i| t(A, &format!("t{i}"))).collect();
        assert!(validate(&many, &dir).is_err(), "too many");
    }
}
