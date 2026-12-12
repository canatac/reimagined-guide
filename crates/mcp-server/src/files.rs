//! Local files attached to a draft or a send.
//!
//! Only files inside the allowed folders are read: `MAILBOX_ATTACH_DIRS`
//! (a path list, like `PATH`), or else the folder the server was started in.
//! Hidden files and folders (`.env`, `.ssh`, `.git`...) are never attached,
//! so an agent cannot be talked into mailing secrets.

use base64::Engine;
use serde_json::{json, Value};
use std::path::{Component, Path, PathBuf};

/// The server refuses more; checking here saves reading and uploading.
pub const MAX_TOTAL_BYTES: u64 = 10 * 1024 * 1024;
pub const MAX_FILES: usize = 10;

pub fn allowed_roots() -> Vec<PathBuf> {
    let from_env: Vec<PathBuf> = std::env::var_os("MAILBOX_ATTACH_DIRS")
        .map(|v| std::env::split_paths(&v).filter(|p| !p.as_os_str().is_empty()).collect())
        .unwrap_or_default();
    let roots = if from_env.is_empty() { std::env::current_dir().into_iter().collect() } else { from_env };
    roots.into_iter().filter_map(|r| r.canonicalize().ok()).collect()
}

fn hidden(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, Component::Normal(n) if n.to_string_lossy().starts_with('.')))
}

/// The canonical path of `raw` if it may be attached.
pub fn resolve(raw: &str, roots: &[PathBuf]) -> Result<PathBuf, String> {
    let path = Path::new(raw.trim());
    let path = if path.is_relative() {
        roots.first().ok_or("no folder is allowed for attachments")?.join(path)
    } else {
        path.to_path_buf()
    };
    let real = path.canonicalize().map_err(|_| format!("{raw}: file not found"))?;
    let root = roots
        .iter()
        .find(|r| real.starts_with(r))
        .ok_or_else(|| format!("{raw}: outside the folders allowed for attachments (MAILBOX_ATTACH_DIRS)"))?;
    if hidden(real.strip_prefix(root).unwrap_or(&real)) {
        return Err(format!("{raw}: hidden files are not attached"));
    }
    if !real.is_file() {
        return Err(format!("{raw}: not a file"));
    }
    Ok(real)
}

/// The `attachments` of the agent API for the paths in `args["attachments"]`.
pub fn load(args: &Value, roots: &[PathBuf]) -> Result<Vec<Value>, String> {
    let Some(list) = args["attachments"].as_array() else { return Ok(Vec::new()) };
    if list.len() > MAX_FILES {
        return Err(format!("at most {MAX_FILES} attachments"));
    }
    let mut total = 0u64;
    let mut out = Vec::new();
    for item in list {
        let raw = item.as_str().ok_or("attachments are file paths")?;
        let path = resolve(raw, roots)?;
        total += path.metadata().map_err(|e| format!("{raw}: {e}"))?.len();
        if total > MAX_TOTAL_BYTES {
            return Err(format!("attachments over {} MB in all", MAX_TOTAL_BYTES / (1024 * 1024)));
        }
        let bytes = std::fs::read(&path).map_err(|e| format!("{raw}: {e}"))?;
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        out.push(json!({
            "filename": name,
            "contentBase64": base64::engine::general_purpose::STANDARD.encode(bytes),
        }));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mailbox-mcp-files-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("out")).unwrap();
        std::fs::create_dir_all(dir.join(".secret")).unwrap();
        std::fs::write(dir.join("out/devis.pdf"), b"%PDF-1.7").unwrap();
        std::fs::write(dir.join(".env"), b"KEY=x").unwrap();
        std::fs::write(dir.join(".secret/k"), b"x").unwrap();
        dir.canonicalize().unwrap()
    }

    #[test]
    fn reads_files_inside_the_allowed_folder_only() {
        let root = tmp();
        let roots = vec![root.clone()];
        let got = load(&json!({ "attachments": ["out/devis.pdf"] }), &roots).unwrap();
        assert_eq!(got[0]["filename"], "devis.pdf");
        assert_eq!(got[0]["contentBase64"], "JVBERi0xLjc=");
        let abs = root.join("out/devis.pdf");
        assert!(load(&json!({ "attachments": [abs.to_str().unwrap()] }), &roots).is_ok());

        let refused = |p: &str| load(&json!({ "attachments": [p] }), &roots).unwrap_err();
        assert!(refused(".env").contains("hidden"));
        assert!(refused(".secret/k").contains("hidden"));
        assert!(refused("out/../../../etc/passwd").contains("outside") || refused("out/../../../etc/passwd").contains("not found"));
        assert!(refused("/etc/hostname").contains("outside") || refused("/etc/hostname").contains("not found"));
        assert!(refused("out").contains("not a file"));
        assert!(refused("missing.pdf").contains("not found"));
        assert!(load(&json!({}), &roots).unwrap().is_empty());
    }
}
