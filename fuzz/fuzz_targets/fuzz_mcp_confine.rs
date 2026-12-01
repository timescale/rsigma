#![no_main]

//! Fuzz the MCP server's `--rules-dir` path confinement against a fixed tree:
//! a rules root holding a file, a directory, a symlink to a directory outside
//! the root, and a symlink back to the root's parent, next to an outside
//! directory holding `secret.yml`. A path that resolves inside must stay
//! inside the root, and for any path prefix, asking for `secret.yml` and for a
//! name that exists nowhere must give the same answer, so a caller cannot
//! learn which files exist outside the root. A path that names a network
//! share or device by its form (two leading slashes of either kind) must
//! escape. Unix only.
//!
//! The confinement module is std-only, so it is included here by source path.

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/rsigma-mcp/src/confine.rs"]
#[allow(dead_code)]
mod confine;

#[cfg(unix)]
struct Tree {
    _dir: tempfile::TempDir,
    root: std::path::PathBuf,
}

#[cfg(unix)]
fn tree() -> &'static Tree {
    static TREE: std::sync::OnceLock<Tree> = std::sync::OnceLock::new();
    TREE.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(root.join("rule.yml"), "x").unwrap();
        std::fs::write(outside.join("secret.yml"), "x").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("out")).unwrap();
        std::os::unix::fs::symlink(dir.path(), root.join("sub").join("up")).unwrap();
        Tree { _dir: dir, root }
    })
}

#[cfg(unix)]
fn kind(confined: &confine::Confined) -> &'static str {
    match confined {
        confine::Confined::Inside(_) => "inside",
        confine::Confined::Escapes => "escapes",
        confine::Confined::Missing => "missing",
        confine::Confined::RootUnreadable(_) => "root",
    }
}

fuzz_target!(|data: &[u8]| {
    #[cfg(unix)]
    {
        let Ok(prefix) = std::str::from_utf8(data) else {
            return;
        };
        if prefix.contains('\0') || prefix.len() > 512 {
            return;
        }
        let tree = tree();
        let canonical_root = tree.root.canonicalize().unwrap();
        let result = confine::confine(prefix, &tree.root);
        if let confine::Confined::Inside(path) = &result {
            assert!(path.starts_with(&canonical_root), "{prefix:?}: {path:?}");
        }
        if prefix.replace('/', "\\").starts_with("\\\\") {
            assert_eq!(kind(&result), "escapes", "{prefix:?}");
        }
        let join = |name: &str| {
            if prefix.is_empty() || prefix.ends_with('/') {
                format!("{prefix}{name}")
            } else {
                format!("{prefix}/{name}")
            }
        };
        let secret = confine::confine(&join("secret.yml"), &tree.root);
        let nowhere = confine::confine(&join("no-such-file.yml"), &tree.root);
        assert_eq!(kind(&secret), kind(&nowhere), "{prefix:?}");
    }
    #[cfg(not(unix))]
    let _ = data;
});
