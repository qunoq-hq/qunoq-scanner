//! What is being scanned: the repository's name, commit and branch, read straight from `.git` without running git.

use qunoq_engine::export::CbomSubject;
use std::fs;
use std::path::{Path, PathBuf};

/// A checkout: its top folder, the folder holding its HEAD, and the folder holding shared refs and config.
/// The last two differ in a linked worktree.
struct Checkout {
    top: PathBuf,
    git_dir: PathBuf,
    common_dir: PathBuf,
}

fn find_checkout(path: &Path) -> Option<Checkout> {
    let start = path.canonicalize().ok()?;
    start.ancestors().find_map(|top| {
        let dot = top.join(".git");
        // In a worktree or submodule `.git` is a file: "gitdir: <path>", relative to the checkout.
        let git_dir = match fs::read_to_string(&dot) {
            Ok(s) => top.join(s.trim().strip_prefix("gitdir:")?.trim()),
            Err(_) => dot,
        };
        if !git_dir.join("HEAD").is_file() {
            return None;
        }
        let common_dir = match fs::read_to_string(git_dir.join("commondir")) {
            Ok(s) => git_dir.join(s.trim()),
            Err(_) => git_dir.clone(),
        };
        Some(Checkout {
            top: top.to_path_buf(),
            git_dir,
            common_dir,
        })
    })
}

impl Checkout {
    /// HEAD commit and branch.
    fn head(&self) -> (Option<String>, Option<String>) {
        let Ok(head) = fs::read_to_string(self.git_dir.join("HEAD")) else {
            return (None, None);
        };
        let head = head.trim();
        let Some(r) = head.strip_prefix("ref: ") else {
            return (Some(head.to_string()), None);
        };
        let commit = fs::read_to_string(self.common_dir.join(r))
            .ok()
            .map(|s| s.trim().to_string())
            .or_else(|| {
                fs::read_to_string(self.common_dir.join("packed-refs"))
                    .ok()?
                    .lines()
                    .find_map(|l| {
                        let (sha, name) = l.split_once(' ')?;
                        (name == r).then(|| sha.to_string())
                    })
            });
        (commit, r.strip_prefix("refs/heads/").map(str::to_string))
    }

    /// The `origin` remote's owner and repository name.
    fn origin(&self) -> Option<(String, String)> {
        let config = fs::read_to_string(self.common_dir.join("config")).ok()?;
        let mut in_origin = false;
        for line in config.lines().map(str::trim) {
            if line.starts_with('[') {
                in_origin = line == "[remote \"origin\"]";
            } else if let Some((key, url)) = line.split_once('=').filter(|_| in_origin) {
                if key.trim() == "url" {
                    return owner_and_name(url.trim());
                }
            }
        }
        None
    }
}

/// `https://token@github.com/dexidp/dex.git` or `git@github.com:dexidp/dex.git` to (`dexidp`, `dex`). Only the path
/// is kept, so credentials in the URL never reach a report. `None` for a remote that is a local path.
fn owner_and_name(url: &str) -> Option<(String, String)> {
    let path = match url.split_once("://") {
        Some(("file", _)) => return None,
        Some((_, rest)) => rest.split_once('/')?.1,
        None => {
            let (host, path) = url.split_once(':')?;
            // `C:\repo` and `./a:b` are paths, not hosts.
            if host.len() < 2 || host.contains(['/', '\\']) {
                return None;
            }
            path
        }
    };
    let path = path.trim_matches('/');
    let (owner, name) = path.strip_suffix(".git").unwrap_or(path).rsplit_once('/')?;
    (!owner.is_empty() && !name.is_empty()).then(|| (owner.to_string(), name.to_string()))
}

/// HEAD commit and branch of the checkout that contains `path`.
pub fn local_git(path: &Path) -> (Option<String>, Option<String>) {
    find_checkout(path)
        .map(|c| c.head())
        .unwrap_or((None, None))
}

fn file_name(path: &Path) -> Option<String> {
    let path = path.canonicalize().ok()?;
    Some(path.file_name()?.to_string_lossy().into_owned())
}

/// The CBOM's `metadata.component` for a scan of `path`. `kind` is the report's target kind. A single file or an
/// image gets no commit: a binary built in a repository is not that repository's commit.
pub fn subject(path: &Path, kind: &str, image: Option<&str>) -> Option<CbomSubject> {
    let named = std::env::var("QUNOQ_PROJECT")
        .ok()
        .filter(|v| !v.is_empty());
    let component_type = match kind {
        "container image" => "container",
        "file" => "file",
        _ => "application",
    };
    let mut s = CbomSubject {
        component_type,
        ..CbomSubject::default()
    };
    let mut origin = None;
    let mut fallback = image.map(str::to_string).or_else(|| file_name(path));
    if component_type == "application" {
        if let Some(c) = find_checkout(path) {
            (s.commit, s.branch) = c.head();
            origin = c.origin();
            fallback = file_name(&c.top).or(fallback);
            s.path = path
                .canonicalize()
                .ok()
                .and_then(|p| {
                    Some(
                        p.strip_prefix(&c.top)
                            .ok()?
                            .to_string_lossy()
                            .replace('\\', "/"),
                    )
                })
                .filter(|p| !p.is_empty());
        }
    }
    (s.group, s.name) = match (named, origin) {
        (Some(n), _) => (None, n),
        (None, Some((owner, name))) => (Some(owner), name),
        (None, None) => (None, fallback?),
    };
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "dc2cc7843fc2af154db93173772d8c50509cbcec";

    fn write(root: &Path, path: &str, text: &str) {
        let f = root.join(path);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, text).unwrap();
    }

    #[test]
    fn remote_urls_keep_only_owner_and_name() {
        let dex = Some(("dexidp".to_string(), "dex".to_string()));
        for url in [
            "https://github.com/dexidp/dex.git",
            "https://user:secret@github.com/dexidp/dex",
            "git@github.com:dexidp/dex.git",
            "ssh://git@github.com:22/dexidp/dex.git/",
        ] {
            assert_eq!(owner_and_name(url), dex, "{url}");
        }
        assert_eq!(
            owner_and_name("https://gitlab.com/a/b/c.git"),
            Some(("a/b".into(), "c".into()))
        );
        for url in ["/srv/git/dex", "../dex", "C:\\src\\dex", "file:///srv/a/b"] {
            assert_eq!(owner_and_name(url), None, "{url}");
        }
    }

    #[test]
    fn a_checkout_gives_name_commit_and_branch() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        write(d, ".git/HEAD", "ref: refs/heads/main\n");
        write(
            d,
            ".git/packed-refs",
            &format!(
                "# pack-refs\n{} refs/remotes/origin/main\n{SHA} refs/heads/main\n",
                "0".repeat(40)
            ),
        );
        write(
            d,
            ".git/config",
            "[remote \"fork\"]\n\turl = https://github.com/me/dex\n[remote \"origin\"]\n\turl = https://github.com/dexidp/dex.git\n",
        );
        write(d, "server/a.go", "package a\n");
        let s = subject(d, "directory", None).unwrap();
        assert_eq!(
            (s.group.as_deref(), s.name.as_str()),
            (Some("dexidp"), "dex")
        );
        assert_eq!(s.commit.as_deref(), Some(SHA));
        assert_eq!(s.branch.as_deref(), Some("main"));
        assert_eq!(s.path, None);
        let s = subject(&d.join("server"), "directory", None).unwrap();
        assert_eq!(s.path.as_deref(), Some("server"));
        // One file is not the repository's commit.
        let s = subject(&d.join("server/a.go"), "file", None).unwrap();
        assert_eq!((s.name.as_str(), s.commit), ("a.go", None));
    }

    #[test]
    fn a_worktree_reports_its_own_commit() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        write(d, ".git/HEAD", &"0".repeat(40));
        write(d, ".git/refs/heads/feature", SHA);
        write(d, ".git/worktrees/wt/HEAD", "ref: refs/heads/feature\n");
        write(d, ".git/worktrees/wt/commondir", "../..\n");
        write(d, "wt/.git", "gitdir: ../.git/worktrees/wt\n");
        assert_eq!(
            local_git(&d.join("wt")),
            (Some(SHA.into()), Some("feature".into()))
        );
    }
}
