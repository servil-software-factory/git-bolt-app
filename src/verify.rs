//! PR commit-range verification backed directly by `git_bolt::chain`.

use git_bolt::canonical::ContextKeys;
use git_bolt::chain::{CommitmentStatus, VerifySession, inspect_commit_chain_in_session_oid};
use git_bolt::git::{GitOid, GitRepo};
use git_bolt::hex::to_hex;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const GIT_TIMEOUT: Duration = Duration::from_secs(120);

/// Verification outcome for a single commit in a pull request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitCheck {
    pub sha1: String,
    pub blake3_id: Option<String>,
    pub status: CommitmentStatus,
}

impl CommitCheck {
    pub fn is_verified(&self) -> bool {
        self.status == CommitmentStatus::Verified && self.blake3_id.is_some()
    }
}

/// Aggregated verification result for all commits in a pull request.
#[derive(Debug, Clone)]
pub struct PrVerification {
    pub commits: Vec<CommitCheck>,
}

impl PrVerification {
    pub fn all_verified(&self) -> bool {
        !self.commits.is_empty() && self.commits.iter().all(CommitCheck::is_verified)
    }

    pub fn failed_commits(&self) -> Vec<&CommitCheck> {
        self.commits.iter().filter(|c| !c.is_verified()).collect()
    }

    /// Render a concise GitHub Check Run `(title, summary_markdown)` pair.
    pub fn to_check_output(&self) -> (String, String) {
        let total = self.commits.len();
        let failed = self.failed_commits();
        let title = if failed.is_empty() && total > 0 {
            format!("All {total} commit(s) carry valid git-bolt BLAKE3 commitments")
        } else if total == 0 {
            "No commits found in pull request range".to_string()
        } else {
            format!(
                "{} of {total} commit(s) failed strict git-bolt verification",
                failed.len()
            )
        };

        let mut md = String::new();
        md.push_str("| Commit | Status | BLAKE3 ID / Reason |\n");
        md.push_str("|---|---|---|\n");
        for c in &self.commits {
            let short = &c.sha1[..c.sha1.len().min(12)];
            match &c.status {
                CommitmentStatus::Verified => {
                    let b3 = c.blake3_id.as_deref().unwrap_or("-");
                    md.push_str(&format!("| `{short}` | Verified | `{b3}` |\n"));
                }
                CommitmentStatus::Absent => {
                    md.push_str(&format!(
                        "| `{short}` | **Missing** | No `bolt-tree`/`bolt-parent` headers |\n"
                    ));
                }
                CommitmentStatus::Stale => {
                    md.push_str(&format!(
                        "| `{short}` | **Stale** | Stale `bolt-*` headers (re-commit with git-bolt) |\n"
                    ));
                }
                CommitmentStatus::Unsupported { algorithms } => {
                    md.push_str(&format!(
                        "| `{short}` | **Unsupported** | Unknown algorithms: {} |\n",
                        algorithms.join(", ")
                    ));
                }
                CommitmentStatus::Malformed { message } => {
                    md.push_str(&format!("| `{short}` | **Malformed** | {message} |\n"));
                }
                CommitmentStatus::DigestMismatch { message } => {
                    md.push_str(&format!(
                        "| `{short}` | **Digest mismatch** | {message} |\n"
                    ));
                }
            }
        }

        if !failed.is_empty() {
            md.push_str("\n### How to fix\n\n");
            md.push_str("1. Install and enable `git-bolt` locally:\n");
            md.push_str("   ```sh\n   git bolt enable --local\n   ```\n");
            md.push_str("2. Rewrite the branch commits so every commit carries verified `bolt-*` headers:\n");
            md.push_str("   ```sh\n   git rebase --force-rebase origin/main\n   git push --force-with-lease\n   ```\n");
        }
        (title, md)
    }
}

/// Enumerate commits in `base_sha..head_sha` and strictly verify every single commit's BLAKE3
/// commitment chain using a shared `VerifySession`. Fails closed if `base_sha` is empty or invalid.
pub fn verify_pr_commits(
    repo_dir: &Path,
    base_sha: &str,
    head_sha: &str,
) -> Result<PrVerification, String> {
    if !crate::webhook::is_valid_sha(base_sha) || !crate::webhook::is_valid_sha(head_sha) {
        return Err("base_sha and head_sha must be valid 40- or 64-hex Git OIDs".to_string());
    }
    let shas = list_commit_range(repo_dir, base_sha, head_sha)?;
    let mut repo = GitRepo::open(Some(repo_dir)).map_err(|e| format!("open repo: {e}"))?;
    let ctx = ContextKeys::default();
    let mut session = VerifySession::new(false);
    let mut commits = Vec::with_capacity(shas.len());

    for sha_str in shas {
        let oid = GitOid::from_hex(&sha_str, repo.object_format)
            .map_err(|e| format!("invalid commit OID {sha_str}: {e}"))?;
        let report =
            inspect_commit_chain_in_session_oid(&mut repo, &ctx, &oid, None, true, &mut session)
                .map_err(|e| format!("object store read error at {sha_str}: {e:?}"))?;
        let blake3_id = report.digest.map(|d| to_hex(&d));
        commits.push(CommitCheck {
            sha1: sha_str,
            blake3_id,
            status: report.status,
        });
    }

    Ok(PrVerification { commits })
}

fn list_commit_range(
    repo_dir: &Path,
    base_sha: &str,
    head_sha: &str,
) -> Result<Vec<String>, String> {
    let range = format!("{base_sha}..{head_sha}");
    let stdout = run_git_capture(
        Some(repo_dir),
        &["rev-list", "--reverse", &range, "--"],
        None,
    )?;
    let shas: Vec<String> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    Ok(shas)
}

/// Fetch a GitHub repository into a fresh temporary bare repo using `GIT_CONFIG_*` environment
/// variables (zero shell invocation, cleared global/system git config, token never in argv/disk).
pub fn fetch_pr_into_bare_repo(
    bare_dir: &Path,
    clone_url: &str,
    install_token: &str,
    pr_number: Option<u64>,
    base_sha: &str,
    head_sha: &str,
) -> Result<(), String> {
    if !crate::webhook::is_valid_github_clone_url(clone_url) {
        return Err(format!("rejected non-GitHub clone_url: {clone_url}"));
    }
    if !crate::webhook::is_valid_sha(base_sha) || !crate::webhook::is_valid_sha(head_sha) {
        return Err("invalid base_sha or head_sha".to_string());
    }
    let bare_s = bare_dir.to_string_lossy();
    let init_args: Vec<&str> = if head_sha.len() == 64 {
        vec![
            "init",
            "--bare",
            "--quiet",
            "--object-format=sha256",
            &bare_s,
        ]
    } else {
        vec!["init", "--bare", "--quiet", &bare_s]
    };
    let _ = run_git_capture(None, &init_args, None)?;

    let head_refspec = match pr_number {
        Some(num) => format!("+refs/pull/{num}/head:refs/heads/pr-head"),
        None => format!("+{head_sha}:refs/heads/pr-head"),
    };
    let base_refspec = format!("+{base_sha}:refs/heads/pr-base");

    let _ = run_git_capture(
        Some(bare_dir),
        &[
            "fetch",
            "--no-tags",
            "--quiet",
            "--",
            clone_url,
            &head_refspec,
            &base_refspec,
        ],
        Some(install_token),
    )?;
    Ok(())
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub(crate) fn run_git_capture(
    dir: Option<&Path>,
    args: &[&str],
    token: Option<&str>,
) -> Result<String, String> {
    run_git_capture_with_env(dir, args, token, &[])
}

pub(crate) fn run_git_capture_with_env(
    dir: Option<&Path>,
    args: &[&str],
    token: Option<&str>,
    extra_env: &[(&str, &str)],
) -> Result<String, String> {
    let out = run_git_output_with_env(dir, args, token, extra_env)?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} failed ({}): {}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub(crate) fn run_git_output_with_env(
    dir: Option<&Path>,
    args: &[&str],
    token: Option<&str>,
    extra_env: &[(&str, &str)],
) -> Result<std::process::Output, String> {
    let mut cmd = Command::new("git");
    if let Some(d) = dir {
        cmd.arg("-C").arg(d);
    }
    cmd.args(args);
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd.env("GIT_CONFIG_SYSTEM", "/dev/null");
    if let Some(tok) = token {
        let basic = encode_base64(format!("x-access-token:{tok}").as_bytes());
        cmd.env("GIT_CONFIG_COUNT", "2");
        cmd.env("GIT_CONFIG_KEY_0", "credential.helper");
        cmd.env("GIT_CONFIG_VALUE_0", "");
        cmd.env("GIT_CONFIG_KEY_1", "http.https://github.com/.extraheader");
        cmd.env(
            "GIT_CONFIG_VALUE_1",
            format!("AUTHORIZATION: basic {basic}"),
        );
    } else {
        cmd.env("GIT_CONFIG_COUNT", "1");
        cmd.env("GIT_CONFIG_KEY_0", "credential.helper");
        cmd.env("GIT_CONFIG_VALUE_0", "");
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn git: {e}"))?;
    let deadline = Instant::now() + GIT_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "git {:?} timed out after {}s",
                        args,
                        GIT_TIMEOUT.as_secs()
                    ));
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("wait on git failed: {e}"));
            }
        }
    }
    child
        .wait_with_output()
        .map_err(|e| format!("collect git output failed: {e}"))
}
