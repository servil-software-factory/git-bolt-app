//! Opt-in merge-time BLAKE3 stamping (`/bolt-merge` and `/bolt-merge squash`).
//!
//! Performs the merge purely inside an isolated temporary bare repository using
//! `git merge-tree --write-tree` + `git commit-tree` (zero working-tree checkout,
//! so repository files, symlinks, and hooks are never extracted or executed on disk),
//! stamps the resulting merge or squash commit with `git-bolt`, strictly verifies
//! the commitment chain, and pushes strictly fast-forward (never `--force`) to the
//! target base branch.

use crate::verify::{
    run_git_capture, run_git_capture_with_env, run_git_output_with_env, verify_pr_commits,
};
use crate::webhook::{MergeMode, is_valid_branch_name, is_valid_github_clone_url, is_valid_sha};
use git_bolt::canonical::ContextKeys;
use git_bolt::chain::{
    CommitmentStatus, add_blake3_headers_to_commit_oid, verify_commit_chain_oid,
};
use git_bolt::git::{GitOid, GitRepo};
use git_bolt::hex::to_hex;
use std::path::Path;

const MAX_TITLE_CHARS: usize = 200;

/// Inputs describing the merge/squash commit to construct and stamp.
#[derive(Debug, Clone)]
pub struct MergeRequest<'a> {
    pub pr_number: u64,
    pub base_ref: &'a str,
    pub expected_base_sha: &'a str,
    pub expected_head_sha: &'a str,
    pub title: &'a str,
    pub commenter: &'a str,
    pub mode: MergeMode,
    pub bot_name: &'a str,
    pub bot_email: &'a str,
}

/// Verified outcome of a merge-time BLAKE3 stamping operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeStampResult {
    pub plain_commit_sha: String,
    pub stamped_commit_sha: String,
    pub blake3_id: String,
    pub mode: MergeMode,
    pub pr_commit_count: usize,
    pub pr_author_stamped_count: usize,
}

impl MergeStampResult {
    /// Render a concise PR status comment reporting the stamped commit and its reliance boundary.
    pub fn to_comment_markdown(&self, base_ref: &str, commenter: &str) -> String {
        let short_sha = &self.stamped_commit_sha[..self.stamped_commit_sha.len().min(12)];
        let provenance =
            if self.pr_author_stamped_count == self.pr_commit_count && self.pr_commit_count > 0 {
                format!(
                    "All {} PR commit(s) already carried verified author-side BLAKE3 commitments.",
                    self.pr_commit_count
                )
            } else {
                let plain_count = self
                    .pr_commit_count
                    .saturating_sub(self.pr_author_stamped_count);
                format!(
                    "{plain_count} of {} PR commit(s) had no author-side `bolt-*` headers; \
                 this BLAKE3 commitment was computed by `git-bolt-app` at merge time from \
                 objects fetched from GitHub (protecting `{base_ref}` from post-merge tampering, \
                 while relying on GitHub for the un-stamped PR input).",
                    self.pr_commit_count
                )
            };
        format!(
            "Merged into `{base_ref}` via `/bolt-merge {}` (requested by @{commenter}).\n\n\
             - **Commit (SHA-1):** `{}` (`{short_sha}`)\n\
             - **Canonical BLAKE3 ID:** `{}`\n\
             - **Provenance:** {provenance}\n",
            self.mode.as_str(),
            self.stamped_commit_sha,
            self.blake3_id,
        )
    }
}

fn sanitize_single_line(s: &str, max_chars: usize) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(max_chars).collect()
}

fn read_commit_author(bare_dir: &Path, commit_sha: &str) -> Option<(String, String)> {
    let out = run_git_capture(
        Some(bare_dir),
        &["show", "-s", "--format=%an%n%ae", commit_sha],
        None,
    )
    .ok()?;
    let mut lines = out.lines();
    let name = sanitize_single_line(lines.next().unwrap_or(""), 128);
    let email = sanitize_single_line(lines.next().unwrap_or(""), 128);
    if name.is_empty() || email.is_empty() {
        None
    } else {
        Some((name, email))
    }
}

/// Merge (or squash) `req.expected_head_sha` onto `req.expected_base_sha` inside an existing
/// bare repository, stamp the new commit with `git-bolt`, and strictly verify the full chain.
///
/// Fails closed if:
/// - `head_sha` is already an ancestor of `base_sha` (nothing to merge),
/// - any commit in `base_sha..head_sha` has tampered, malformed, stale, or unsupported `bolt-*`
///   headers (plain `Absent` commits are permitted so contributors without `git-bolt` can be
///   stamped at merge time),
/// - `git merge-tree --write-tree` reports conflicts or unrelated histories, or
/// - `verify_commit_chain` does not return `CommitmentStatus::Verified` on the stamped commit.
pub fn merge_and_stamp_in_bare_repo(
    bare_dir: &Path,
    req: &MergeRequest<'_>,
) -> Result<MergeStampResult, String> {
    if !is_valid_sha(req.expected_base_sha) || !is_valid_sha(req.expected_head_sha) {
        return Err("base_sha and head_sha must be valid 40-hex Git OIDs".to_string());
    }
    if req
        .expected_base_sha
        .eq_ignore_ascii_case(req.expected_head_sha)
    {
        return Err("PR head equals base commit; nothing to merge".to_string());
    }

    // Reject already-merged PRs cleanly before doing any work.
    let anc = run_git_output_with_env(
        Some(bare_dir),
        &[
            "merge-base",
            "--is-ancestor",
            req.expected_head_sha,
            req.expected_base_sha,
        ],
        None,
        &[],
    )?;
    if anc.status.code() == Some(0) {
        return Err("PR head is already an ancestor of the base branch; nothing to merge".into());
    }

    // Inspect every PR commit first: allow plain (`Absent`) and `Verified`, but refuse to bury
    // tampered/malformed/stale/unsupported `bolt-*` headers inside a merge or squash commit.
    let pr_check = verify_pr_commits(bare_dir, req.expected_base_sha, req.expected_head_sha)?;
    if pr_check.commits.is_empty() {
        return Err("no commits found in pull request range".to_string());
    }
    let mut pr_author_stamped_count = 0usize;
    for c in &pr_check.commits {
        match &c.status {
            CommitmentStatus::Verified => pr_author_stamped_count += 1,
            CommitmentStatus::Absent => {}
            CommitmentStatus::Stale => {
                return Err(format!(
                    "refusing to merge commit {} with stale bolt-* headers",
                    &c.sha1[..12]
                ));
            }
            CommitmentStatus::Unsupported { algorithms } => {
                return Err(format!(
                    "refusing to merge commit {} with unsupported bolt algorithms ({})",
                    &c.sha1[..12],
                    algorithms.join(", ")
                ));
            }
            CommitmentStatus::Malformed { message } => {
                return Err(format!(
                    "refusing to merge commit {} with malformed bolt-* headers: {message}",
                    &c.sha1[..12]
                ));
            }
            CommitmentStatus::DigestMismatch { message } => {
                return Err(format!(
                    "refusing to merge commit {} with digest mismatch: {message}",
                    &c.sha1[..12]
                ));
            }
        }
    }

    // Pure object-store 3-way merge via `git merge-tree --write-tree` (zero working-tree checkout).
    let merge_out = run_git_output_with_env(
        Some(bare_dir),
        &[
            "merge-tree",
            "--write-tree",
            "--name-only",
            "--no-messages",
            req.expected_base_sha,
            req.expected_head_sha,
        ],
        None,
        &[],
    )?;
    if !merge_out.status.success() {
        let stdout = String::from_utf8_lossy(&merge_out.stdout);
        let stderr = String::from_utf8_lossy(&merge_out.stderr);
        let conflicts: Vec<&str> = stdout
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .take(10)
            .collect();
        if !conflicts.is_empty() {
            return Err(format!(
                "merge conflict while merging PR #{} into {}: {}",
                req.pr_number,
                req.base_ref,
                conflicts.join(", ")
            ));
        }
        return Err(format!(
            "git merge-tree failed: {}",
            sanitize_single_line(stderr.trim(), 300)
        ));
    }

    let merged_tree = String::from_utf8_lossy(&merge_out.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !is_valid_sha(&merged_tree) {
        return Err(format!(
            "git merge-tree returned unexpected tree OID: {merged_tree:?}"
        ));
    }

    let clean_title = sanitize_single_line(req.title, MAX_TITLE_CHARS);
    let subject = if clean_title.is_empty() {
        format!("Pull request #{}", req.pr_number)
    } else {
        clean_title
    };

    let (author_name, author_email, commit_msg, commit_args): (String, String, String, Vec<&str>) =
        match req.mode {
            MergeMode::Merge => (
                req.bot_name.to_string(),
                req.bot_email.to_string(),
                format!(
                    "Merge pull request #{}: {subject}\n\n\
                 Merged and BLAKE3-stamped by git-bolt-app on command from @{}.\n",
                    req.pr_number, req.commenter
                ),
                vec![
                    "commit-tree",
                    &merged_tree,
                    "-p",
                    req.expected_base_sha,
                    "-p",
                    req.expected_head_sha,
                ],
            ),
            MergeMode::Squash => {
                let (an, ae) = read_commit_author(bare_dir, req.expected_head_sha)
                    .unwrap_or_else(|| (req.bot_name.to_string(), req.bot_email.to_string()));
                (
                    an,
                    ae,
                    format!(
                        "{subject} (#{})\n\n\
                     Squashed and BLAKE3-stamped by git-bolt-app on command from @{}.\n",
                        req.pr_number, req.commenter
                    ),
                    vec!["commit-tree", &merged_tree, "-p", req.expected_base_sha],
                )
            }
        };

    let mut full_args = commit_args;
    full_args.push("-m");
    full_args.push(&commit_msg);
    let plain_commit_sha = run_git_capture_with_env(
        Some(bare_dir),
        &full_args,
        None,
        &[
            ("GIT_AUTHOR_NAME", &author_name),
            ("GIT_AUTHOR_EMAIL", &author_email),
            ("GIT_COMMITTER_NAME", req.bot_name),
            ("GIT_COMMITTER_EMAIL", req.bot_email),
        ],
    )?
    .trim()
    .to_ascii_lowercase();
    if !is_valid_sha(&plain_commit_sha) {
        return Err(format!(
            "git commit-tree returned unexpected commit OID: {plain_commit_sha:?}"
        ));
    }

    // Stamp with `git-bolt` and independently verify the complete commitment chain before pushing.
    let mut repo = GitRepo::open(Some(bare_dir)).map_err(|e| format!("open bare repo: {e}"))?;
    let plain_oid = GitOid::from_hex(&plain_commit_sha, repo.object_format)
        .map_err(|e| format!("invalid plain commit OID {plain_commit_sha}: {e}"))?;
    let stamped_oid = add_blake3_headers_to_commit_oid(&mut repo, &plain_oid)
        .map_err(|e| format!("stamp merge commit with git-bolt: {e}"))?;
    let ctx = ContextKeys::default();
    let report = verify_commit_chain_oid(&mut repo, &ctx, &stamped_oid, None, false, true)
        .map_err(|e| format!("verify stamped commit: {e:?}"))?;
    if report.status != CommitmentStatus::Verified {
        return Err(format!(
            "stamped merge commit failed strict self-verification: {:?}",
            report.status
        ));
    }
    let blake3_id = report
        .digest
        .map(|d| to_hex(&d))
        .ok_or_else(|| "verified stamped commit missing BLAKE3 digest".to_string())?;

    Ok(MergeStampResult {
        plain_commit_sha,
        stamped_commit_sha: stamped_oid.to_hex(),
        blake3_id,
        mode: req.mode,
        pr_commit_count: pr_check.commits.len(),
        pr_author_stamped_count,
    })
}

/// Fetch a GitHub PR + target branch into `bare_dir`, verify fetched SHAs match the API snapshot,
/// produce a BLAKE3-stamped merge/squash commit, run `before_push` to re-verify live PR state
/// right before pushing, and push strictly fast-forward to `refs/heads/<base_ref>`.
pub fn execute_github_merge<F>(
    bare_dir: &Path,
    clone_url: &str,
    install_token: &str,
    req: &MergeRequest<'_>,
    before_push: F,
) -> Result<MergeStampResult, String>
where
    F: FnOnce() -> Result<(), String>,
{
    if !is_valid_github_clone_url(clone_url) {
        return Err(format!("rejected non-GitHub clone_url: {clone_url}"));
    }
    execute_merge_against_remote(bare_dir, clone_url, Some(install_token), req, before_push)
}

/// Internal remote-agnostic merge driver (used by `execute_github_merge` and local-remote tests).
pub fn execute_merge_against_remote<F>(
    bare_dir: &Path,
    remote: &str,
    install_token: Option<&str>,
    req: &MergeRequest<'_>,
    before_push: F,
) -> Result<MergeStampResult, String>
where
    F: FnOnce() -> Result<(), String>,
{
    if !is_valid_branch_name(req.base_ref) {
        return Err(format!("invalid base branch name: {}", req.base_ref));
    }
    if !is_valid_sha(req.expected_base_sha) || !is_valid_sha(req.expected_head_sha) {
        return Err("invalid base or head SHA".to_string());
    }

    let _ = run_git_capture(
        None,
        &["init", "--bare", "--quiet", &bare_dir.to_string_lossy()],
        None,
    )?;

    let base_refspec = format!("+refs/heads/{}:refs/heads/pr-base", req.base_ref);
    let head_refspec = format!("+refs/pull/{}/head:refs/heads/pr-head", req.pr_number);
    let _ = run_git_capture(
        Some(bare_dir),
        &[
            "fetch",
            "--no-tags",
            "--quiet",
            "--",
            remote,
            &base_refspec,
            &head_refspec,
        ],
        install_token,
    )?;

    let live_base = run_git_capture(Some(bare_dir), &["rev-parse", "refs/heads/pr-base"], None)?
        .trim()
        .to_ascii_lowercase();
    if !live_base.eq_ignore_ascii_case(req.expected_base_sha) {
        return Err(format!(
            "base branch `{}` moved concurrently (expected {}, fetched {}); re-run `/bolt-merge`",
            req.base_ref,
            &req.expected_base_sha[..12],
            &live_base[..live_base.len().min(12)]
        ));
    }
    let live_head = run_git_capture(Some(bare_dir), &["rev-parse", "refs/heads/pr-head"], None)?
        .trim()
        .to_ascii_lowercase();
    if !live_head.eq_ignore_ascii_case(req.expected_head_sha) {
        return Err(format!(
            "PR #{} head moved concurrently (expected {}, fetched {}); re-run `/bolt-merge`",
            req.pr_number,
            &req.expected_head_sha[..12],
            &live_head[..live_head.len().min(12)]
        ));
    }

    let result = merge_and_stamp_in_bare_repo(bare_dir, req)?;

    // Re-check live PR state/mergeability right before pushing to close the fetch/merge TOCTOU gap.
    before_push()?;

    // Strictly non-force fast-forward push: if `refs/heads/<base_ref>` advanced concurrently on
    // the remote, Git refuses the push cleanly without overwriting anything.
    let push_refspec = format!("{}:refs/heads/{}", result.stamped_commit_sha, req.base_ref);
    let _ = run_git_capture(
        Some(bare_dir),
        &["push", "--quiet", "--", remote, &push_refspec],
        install_token,
    )?;

    Ok(result)
}

/// Sanitize an error message before embedding it inside a fenced Markdown PR comment.
pub fn sanitize_comment_error(err: &str) -> String {
    let cleaned: String = err
        .chars()
        .take(500)
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect();
    cleaned.replace("```", "'''")
}
