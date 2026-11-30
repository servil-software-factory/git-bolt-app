//! GitHub webhook HMAC-SHA256 signature verification and event parsing.

use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Verify GitHub's `X-Hub-Signature-256` header (`sha256=<64-lower-hex>`) in constant time.
pub fn verify_signature(secret: &[u8], body: &[u8], sig_header: &str) -> bool {
    let Some(hex_sig) = sig_header.strip_prefix("sha256=") else {
        return false;
    };
    let Some(provided) = decode_hex_32(hex_sig) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        return false;
    };
    mac.update(body);
    let expected: &[u8] = &mac.finalize().into_bytes();
    bool::from(expected.ct_eq(&provided))
}

/// Compute the `sha256=<hex>` header value for a webhook payload (used in tests).
pub fn sign_payload(secret: &[u8], body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(body);
    let bytes = mac.finalize().into_bytes();
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256=");
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Validate that `s` is a strict 40-character hexadecimal Git OID.
pub fn is_valid_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validate that `clone_url` is a safe `https://github.com/<owner>/<repo>[.git]` URL.
pub fn is_valid_github_clone_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://github.com/") else {
        return false;
    };
    if rest.is_empty()
        || rest.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || rest.contains("..")
    {
        return false;
    }
    let parts: Vec<&str> = rest.split('/').collect();
    parts.len() == 2 && !parts[0].is_empty() && !parts[1].is_empty()
}

/// Normalized verification job extracted from a GitHub webhook event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckTarget {
    pub installation_id: u64,
    pub owner: String,
    pub repo: String,
    pub clone_url: String,
    pub pr_number: Option<u64>,
    pub base_sha: Option<String>,
    pub head_sha: String,
}

#[derive(Deserialize)]
struct InstallationRef {
    id: u64,
}

#[derive(Deserialize)]
struct RepoRef {
    name: String,
    clone_url: String,
    owner: OwnerRef,
}

#[derive(Deserialize)]
struct OwnerRef {
    login: String,
}

#[derive(Deserialize)]
struct CommitRef {
    sha: String,
}

#[derive(Deserialize)]
struct PullRequestRef {
    number: u64,
    base: CommitRef,
    head: CommitRef,
}

#[derive(Deserialize)]
struct PullRequestEvent {
    action: String,
    installation: Option<InstallationRef>,
    repository: RepoRef,
    pull_request: PullRequestRef,
}

#[derive(Deserialize)]
struct MinimalPr {
    number: u64,
    base: CommitRef,
}

#[derive(Deserialize)]
struct CheckSuiteObj {
    head_sha: String,
    #[serde(default)]
    pull_requests: Vec<MinimalPr>,
}

#[derive(Deserialize)]
struct CheckSuiteEvent {
    action: String,
    installation: Option<InstallationRef>,
    repository: RepoRef,
    check_suite: CheckSuiteObj,
}

#[derive(Deserialize)]
struct CheckRunObj {
    head_sha: String,
    #[serde(default)]
    pull_requests: Vec<MinimalPr>,
}

#[derive(Deserialize)]
struct CheckRunEvent {
    action: String,
    installation: Option<InstallationRef>,
    repository: RepoRef,
    check_run: CheckRunObj,
}

/// Parse a GitHub webhook event into a `CheckTarget` if it requires running `git-bolt` verification.
/// Returns `Ok(None)` for events/actions we intentionally ignore (e.g., `pull_request.closed`, `ping`).
pub fn parse_event(event_name: &str, body: &[u8]) -> Result<Option<CheckTarget>, String> {
    match event_name {
        "ping" => Ok(None),
        "pull_request" => {
            let ev: PullRequestEvent =
                serde_json::from_slice(body).map_err(|e| format!("invalid pull_request payload: {e}"))?;
            if !matches!(ev.action.as_str(), "opened" | "synchronize" | "reopened") {
                return Ok(None);
            }
            let inst = ev
                .installation
                .ok_or_else(|| "pull_request event missing installation.id".to_string())?;
            if !is_valid_github_clone_url(&ev.repository.clone_url) {
                return Err(format!("rejected non-GitHub clone_url: {}", ev.repository.clone_url));
            }
            if !is_valid_sha(&ev.pull_request.base.sha) || !is_valid_sha(&ev.pull_request.head.sha) {
                return Err("pull_request event contains invalid commit SHA".to_string());
            }
            Ok(Some(CheckTarget {
                installation_id: inst.id,
                owner: ev.repository.owner.login,
                repo: ev.repository.name,
                clone_url: ev.repository.clone_url,
                pr_number: Some(ev.pull_request.number),
                base_sha: Some(ev.pull_request.base.sha),
                head_sha: ev.pull_request.head.sha,
            }))
        }
        "check_suite" => {
            let ev: CheckSuiteEvent =
                serde_json::from_slice(body).map_err(|e| format!("invalid check_suite payload: {e}"))?;
            if ev.action != "rerequested" {
                return Ok(None);
            }
            let inst = ev
                .installation
                .ok_or_else(|| "check_suite event missing installation.id".to_string())?;
            if !is_valid_github_clone_url(&ev.repository.clone_url) {
                return Err(format!("rejected non-GitHub clone_url: {}", ev.repository.clone_url));
            }
            if !is_valid_sha(&ev.check_suite.head_sha) {
                return Err("check_suite event contains invalid head_sha".to_string());
            }
            let pr = ev.check_suite.pull_requests.first();
            if let Some(p) = pr
                && !is_valid_sha(&p.base.sha)
            {
                return Err("check_suite event contains invalid base_sha".to_string());
            }
            Ok(Some(CheckTarget {
                installation_id: inst.id,
                owner: ev.repository.owner.login,
                repo: ev.repository.name,
                clone_url: ev.repository.clone_url,
                pr_number: pr.map(|p| p.number),
                base_sha: pr.map(|p| p.base.sha.clone()),
                head_sha: ev.check_suite.head_sha,
            }))
        }
        "check_run" => {
            let ev: CheckRunEvent =
                serde_json::from_slice(body).map_err(|e| format!("invalid check_run payload: {e}"))?;
            if ev.action != "rerequested" {
                return Ok(None);
            }
            let inst = ev
                .installation
                .ok_or_else(|| "check_run event missing installation.id".to_string())?;
            if !is_valid_github_clone_url(&ev.repository.clone_url) {
                return Err(format!("rejected non-GitHub clone_url: {}", ev.repository.clone_url));
            }
            if !is_valid_sha(&ev.check_run.head_sha) {
                return Err("check_run event contains invalid head_sha".to_string());
            }
            let pr = ev.check_run.pull_requests.first();
            if let Some(p) = pr
                && !is_valid_sha(&p.base.sha)
            {
                return Err("check_run event contains invalid base_sha".to_string());
            }
            Ok(Some(CheckTarget {
                installation_id: inst.id,
                owner: ev.repository.owner.login,
                repo: ev.repository.name,
                clone_url: ev.repository.clone_url,
                pr_number: pr.map(|p| p.number),
                base_sha: pr.map(|p| p.base.sha.clone()),
                head_sha: ev.check_run.head_sha,
            }))
        }
        _ => Ok(None),
    }
}
