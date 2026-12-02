//! HTTP webhook server for `git-bolt-app`.
//!
//! Required environment variables:
//! - `GITHUB_APP_ID`: numeric GitHub App ID
//! - `GITHUB_PRIVATE_KEY_PATH` (or `GITHUB_PRIVATE_KEY_PEM`): RSA private key PEM
//! - `GITHUB_WEBHOOK_SECRET`: webhook secret for `X-Hub-Signature-256`
//!
//! Optional environment variables:
//! - `BIND_ADDR` (default: `0.0.0.0:8080`)
//! - `GITHUB_API_BASE` (default: `https://api.github.com`)
//! - `ENABLE_MERGE_STAMPING` (`1` or `true` to enable opt-in `/bolt-merge` merge-time stamping; default off)

#![forbid(unsafe_code)]

use git_bolt_app::github::{GitHubAppConfig, can_merge_permission, validate_pr_mergeable};
use git_bolt_app::merge::{MergeRequest, execute_github_merge, sanitize_comment_error};
use git_bolt_app::verify::{fetch_pr_into_bare_repo, verify_pr_commits};
use git_bolt_app::webhook::{
    CheckTarget, MergeCommand, WebhookJob, parse_webhook_job, verify_signature,
};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::Read;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Response, Server, StatusCode};

const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
const WORKER_COUNT: usize = 4;
const MAX_QUEUE_LEN: usize = 64;
const DELIVERY_TTL: Duration = Duration::from_secs(600);
const MAX_DELIVERY_CACHE: usize = 10_000;

struct DeliveryCache {
    seen: Mutex<HashMap<String, Instant>>,
}

impl DeliveryCache {
    fn new() -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` if `delivery_id` is new and has been recorded; `false` if duplicate.
    fn record_if_new(&self, delivery_id: &str) -> bool {
        let now = Instant::now();
        let mut map = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_DELIVERY_CACHE {
            map.retain(|_, ts| now.saturating_duration_since(*ts) < DELIVERY_TTL);
            if map.len() >= MAX_DELIVERY_CACHE {
                map.clear();
            }
        }
        if let Some(ts) = map.get(delivery_id)
            && now.saturating_duration_since(*ts) < DELIVERY_TTL
        {
            return false;
        }
        map.insert(delivery_id.to_owned(), now);
        true
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("git-bolt-app: fatal: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let app_id: u64 = env::var("GITHUB_APP_ID")
        .map_err(|_| "GITHUB_APP_ID is required")?
        .parse()
        .map_err(|e| format!("GITHUB_APP_ID must be a u64: {e}"))?;

    let private_key_pem = if let Ok(path) = env::var("GITHUB_PRIVATE_KEY_PATH") {
        fs::read(&path)
            .map_err(|e| format!("failed to read GITHUB_PRIVATE_KEY_PATH ({path}): {e}"))?
    } else if let Ok(pem) = env::var("GITHUB_PRIVATE_KEY_PEM") {
        pem.into_bytes()
    } else {
        return Err("GITHUB_PRIVATE_KEY_PATH or GITHUB_PRIVATE_KEY_PEM is required".into());
    };

    let webhook_secret = env::var("GITHUB_WEBHOOK_SECRET")
        .map_err(|_| "GITHUB_WEBHOOK_SECRET is required")?
        .into_bytes();

    let bind_addr = env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
    let api_base =
        env::var("GITHUB_API_BASE").unwrap_or_else(|_| "https://api.github.com".to_string());
    let merge_stamping_enabled = env::var("ENABLE_MERGE_STAMPING")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"));

    let cfg = Arc::new(GitHubAppConfig::new(app_id, private_key_pem, api_base));
    let (tx, rx) = mpsc::sync_channel::<WebhookJob>(MAX_QUEUE_LEN);
    let rx = Arc::new(Mutex::new(rx));
    let deliveries = DeliveryCache::new();

    for _ in 0..WORKER_COUNT {
        let cfg_w = Arc::clone(&cfg);
        let rx_w = Arc::clone(&rx);
        thread::spawn(move || {
            loop {
                let Ok(job) = rx_w.lock().unwrap_or_else(|e| e.into_inner()).recv() else {
                    break;
                };
                match job {
                    WebhookJob::Check(target) => {
                        if let Err(e) = process_target(&cfg_w, &target) {
                            eprintln!(
                                "git-bolt-app: error processing check {}/{}@{}: {e}",
                                target.owner, target.repo, target.head_sha
                            );
                        }
                    }
                    WebhookJob::MergeCommand(cmd) => {
                        if let Err(e) = process_merge_command(&cfg_w, &cmd) {
                            eprintln!(
                                "git-bolt-app: error processing merge {}/{}#{}: {e}",
                                cmd.owner, cmd.repo, cmd.pr_number
                            );
                        }
                    }
                }
            }
        });
    }

    let server = Server::http(&bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
    eprintln!(
        "git-bolt-app listening on {bind_addr} (app_id={app_id}, workers={WORKER_COUNT}, merge_stamping={merge_stamping_enabled})"
    );

    for mut req in server.incoming_requests() {
        let method = req.method().clone();
        let url = req.url().to_string();

        if method == Method::Get && url == "/healthz" {
            let _ = req.respond(Response::from_string("ok\n").with_status_code(StatusCode(200)));
            continue;
        }

        if method != Method::Post || url != "/webhook" {
            let _ =
                req.respond(Response::from_string("not found\n").with_status_code(StatusCode(404)));
            continue;
        }

        if let Some(len) = req.body_length()
            && len > MAX_BODY_BYTES
        {
            let _ = req.respond(
                Response::from_string("payload too large\n").with_status_code(StatusCode(413)),
            );
            continue;
        }

        let event_name = header_value(req.headers(), "X-GitHub-Event").unwrap_or_default();
        let sig = header_value(req.headers(), "X-Hub-Signature-256").unwrap_or_default();
        let delivery_id = header_value(req.headers(), "X-GitHub-Delivery");

        let mut body = Vec::new();
        if req
            .as_reader()
            .take((MAX_BODY_BYTES + 1) as u64)
            .read_to_end(&mut body)
            .is_err()
        {
            let _ =
                req.respond(Response::from_string("bad body\n").with_status_code(StatusCode(400)));
            continue;
        }
        if body.len() > MAX_BODY_BYTES {
            let _ = req.respond(
                Response::from_string("payload too large\n").with_status_code(StatusCode(413)),
            );
            continue;
        }

        if !verify_signature(&webhook_secret, &body, &sig) {
            let _ = req.respond(
                Response::from_string("invalid signature\n").with_status_code(StatusCode(401)),
            );
            continue;
        }

        if let Some(ref did) = delivery_id
            && !deliveries.record_if_new(did)
        {
            let _ = req.respond(
                Response::from_string("duplicate delivery\n").with_status_code(StatusCode(200)),
            );
            continue;
        }

        match parse_webhook_job(&event_name, &body) {
            Ok(Some(WebhookJob::MergeCommand(_))) if !merge_stamping_enabled => {
                let _ = req.respond(
                    Response::from_string("merge stamping disabled\n")
                        .with_status_code(StatusCode(200)),
                );
            }
            Ok(Some(job)) => {
                if tx.try_send(job).is_ok() {
                    let _ = req.respond(
                        Response::from_string("accepted\n").with_status_code(StatusCode(202)),
                    );
                } else {
                    let _ = req.respond(
                        Response::from_string("queue full\n").with_status_code(StatusCode(503)),
                    );
                }
            }
            Ok(None) => {
                let _ = req
                    .respond(Response::from_string("ignored\n").with_status_code(StatusCode(200)));
            }
            Err(e) => {
                let _ = req.respond(
                    Response::from_string(format!("{e}\n")).with_status_code(StatusCode(400)),
                );
            }
        }
    }

    Ok(())
}

fn header_value(headers: &[Header], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str().to_string())
}

fn process_target(cfg: &GitHubAppConfig, target: &CheckTarget) -> Result<(), String> {
    let token = cfg.installation_token(target.installation_id)?;
    let check_id = cfg.create_check_run(&token, &target.owner, &target.repo, &target.head_sha)?;

    let outcome = (|| -> Result<(String, String, String), String> {
        // Resolve base_sha for check_suite/check_run rerequests (including fork PRs); fail closed if unresolved.
        let (pr_number, base_sha) = match (target.pr_number, target.base_sha.clone()) {
            (pr, Some(base)) => (pr, base),
            (_, None) => match cfg.resolve_pr_for_commit(
                &token,
                &target.owner,
                &target.repo,
                &target.head_sha,
            )? {
                Some((num, base)) => (Some(num), base),
                None => {
                    return Err(
                        "unable to resolve pull request base_sha for rerequest; failing closed to avoid under-verifying commits"
                            .to_string(),
                    );
                }
            },
        };

        let work_dir = tempfile::Builder::new()
            .prefix("git-bolt-app-")
            .tempdir()
            .map_err(|e| format!("create temp dir: {e}"))?;

        fetch_pr_into_bare_repo(
            work_dir.path(),
            &target.clone_url,
            &token,
            pr_number,
            &base_sha,
            &target.head_sha,
        )?;
        let res = verify_pr_commits(work_dir.path(), &base_sha, &target.head_sha)?;
        let (title, summary) = res.to_check_output();
        let conclusion = if res.all_verified() {
            "success"
        } else {
            "failure"
        };
        Ok((conclusion.to_string(), title, summary))
    })();

    let (conclusion, title, summary, err) = match outcome {
        Ok((conclusion, title, summary)) => (conclusion, title, summary, None),
        Err(e) => (
            "failure".to_string(),
            "git-bolt verification error".to_string(),
            format!("Verification failed:\n\n```\n{e}\n```\n"),
            Some(e),
        ),
    };
    let complete_res = cfg.complete_check_run(
        &token,
        &target.owner,
        &target.repo,
        check_id,
        &conclusion,
        &title,
        &summary,
    );
    match err {
        Some(e) => Err(e),
        None => complete_res,
    }
}

fn process_merge_command(cfg: &GitHubAppConfig, cmd: &MergeCommand) -> Result<(), String> {
    let token = cfg.installation_token(cmd.installation_id)?;
    let perm = cfg.get_collaborator_permission(&token, &cmd.owner, &cmd.repo, &cmd.commenter)?;
    if !can_merge_permission(&perm) {
        // Silently refuse unauthorized commenters (no reply comment, avoiding spam amplification).
        return Err(format!(
            "commenter @{} has permission {perm:?}, not authorized to merge",
            cmd.commenter
        ));
    }

    let outcome = (|| -> Result<String, String> {
        let pr = cfg.get_pull_request(&token, &cmd.owner, &cmd.repo, cmd.pr_number)?;
        validate_pr_mergeable(&pr, cmd.expected_head_sha.as_deref())?;

        let work_dir = tempfile::Builder::new()
            .prefix("git-bolt-merge-")
            .tempdir()
            .map_err(|e| format!("create temp dir: {e}"))?;
        let bot_email = format!("{}+git-bolt-app[bot]@users.noreply.github.com", cfg.app_id);
        let req = MergeRequest {
            pr_number: cmd.pr_number,
            base_ref: &pr.base_ref,
            expected_base_sha: &pr.base_sha,
            expected_head_sha: &pr.head_sha,
            title: &pr.title,
            commenter: &cmd.commenter,
            mode: cmd.mode,
            bot_name: "git-bolt-app[bot]",
            bot_email: &bot_email,
        };
        let res = execute_github_merge(work_dir.path(), &cmd.clone_url, &token, &req, || {
            let live = cfg.get_pull_request(&token, &cmd.owner, &cmd.repo, cmd.pr_number)?;
            validate_pr_mergeable(&live, Some(&pr.head_sha))?;
            if live.base_ref != pr.base_ref || live.base_sha != pr.base_sha {
                return Err(format!(
                    "pull request #{} base changed while preparing merge; re-run `/bolt-merge`",
                    cmd.pr_number
                ));
            }
            Ok(())
        })?;
        Ok(res.to_comment_markdown(&pr.base_ref, &cmd.commenter))
    })();

    match outcome {
        Ok(comment) => {
            cfg.post_issue_comment(&token, &cmd.owner, &cmd.repo, cmd.pr_number, &comment)
        }
        Err(e) => {
            let safe = sanitize_comment_error(&e);
            let msg = format!("`/bolt-merge` refused:\n\n```\n{safe}\n```\n");
            let _ = cfg.post_issue_comment(&token, &cmd.owner, &cmd.repo, cmd.pr_number, &msg);
            Err(e)
        }
    }
}
