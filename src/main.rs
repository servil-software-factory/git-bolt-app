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

#![forbid(unsafe_code)]

use git_bolt_app::github::{CheckRunOutput, GitHubAppConfig};
use git_bolt_app::verify::{fetch_pr_into_bare_repo, verify_pr_commits};
use git_bolt_app::webhook::{CheckTarget, parse_event, verify_signature};
use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs;
use std::io::Read;
use std::process::ExitCode;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Response, Server, StatusCode};

const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
const WORKER_COUNT: usize = 4;
const MAX_QUEUE_LEN: usize = 64;
const DELIVERY_TTL: Duration = Duration::from_secs(600);
const MAX_DELIVERY_CACHE: usize = 10_000;

struct WorkQueue {
    inner: Mutex<VecDeque<CheckTarget>>,
    available: Condvar,
}

impl WorkQueue {
    fn new() -> Self {
        Self {
            inner: Mutex::new(VecDeque::new()),
            available: Condvar::new(),
        }
    }

    fn try_push(&self, target: CheckTarget) -> bool {
        let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= MAX_QUEUE_LEN {
            return false;
        }
        q.push_back(target);
        self.available.notify_one();
        true
    }

    fn pop(&self) -> CheckTarget {
        let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(item) = q.pop_front() {
                return item;
            }
            q = self.available.wait(q).unwrap_or_else(|e| e.into_inner());
        }
    }
}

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
        fs::read(&path).map_err(|e| format!("failed to read GITHUB_PRIVATE_KEY_PATH ({path}): {e}"))?
    } else if let Ok(pem) = env::var("GITHUB_PRIVATE_KEY_PEM") {
        pem.into_bytes()
    } else {
        return Err("GITHUB_PRIVATE_KEY_PATH or GITHUB_PRIVATE_KEY_PEM is required".into());
    };

    let webhook_secret = env::var("GITHUB_WEBHOOK_SECRET")
        .map_err(|_| "GITHUB_WEBHOOK_SECRET is required")?
        .into_bytes();

    let bind_addr = env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
    let api_base = env::var("GITHUB_API_BASE").unwrap_or_else(|_| "https://api.github.com".to_string());

    let cfg = Arc::new(GitHubAppConfig {
        app_id,
        private_key_pem,
        api_base,
    });
    let queue = Arc::new(WorkQueue::new());
    let deliveries = DeliveryCache::new();

    for _ in 0..WORKER_COUNT {
        let cfg_w = Arc::clone(&cfg);
        let q_w = Arc::clone(&queue);
        thread::spawn(move || {
            loop {
                let target = q_w.pop();
                if let Err(e) = process_target(&cfg_w, &target) {
                    eprintln!(
                        "git-bolt-app: error processing {}/{}@{}: {e}",
                        target.owner, target.repo, target.head_sha
                    );
                }
            }
        });
    }

    let server = Server::http(&bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
    eprintln!("git-bolt-app listening on {bind_addr} (app_id={app_id}, workers={WORKER_COUNT})");

    for mut req in server.incoming_requests() {
        let method = req.method().clone();
        let url = req.url().to_string();

        if method == Method::Get && url == "/healthz" {
            let _ = req.respond(Response::from_string("ok\n").with_status_code(StatusCode(200)));
            continue;
        }

        if method != Method::Post || url != "/webhook" {
            let _ = req.respond(Response::from_string("not found\n").with_status_code(StatusCode(404)));
            continue;
        }

        if let Some(len) = req.body_length()
            && len > MAX_BODY_BYTES
        {
            let _ = req.respond(Response::from_string("payload too large\n").with_status_code(StatusCode(413)));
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
            let _ = req.respond(Response::from_string("bad body\n").with_status_code(StatusCode(400)));
            continue;
        }
        if body.len() > MAX_BODY_BYTES {
            let _ = req.respond(Response::from_string("payload too large\n").with_status_code(StatusCode(413)));
            continue;
        }

        if !verify_signature(&webhook_secret, &body, &sig) {
            let _ = req.respond(Response::from_string("invalid signature\n").with_status_code(StatusCode(401)));
            continue;
        }

        if let Some(ref did) = delivery_id
            && !deliveries.record_if_new(did)
        {
            let _ = req.respond(Response::from_string("duplicate delivery\n").with_status_code(StatusCode(200)));
            continue;
        }

        match parse_event(&event_name, &body) {
            Ok(Some(target)) => {
                if queue.try_push(target) {
                    let _ = req.respond(Response::from_string("accepted\n").with_status_code(StatusCode(202)));
                } else {
                    let _ = req.respond(Response::from_string("queue full\n").with_status_code(StatusCode(503)));
                }
            }
            Ok(None) => {
                let _ = req.respond(Response::from_string("ignored\n").with_status_code(StatusCode(200)));
            }
            Err(e) => {
                let _ = req.respond(Response::from_string(format!("{e}\n")).with_status_code(StatusCode(400)));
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
            (_, None) => match cfg.resolve_pr_for_commit(&token, &target.owner, &target.repo, &target.head_sha)? {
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
        let conclusion = if res.all_verified() { "success" } else { "failure" };
        Ok((conclusion.to_string(), title, summary))
    })();

    match outcome {
        Ok((conclusion, title, summary)) => {
            cfg.complete_check_run(
                &token,
                &target.owner,
                &target.repo,
                check_id,
                &CheckRunOutput {
                    conclusion: &conclusion,
                    title: &title,
                    summary: &summary,
                },
            )?;
        }
        Err(e) => {
            let summary = format!("Verification failed:\n\n```\n{e}\n```\n");
            let _ = cfg.complete_check_run(
                &token,
                &target.owner,
                &target.repo,
                check_id,
                &CheckRunOutput {
                    conclusion: "failure",
                    title: "git-bolt verification error",
                    summary: &summary,
                },
            );
            return Err(e);
        }
    }

    Ok(())
}
