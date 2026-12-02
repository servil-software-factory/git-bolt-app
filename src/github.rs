//! GitHub App JWT authentication and Check Runs API client.

use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const CHECK_RUN_NAME: &str = "git-bolt";
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct GitHubAppConfig {
    pub app_id: u64,
    pub private_key_pem: Vec<u8>,
    pub api_base: String,
    agent: ureq::Agent,
}

#[derive(Serialize)]
struct JwtClaims {
    iat: u64,
    exp: u64,
    iss: String,
}

#[derive(Deserialize)]
struct InstallTokenResp {
    token: String,
}

#[derive(Deserialize)]
struct CheckRunResp {
    id: u64,
}

#[derive(Deserialize)]
struct CommitPrBase {
    sha: String,
}

#[derive(Deserialize)]
struct CommitPrResp {
    number: u64,
    base: CommitPrBase,
}

impl GitHubAppConfig {
    pub fn new(app_id: u64, private_key_pem: Vec<u8>, api_base: String) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .timeout(HTTP_TIMEOUT)
            .build();
        Self {
            app_id,
            private_key_pem,
            api_base,
            agent,
        }
    }

    fn request(&self, method: &str, path: &str, bearer: &str) -> ureq::Request {
        let url = format!("{}{path}", self.api_base.trim_end_matches('/'));
        self.agent
            .request(method, &url)
            .set("Authorization", &format!("Bearer {bearer}"))
            .set("Accept", "application/vnd.github+json")
            .set("User-Agent", "git-bolt-app/0.1")
            .set("X-GitHub-Api-Version", "2022-11-28")
    }

    fn call_json<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        bearer: &str,
        body: Option<Value>,
        label: &str,
    ) -> Result<T, String> {
        let req = self.request(method, path, bearer);
        let resp = match body {
            Some(v) => req.send_json(v),
            None => req.call(),
        }
        .map_err(|e| format!("{label} failed: {e}"))?;
        resp.into_json()
            .map_err(|e| format!("invalid {label} response: {e}"))
    }

    /// Mint a short-lived RS256 App JWT valid for 9 minutes.
    pub fn mint_jwt(&self) -> Result<String, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| format!("system clock error: {e}"))?
            .as_secs();
        let claims = JwtClaims {
            iat: now.saturating_sub(60),
            exp: now + 540,
            iss: self.app_id.to_string(),
        };
        let key = EncodingKey::from_rsa_pem(&self.private_key_pem)
            .map_err(|e| format!("invalid RSA private key PEM: {e}"))?;
        encode(&Header::new(Algorithm::RS256), &claims, &key)
            .map_err(|e| format!("JWT signing failed: {e}"))
    }

    /// Exchange the App JWT for a repository-scoped installation access token.
    pub fn installation_token(&self, installation_id: u64) -> Result<String, String> {
        let jwt = self.mint_jwt()?;
        let resp: InstallTokenResp = self.call_json(
            "POST",
            &format!("/app/installations/{installation_id}/access_tokens"),
            &jwt,
            None,
            "installation token request",
        )?;
        Ok(resp.token)
    }

    /// Resolve `(pr_number, base_sha)` for a commit when a `check_suite` or `check_run` rerequest
    /// omits `pull_requests` (e.g., fork PRs). Returns `None` if no associated PR exists.
    pub fn resolve_pr_for_commit(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        head_sha: &str,
    ) -> Result<Option<(u64, String)>, String> {
        let prs: Vec<CommitPrResp> = self.call_json(
            "GET",
            &format!("/repos/{owner}/{repo}/commits/{head_sha}/pulls"),
            token,
            None,
            "resolve_pr_for_commit",
        )?;
        Ok(prs.into_iter().next().map(|p| (p.number, p.base.sha)))
    }

    /// Create an `in_progress` Check Run named `git-bolt` on `head_sha`.
    pub fn create_check_run(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        head_sha: &str,
    ) -> Result<u64, String> {
        let payload = json!({
            "name": CHECK_RUN_NAME,
            "head_sha": head_sha,
            "status": "in_progress",
            "output": {
                "title": "Verifying git-bolt BLAKE3 commitments...",
                "summary": "Fetching pull request commits and verifying BLAKE3 commitment chains."
            }
        });
        let resp: CheckRunResp = self.call_json(
            "POST",
            &format!("/repos/{owner}/{repo}/check-runs"),
            token,
            Some(payload),
            "create_check_run",
        )?;
        Ok(resp.id)
    }

    /// Complete a Check Run with `conclusion`, `title`, and Markdown `summary`.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_check_run(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        check_run_id: u64,
        conclusion: &str,
        title: &str,
        summary: &str,
    ) -> Result<(), String> {
        let payload = json!({
            "status": "completed",
            "conclusion": conclusion,
            "output": { "title": title, "summary": summary }
        });
        self.request(
            "PATCH",
            &format!("/repos/{owner}/{repo}/check-runs/{check_run_id}"),
            token,
        )
        .send_json(payload)
        .map_err(|e| format!("complete_check_run failed: {e}"))?;
        Ok(())
    }
}
