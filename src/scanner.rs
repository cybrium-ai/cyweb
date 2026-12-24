//! Core scan engine — orchestrates all checks against a target.

use crate::report::JsonlSink;
use crate::signatures::{self, Finding, Severity};
use colored::Colorize;
use reqwest::Client;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

/// Best-effort streaming emit — if a JSONL sink is attached, write the
/// findings as they're discovered. Sink errors are logged to stderr but
/// never abort the scan. Wraps the borrow ceremony so each phase site
/// stays a single readable line.
fn stream_to_sink(sink: &mut Option<JsonlSink>, findings: &[Finding]) {
    if let Some(s) = sink.as_mut() {
        s.emit_findings(findings);
    }
}

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub target: String,
    pub threads: usize,
    pub timeout_secs: u64,
    pub max_paths: usize,
    pub follow_redirects: bool,
    pub user_agent: String,
    pub spider_enabled: bool,
    pub spider_depth: usize,
    pub auth_bearer: Option<String>,
    pub auth_cookie: Option<String>,
    pub auth_basic: Option<String>,
    pub custom_headers: Vec<String>,
    pub proxy: Option<String>,
    pub rate_limit: u32,
    pub tls_check: bool,
    pub rules_file: Option<String>,
    pub openapi_url: Option<String>,
    pub resume: bool,
    pub full_scan: bool,
    pub vhost: Option<String>,
    pub client_cert: Option<String>,
    pub client_key: Option<String>,
    pub tuning: Option<String>,
    pub save_dir: Option<String>,
    pub no_lookup: bool,
    pub platform: String,
    pub evasion_mode: u8,
    pub mutate_mode: u8,
    pub fuzz_enabled: bool,
    pub payloads_dir: Option<String>,
    pub templates_dir: Option<String>,
    /// v0.8 Phase N — opt-in headless-Chromium crawl for JS SPAs.
    pub ajax_spider: bool,
    /// v0.8.6 — Session re-login config. Active only when form-login
    /// flags are also set; otherwise has no effect.
    #[allow(dead_code)] // wired via SessionMonitor in upcoming patch to scanner.rs request paths
    pub session_max_relogins: usize,
    #[allow(dead_code)]
    pub session_expired_pattern: Option<String>,
    #[allow(dead_code)]
    pub session_expired_sentinel: Option<String>,
    /// v0.8.6.1 — HTTP version preference: "auto" (default — let
    /// rustls negotiate via ALPN; h2 over TLS, h1 cleartext), "1"
    /// (force h1), "2" (force h2 — requires plaintext h2c if target
    /// is HTTP, prior-knowledge mode).
    pub http_version: String,
    /// v0.8.6.1 — Maximum rule strength to run. Rules tagged
    /// strength: high are skipped when this is "low" or "medium".
    /// Defaults to "medium".
    pub strength: String,
    /// v0.8.6.1 — Maximum rule threshold (confidence required).
    /// `--threshold low` keeps only rules tagged threshold: low
    /// (highest confidence, lowest false-positive rate). Defaults
    /// to "high" (run everything).
    pub threshold: String,
    /// v0.8.6.1 — Form-login credentials threaded through to the
    /// scanner so it can build a SessionMonitor and re-login
    /// between phases when the target invalidates the session
    /// mid-scan. main.rs sets these from --login-user / --login-pass
    /// when --auth-script wasn't used.
    pub login_user: Option<String>,
    pub login_pass: Option<String>,
    pub login_url_explicit: Option<String>,
    /// v0.10 (#26) — Hard upper bound on total scan runtime in seconds.
    /// When the deadline expires the current phase finishes its in-flight
    /// request, the remaining phases are skipped, and the partial findings
    /// are emitted normally with `ScanResult.incomplete = true`. `None`
    /// means unlimited (legacy behaviour).
    pub max_duration_secs: Option<u64>,
    /// v0.10 (#25) — Comma-separated template tag substrings. Only YAML
    /// templates whose `info.tags` contains at least one substring match
    /// will run during Phase 13. Empty Vec = run all templates (legacy).
    /// Same contract as the old `nuclei -tags xss,sqli,ssti` flag.
    pub templates_include: Vec<String>,
    /// v0.10 (#28) — Convenience for "skip Phase 13". Equivalent to
    /// excluding the `templates` phase from --tuning, but easier for
    /// CI-style fast scans.
    pub skip_templates: bool,
    /// Self-service provisioning — register throwaway account(s) and
    /// drive the authenticated crawl + fuzz under a scanner-minted
    /// session. Ignored when operator credentials / cookies are already
    /// supplied, or when no signup surface is found (falls back to an
    /// unauthenticated scan).
    pub auto_register: bool,
    /// Number of throwaway accounts to register (>=2 enables IDOR).
    pub register_accounts: usize,
    /// Explicit registration endpoint, overriding auto-detection.
    pub register_url: Option<String>,
    /// Cross-account IDOR / BOLA probe. Requires >=2 provisioned
    /// authenticated accounts.
    pub idor_probe: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ScanResult {
    pub target: String,
    pub started_at: String,
    pub completed_at: String,
    pub duration_ms: u64,
    pub findings: Vec<Finding>,
    pub summary: ScanSummary,
    pub server_info: ServerInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_info: Option<TlsInfo>,
    /// v0.8 Phase E — every URL the spider observed, including
    /// out-of-scope ones (which we recorded but didn't fetch). The
    /// GUI's Spider tab renders this list directly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spider_nodes: Vec<crate::crawler::CrawledNode>,
    /// v0.8 Phase G — timestamped log of every active-scan request
    /// (i.e. requests sent from the fuzz phase). Standard active-scan
    /// transaction log: ID, method, URL, status, RTT, response size.
    /// Empty when --fuzz wasn't enabled.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http_events: Vec<HttpEvent>,
    /// v0.8 Phase J — chronological log of every phase-progress
    /// line printed during the scan. Lets the GUI's Output tab show
    /// the same content the operator saw on stderr, but searchable
    /// and timestamped after the scan. Each entry is one line.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub log_lines: Vec<LogLine>,
    /// v0.8 Phase O — per-rule rollup of the active scan.
    /// One row per fuzz payload set / signature rule. Lets the
    /// operator see which rule was slow, which raised alerts, which
    /// produced no traffic.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_stats: Vec<RuleStat>,
    /// v0.10 (#26) — True when the scan terminated via `--max-duration`
    /// rather than completing all configured phases. Findings emitted up
    /// to the deadline are still in `findings`; downstream callers
    /// (e.g. the Cybrium Adversary Engine) use this flag to distinguish
    /// "scan ran clean to completion" from "scan was cut short — partial
    /// signal only".
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub incomplete: bool,
    /// v0.10 (#26) — Last phase name that was running (or about to run)
    /// when the deadline expired. None on a complete scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_phase: Option<String>,
    /// Per-check scan coverage — one row per individual check (template or
    /// active-scan rule) that ACTUALLY executed against this target, with the
    /// per-check outcome. This is the auditable "what ran" record the Cybrium
    /// platform folds into its ScanCoverage spine so remediation closure can
    /// prove a specific check re-ran and found nothing, rather than inferring
    /// a fix from the absence of a new finding. A check only appears here when
    /// it genuinely ran (`ran_clean`/`ran_found`) or was explicitly skipped
    /// (`skipped`) or errored before reaching the target (`errored`) — never
    /// inferred from absence. Empty on binaries predating this field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub check_coverage: Vec<CheckCoverage>,
}

/// One per-check coverage row. `check_id` is the stable check identifier
/// (template id or active-scan rule id); the platform matches it against a
/// finding's `rule_id` to prove the finding's own check re-ran.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CheckCoverage {
    pub check_id: String,
    /// "ran_clean" — the check executed and matched nothing.
    /// "ran_found" — the check executed and fired at least one finding.
    /// "skipped"   — the check was deliberately not run.
    /// "errored"   — the check could not reach the target (no proof of coverage).
    pub outcome: String,
    pub findings: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RuleStat {
    pub rule_id: String,
    pub strength: String,   // "Low" / "Medium" / "High" / "Insane"
    pub requests: usize,
    pub findings: usize,
    pub elapsed_ms: u64,
    pub status: String,     // "ok" / "skipped" / "error"
}


#[derive(Debug, Clone, serde::Serialize)]
pub struct LogLine {
    pub at: String,    // RFC3339 timestamp
    pub level: String, // "info" / "warn" / "error" / "phase"
    pub message: String,
}

/// One row of the "Active Scan / Sent Messages" log.
#[derive(Debug, Clone, serde::Serialize)]
pub struct HttpEvent {
    pub id: u32,
    /// RFC3339 timestamp of when the request was sent.
    pub sent_at: String,
    pub method: String,
    pub url: String,
    pub status: u16,
    pub reason: String,
    pub rtt_ms: u64,
    pub resp_size: usize,
    /// What this request was probing (e.g. "fuzz:xss-script-01",
    /// "spider", "header-check"). Free-form, surfaced in the GUI as
    /// a small badge so the operator can tell which phase generated
    /// the traffic.
    pub source: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ScanSummary {
    pub total: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub paths_checked: usize,
    pub requests_made: usize,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ServerInfo {
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub technologies: Vec<String>,
    pub status_code: u16,
    pub redirect_url: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TlsInfo {
    pub subject: String,
    pub issuer: String,
    pub valid_from: String,
    pub valid_to: String,
    pub days_remaining: i64,
    pub san: Vec<String>,
    pub protocol: String,
}

/// Rate limiter — wraps a semaphore with a timed release.
pub struct RateLimiter {
    semaphore: Arc<Semaphore>,
    _interval_ms: u64,
}

impl RateLimiter {
    pub fn new(rps: u32) -> Option<Self> {
        if rps == 0 {
            return None;
        }
        let interval_ms = 1000 / rps as u64;
        Some(Self {
            semaphore: Arc::new(Semaphore::new(rps as usize)),
            _interval_ms: interval_ms,
        })
    }

    pub async fn acquire(&self) {
        let permit = self.semaphore.clone().acquire_owned().await.unwrap();
        let interval = self._interval_ms;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(interval)).await;
            drop(permit);
        });
    }
}

/// v0.8.6.1 — Test-only helper to confirm a built client honours
/// the requested HTTP version. Used by smoke tests.
#[cfg(test)]
pub fn build_test_client(http_version: &str) -> Client {
    let mut b = Client::builder()
        .timeout(Duration::from_secs(5))
        .danger_accept_invalid_certs(true);
    b = match http_version {
        "1" | "1.1" | "http1" => b.http1_only(),
        "2" | "h2" | "http2"  => b.http2_prior_knowledge(),
        _                     => b,
    };
    b.build().unwrap()
}

pub async fn run_scan(config: ScanConfig) -> ScanResult {
    let (result, _sink) = run_scan_with_sink(config, None).await;
    result
}

/// Like `run_scan`, but emits each finding to `sink` as it's discovered.
/// The same de-duplicated set is returned in `ScanResult.findings`; the
/// sink is returned so the caller can invoke `sink.finalize(&result)` to
/// write the trailing `scan_complete` row. Splitting finalize out lets
/// callers attach extra fields to the summary before flushing without
/// needing to reopen the underlying file.
pub async fn run_scan_with_sink(
    mut config: ScanConfig,
    mut sink: Option<crate::report::JsonlSink>,
) -> (ScanResult, Option<crate::report::JsonlSink>) {
    let start = Instant::now();
    let started_at = chrono::Utc::now().to_rfc3339();

    // ── Account auto-provisioning ────────────────────────────────────
    // Runs before the scan client is built so a scanner-minted session
    // cookie / token can drive the authenticated crawl + fuzz phases
    // through the existing auth plumbing (we inject into
    // config.auth_cookie / auth_bearer below). Only fires when enabled
    // AND the operator supplied no credentials of their own — we never
    // override an operator session. Falls back silently to an
    // unauthenticated scan when no signup surface exists.
    let mut provisioned_accounts: Vec<crate::account_provision::ProvisionedAccount> = Vec::new();
    let mut provision_findings: Vec<Finding> = Vec::new();
    if config.auto_register
        && config.auth_cookie.is_none()
        && config.auth_bearer.is_none()
        && config.auth_basic.is_none()
        && config.login_user.is_none()
    {
        eprintln!("{}", "Phase 0: Account provisioning (self-service signup)...".cyan());
        let prov_target = normalize_url(&config.target);
        let prov_client = Client::builder()
            .timeout(Duration::from_secs(config.timeout_secs))
            .user_agent(&config.user_agent)
            .cookie_store(true)
            .danger_accept_invalid_certs(true)
            .build();
        match prov_client {
            Ok(c) => {
                let outcome = crate::account_provision::auto_provision(
                    &c,
                    &prov_target,
                    config.register_accounts,
                    config.register_url.as_deref(),
                    &[],
                )
                .await;
                let authed = outcome.accounts.iter().filter(|a| a.authenticated).count();
                eprintln!(
                    "  {} account(s) provisioned ({} with a usable session)",
                    outcome.accounts.len(),
                    authed,
                );
                // Drive authenticated scanning with the first usable account.
                if let Some(first) = outcome.accounts.iter().find(|a| a.authenticated) {
                    if !first.cookies.is_empty() {
                        config.auth_cookie = Some(first.cookies.clone());
                    } else if let Some(tok) = &first.bearer {
                        config.auth_bearer = Some(tok.clone());
                    }
                }
                provision_findings = outcome.findings;
                provisioned_accounts = outcome.accounts;
            }
            Err(e) => {
                eprintln!("  {} provisioning client build failed: {e}", "warn:".yellow());
            }
        }
    }

    // Build HTTP client with auth + proxy
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(config.timeout_secs))
        .connect_timeout(Duration::from_secs(config.timeout_secs))
        .redirect(if config.follow_redirects {
            reqwest::redirect::Policy::limited(10)
        } else {
            reqwest::redirect::Policy::none()
        })
        .user_agent(&config.user_agent)
        .danger_accept_invalid_certs(true)
        .cookie_store(true)
        .pool_max_idle_per_host(config.threads);

    // v0.8.6.1 — HTTP version control. Default "auto" lets reqwest
    // negotiate via ALPN (h2 over TLS, h1 cleartext) — this matches
    // the previous behaviour. "1" forces HTTP/1.1 (useful for
    // targets where the operator suspects h2 framing bugs are
    // hiding bugs cyweb would otherwise catch). "2" enables
    // prior-knowledge HTTP/2 (h2c over plaintext, h2 over TLS).
    builder = match config.http_version.as_str() {
        "1" | "1.1" | "http1" => builder.http1_only(),
        "2" | "h2" | "http2"  => builder.http2_prior_knowledge(),
        _                     => builder, // "auto" / anything else
    };

    // Proxy
    if let Some(ref proxy_url) = config.proxy {
        if let Ok(proxy) = reqwest::Proxy::all(proxy_url) {
            builder = builder.proxy(proxy);
            eprintln!("  {} {}", "Proxy:".dimmed(), proxy_url.yellow());
        }
    }

    // Client certificate auth
    if let (Some(ref cert_path), Some(ref key_path)) = (&config.client_cert, &config.client_key) {
        if let (Ok(cert_pem), Ok(key_pem)) = (std::fs::read(cert_path), std::fs::read(key_path)) {
            let mut combined = cert_pem;
            combined.extend_from_slice(b"\n");
            combined.extend_from_slice(&key_pem);
            if let Ok(identity) = reqwest::Identity::from_pem(&combined) {
                builder = builder.identity(identity);
                eprintln!("  {} client cert", "Auth:".dimmed());
            }
        }
    }

    // DNS override (no-lookup mode)
    if config.no_lookup {
        builder = builder.no_proxy();
    }

    let client = builder.build().expect("Failed to build HTTP client");

    // Build default headers with auth
    let mut default_headers = reqwest::header::HeaderMap::new();
    if let Some(ref token) = config.auth_bearer {
        default_headers.insert(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        eprintln!("  {} Bearer token", "Auth:".dimmed());
    }
    if let Some(ref cookie) = config.auth_cookie {
        default_headers.insert(
            reqwest::header::COOKIE,
            cookie.parse().unwrap(),
        );
        eprintln!("  {} Cookie", "Auth:".dimmed());
    }
    if let Some(ref basic) = config.auth_basic {
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(basic);
        default_headers.insert(
            reqwest::header::AUTHORIZATION,
            format!("Basic {encoded}").parse().unwrap(),
        );
        eprintln!("  {} Basic", "Auth:".dimmed());
    }
    // Virtual host
    if let Some(ref vhost) = config.vhost {
        if let Ok(v) = reqwest::header::HeaderValue::from_str(vhost) {
            default_headers.insert(reqwest::header::HOST, v);
            eprintln!("  {} {}", "VHost:".dimmed(), vhost);
        }
    }

    for hdr in &config.custom_headers {
        if let Some((name, value)) = hdr.split_once(':') {
            if let (Ok(n), Ok(v)) = (
                reqwest::header::HeaderName::from_bytes(name.trim().as_bytes()),
                reqwest::header::HeaderValue::from_str(value.trim()),
            ) {
                default_headers.insert(n, v);
            }
        }
    }

    // Build an authed client if we have headers
    let client = if default_headers.is_empty() {
        client
    } else {
        let mut authed_builder = Client::builder()
            .timeout(Duration::from_secs(config.timeout_secs))
            .connect_timeout(Duration::from_secs(config.timeout_secs))
            .redirect(if config.follow_redirects {
                reqwest::redirect::Policy::limited(10)
            } else {
                reqwest::redirect::Policy::none()
            })
            .user_agent(&config.user_agent)
            .danger_accept_invalid_certs(true)
            .cookie_store(true)
            .pool_max_idle_per_host(config.threads)
            .default_headers(default_headers);
        authed_builder = match config.http_version.as_str() {
            "1" | "1.1" | "http1" => authed_builder.http1_only(),
            "2" | "h2" | "http2"  => authed_builder.http2_prior_knowledge(),
            _                     => authed_builder,
        };
        authed_builder
            .build()
            .expect("Failed to build authenticated HTTP client")
    };

    // Rate limiter
    let rate_limiter = RateLimiter::new(config.rate_limit);
    if config.rate_limit > 0 {
        eprintln!("  {} {}/s", "Rate limit:".dimmed(), config.rate_limit);
    }

    // Normalize target URL
    let target = normalize_url(&config.target);
    let mut all_findings: Vec<Finding> = Vec::new();
    // Fold in any findings from the account-provisioning phase (open
    // registration, session-without-verification) discovered above.
    if !provision_findings.is_empty() {
        stream_to_sink(&mut sink, &provision_findings);
        all_findings.extend(std::mem::take(&mut provision_findings));
    }
    // Per-check coverage — one row per individual check that actually ran
    // (template or active-scan rule). Populated by the template phase and
    // the active-scan rollup below; emitted as `check_coverage` for the
    // platform's remediation-closure spine.
    let mut check_coverage: Vec<CheckCoverage> = Vec::new();
    // v0.8 Phase J — capture phase-summary lines for the GUI Output
    // tab. Each phase pushes one entry summarising what it found.
    let mut log_lines: Vec<LogLine> = Vec::new();
    let log = |out: &mut Vec<LogLine>, level: &str, msg: String| {
        out.push(LogLine {
            at: chrono::Utc::now().to_rfc3339(),
            level: level.to_string(),
            message: msg,
        });
    };
    log(&mut log_lines, "info", format!("Scan started against {}", config.target));
    let mut requests_made: usize = 0;

    // v0.8.6.1 — SessionMonitor for mid-scan re-login. Active only
    // when --login-user / --login-pass are set AND form login
    // succeeded (verified by checking config.auth_cookie). Module
    // owns its findings vec; we drain them at end-of-scan.
    let session_monitor: Option<crate::session::SessionMonitor> = match (
        &config.login_user, &config.login_pass,
    ) {
        (Some(u), Some(p)) if config.auth_cookie.is_some() => {
            let extra_sentinels = config.session_expired_sentinel
                .as_deref()
                .map(|s| s.split(',').map(|t| t.trim().to_string()).collect())
                .unwrap_or_default();
            let cfg = crate::session::config_from_cli(
                &config.target,
                u,
                p,
                config.login_url_explicit.as_deref(),
                config.session_max_relogins,
                config.session_expired_pattern.as_deref(),
                extra_sentinels,
            );
            // Reuse the config.auth_cookie we already have as the
            // initial LoginResult — we've already authenticated via
            // main.rs before scanner.rs ran.
            let initial = crate::form_login::LoginResult {
                success: true,
                cookies: config.auth_cookie.clone().unwrap_or_default(),
                redirect_url: None,
                error: None,
            };
            Some(crate::session::SessionMonitor::new(client.clone(), cfg, initial))
        }
        _ => None,
    };
    if session_monitor.is_some() {
        eprintln!(
            "  {} re-login monitor active (max {} retries)",
            "session:".dimmed(),
            config.session_max_relogins,
        );
    }
    // Helper: heartbeat between phases. No-ops when no monitor is
    // configured. Cap at one heartbeat per call site so back-to-back
    // phase boundaries don't double-probe.
    async fn session_heartbeat(m: Option<&crate::session::SessionMonitor>) {
        if let Some(mon) = m {
            mon.heartbeat().await;
        }
    }

    // ── Target info block ────────────────────────────────────────────
    let parsed = url::Url::parse(&target).ok();
    let hostname = parsed.as_ref().and_then(|u| u.host_str()).unwrap_or("unknown");
    let port = parsed.as_ref().and_then(|u| u.port_or_known_default()).unwrap_or(443);
    let is_ssl = target.starts_with("https");

    // Resolve IPs
    let target_ips: Vec<String> = {
        use std::net::ToSocketAddrs;
        format!("{}:{}", hostname, port)
            .to_socket_addrs()
            .map(|addrs| addrs.map(|a| a.ip().to_string()).collect())
            .unwrap_or_else(|_| vec!["unresolved".into()])
    };

    eprintln!("{}", "───────────────────────────────────────────────────".dimmed());
    if target_ips.len() == 1 {
        eprintln!("  {} {}", "Target IP:".white().bold(), target_ips[0]);
    } else {
        eprintln!("  {} {} ({})", "Target IPs:".white().bold(), target_ips[0], target_ips.len());
        for ip in &target_ips[1..] {
            eprintln!("              {}", ip);
        }
    }
    eprintln!("  {} {}", "Hostname:".white().bold(), hostname);
    eprintln!("  {} {}", "Port:".white().bold(), port);
    if is_ssl {
        eprintln!("  {} {}", "SSL:".white().bold(), "yes".green());
    }
    if config.proxy.is_some() {
        eprintln!("  {} {}", "Proxy:".white().bold(), config.proxy.as_deref().unwrap_or(""));
    }
    eprintln!("  {} {}", "Start Time:".white().bold(), chrono::Local::now().format("%Y-%m-%d %H:%M:%S (%Z)"));
    eprintln!("{}", "───────────────────────────────────────────────────".dimmed());
    eprintln!();

    // v0.8.6 — Two-axis tuning. Phase filter gates which scan stages
    // run (legacy behaviour preserved); class filter applies to
    // findings before they enter all_findings. See src/tuning.rs.
    let tuning_sel = crate::tuning::TuningSelection::parse(config.tuning.as_deref());
    if !tuning_sel.unknown.is_empty() {
        eprintln!(
            "  {} unknown tuning slots ignored: {} (run `cyweb --tuning-list` to see all)",
            "warn:".yellow().bold(),
            tuning_sel.unknown.join(", "),
        );
    }
    // v0.10 (#26) — Deadline tracking. Phases gate on BOTH tuning and the
    // max-duration check. When the deadline expires the first phase to
    // notice records its name as `stopped_phase` and every subsequent phase
    // short-circuits to keep the partial result coherent.
    let deadline_state = DeadlineState::new(start, config.max_duration_secs);
    if let Some(d) = config.max_duration_secs {
        eprintln!("  {} {}s", "Max duration:".dimmed(), d);
    }
    // v0.10 (#28) — --skip-templates is a CLI convenience that excludes
    // the Phase 13 template engine from the tuning selection without the
    // operator having to enumerate every OTHER phase explicitly.
    let skip_templates = config.skip_templates;
    let run_phase = |phase: &str| -> bool {
        if !deadline_state.check(phase) {
            return false;
        }
        if skip_templates && phase == "templates" {
            return false;
        }
        tuning_sel.run_phase(phase)
    };

    // Create save directory if needed
    if let Some(ref dir) = config.save_dir {
        std::fs::create_dir_all(dir).ok();
    }

    // Phase 1: Initial probe
    eprintln!("{}", "Phase 1: Server fingerprinting...".cyan());
    let server_info = probe_server(&client, &target).await;
    if let Some(ref s) = server_info.server {
        eprintln!("  Server: {}", s.yellow());
    }
    if let Some(ref p) = server_info.powered_by {
        eprintln!("  Powered-By: {}", p.yellow());
    }
    if !server_info.technologies.is_empty() {
        eprintln!("  Stack: {}", server_info.technologies.join(", ").dimmed());
    }
    requests_made += 1;

    // Capture the soft-404 / catch-all fingerprint ONCE per host (one or two
    // cheap requests). SPAs and catch-all routes return a 200 `index.html` for
    // every unmatched path, so a bare 200 on a probed path proves nothing. Both
    // path discovery (Phase 4) and the signature rule engine (Phase 6) compare
    // candidate responses against this fingerprint before raising a finding.
    let soft_404 = signatures::soft404::SoftError::probe(&client, &target).await;
    requests_made += 2;

    // Phase 2: Security header analysis
    if run_phase("headers") {
        eprintln!("{}", "Phase 2: Security header analysis...".cyan());
        let header_findings = signatures::headers::check_headers(&client, &target).await;
        eprintln!("  {} issues found", header_findings.len());
        requests_made += 1;
        stream_to_sink(&mut sink, &header_findings);
        all_findings.extend(header_findings);
    }

    // Phase 3: HTTP method testing
    if run_phase("methods") {
        eprintln!("{}", "Phase 3: HTTP method testing...".cyan());
        let method_findings = signatures::methods::check_methods(&client, &target).await;
        eprintln!("  {} issues found", method_findings.len());
        requests_made += method_findings.len().max(1);
        stream_to_sink(&mut sink, &method_findings);
        all_findings.extend(method_findings);
    }

    // Phase 4: Path discovery
    let mut paths_checked = 0;
    if run_phase("paths") {
        eprintln!(
            "{}",
            format!("Phase 4: Path discovery ({} paths)...", config.max_paths).cyan()
        );
        let (path_findings, pc) =
            signatures::paths::check_paths(&client, &target, config.threads, config.max_paths, &soft_404).await;
        paths_checked = pc;
        eprintln!(
            "  {} paths checked, {} findings",
            paths_checked,
            path_findings.len()
        );
        requests_made += paths_checked;
        // Save positive responses
        if let Some(ref dir) = config.save_dir {
            for f in &path_findings {
                let fname = f.id.replace('/', "_").replace(':', "_");
                let path = std::path::Path::new(dir).join(format!("{fname}.txt"));
                std::fs::write(&path, format!("{}\n{}\n\n{}", f.url, f.evidence, f.description)).ok();
            }
        }
        stream_to_sink(&mut sink, &path_findings);
        all_findings.extend(path_findings);
    }

    // v0.8.6.1 — Heartbeat after path discovery (the longest phase
    // for most scans). If the session died during the path phase,
    // server / rules / templates would all run unauthenticated.
    session_heartbeat(session_monitor.as_ref()).await;

    // Phase 5: Server-specific checks
    if run_phase("server") {
        eprintln!("{}", "Phase 5: Server-specific checks...".cyan());
        let server_findings = signatures::server::check_server(&client, &target, &server_info).await;
        eprintln!("  {} issues found", server_findings.len());
        requests_made += server_findings.len().max(1);
        stream_to_sink(&mut sink, &server_findings);
        all_findings.extend(server_findings);
    }

    // Phase 6: YAML signature rules
    let all_loaded_rules = if config.full_scan {
        signatures::rules::load_rules(config.rules_file.as_deref(), true)
    } else {
        signatures::rules::load_rules(config.rules_file.as_deref(), false)
    };
    // v0.8.6.1 — Apply per-rule policy filter. Rules tagged with
    // strength/threshold above the configured policy are dropped
    // before they ever run. Rules without explicit tags default to
    // medium/medium so legacy behaviour is preserved when the
    // operator doesn't pass --strength / --threshold.
    let rule_refs = signatures::rules::filter_by_policy(
        &all_loaded_rules, &config.strength, &config.threshold,
    );
    let dropped_by_policy = all_loaded_rules.len() - rule_refs.len();
    let rules: Vec<_> = rule_refs.into_iter().cloned().collect();
    if dropped_by_policy > 0 {
        eprintln!(
            "  {} {} rules dropped by policy (strength<={}, threshold<={})",
            "policy:".dimmed(),
            dropped_by_policy,
            config.strength, config.threshold,
        );
    }
    eprintln!(
        "{}",
        format!("Phase 6: Signature rules ({} rules{})...", rules.len(), if config.full_scan { " — full" } else { "" }).cyan()
    );
    // Reuse the soft-404 fingerprint's body hash as the fuzz/mutate baseline —
    // it is exactly the hash of a nonexistent path's body, so no extra request.
    let baseline_hash = soft_404.baseline_hash();
    let rule_findings =
        signatures::rules::check_rules(&client, &target, &rules, config.threads, &soft_404).await;
    eprintln!("  {} findings from {} rules", rule_findings.len(), rules.len());
    requests_made += rules.len();
    stream_to_sink(&mut sink, &rule_findings);
    all_findings.extend(rule_findings);

    // Phase 7: TLS analysis
    let mut tls_info = None;
    if config.tls_check && target.starts_with("https") {
        eprintln!("{}", "Phase 7: TLS certificate analysis...".cyan());
        let (tls, tls_findings) = check_tls(&target).await;
        if let Some(ref t) = tls {
            eprintln!("  Issuer: {}", t.issuer.dimmed());
            eprintln!("  Expires: {} ({} days)", t.valid_to.dimmed(), t.days_remaining);
        }
        eprintln!("  {} issues found", tls_findings.len());
        stream_to_sink(&mut sink, &tls_findings);
        all_findings.extend(tls_findings);
        tls_info = tls;
        requests_made += 1;
    }

    // Phase 8: Spider/Crawler (if enabled). Returns the rich
    // CrawlOutcome (nodes + findings + flat URL list) so the GUI's
    // Spider tab and the per-phase scanners both have what they need.
    let mut crawled_urls: Vec<String> = Vec::new();
    let mut crawl_nodes: Vec<crate::crawler::CrawledNode> = Vec::new();
    if config.spider_enabled {
        eprintln!(
            "{}",
            format!("Phase 8: Spider (depth={})...", config.spider_depth).cyan()
        );
        let outcome = crate::crawler::crawl_with_nodes(
            &client, &target, config.spider_depth, config.threads,
        )
        .await;
        let in_scope_count = outcome.nodes.iter().filter(|n| n.in_scope).count();
        let out_count = outcome.nodes.len() - in_scope_count;
        let summary_msg = format!(
            "Phase 8 (Spider): {} pages crawled, {} nodes ({} in-scope, {} out-of-scope), {} findings",
            outcome.requests_made,
            outcome.nodes.len(),
            in_scope_count,
            out_count,
            outcome.findings.len(),
        );
        eprintln!("  {}", &summary_msg[19..]);
        log(&mut log_lines, "phase", summary_msg);
        requests_made += outcome.requests_made;
        stream_to_sink(&mut sink, &outcome.findings);
        all_findings.extend(outcome.findings);
        crawled_urls = outcome.crawled_urls;
        crawl_nodes  = outcome.nodes;
    }

    // Phase 8.4 — AJAX headless-Chromium spider (v0.8 Phase N). Opt-in
    // via --ajax-spider. Drives Chrome via CDP, navigates the target,
    // extracts links from the rendered DOM, and folds new URLs into
    // both crawled_urls (for downstream phases) and crawl_nodes (for
    // the GUI's spider tab).
    if config.ajax_spider && config.spider_enabled && run_phase("ajax-spider") {
        eprintln!("{}", "Phase 8.4: AJAX (headless Chrome) spider...".cyan());
        let max_pages = config.max_paths.min(50);
        let ajax_nodes = crate::ajax_spider::ajax_crawl(&target, max_pages).await;
        let new_urls: Vec<String> = ajax_nodes
            .iter()
            .filter(|n| n.in_scope)
            .map(|n| n.url.clone())
            .filter(|u| !crawled_urls.contains(u))
            .collect();
        eprintln!(
            "  AJAX spider found {} additional links ({} new in-scope URLs)",
            ajax_nodes.len(), new_urls.len()
        );
        log(&mut log_lines, "phase",
            format!("Phase 8.4 (AJAX spider): {} additional links, {} new in-scope URLs",
                    ajax_nodes.len(), new_urls.len()));
        crawled_urls.extend(new_urls);
        crawl_nodes.extend(ajax_nodes);
    }

    // Phase 8.5: Passive HTML analysis (CSRF tokens + SRI). Re-uses
    // the spider's URL list — no extra discovery, but does refetch
    // each HTML body to inspect form/script/link tags. Fast on small
    // sites, capped at 200 URLs.
    if run_phase("passive") {
        eprintln!("{}", "Phase 8.5: Passive HTML analysis...".cyan());
        let passive_findings =
            signatures::passive_html::check_passive(&client, &target, &crawled_urls).await;
        eprintln!("  {} findings", passive_findings.len());
        log(&mut log_lines, "phase",
            format!("Phase 8.5 (Passive HTML): {} findings", passive_findings.len()));
        requests_made += passive_findings.len().max(1);
        stream_to_sink(&mut sink, &passive_findings);
        all_findings.extend(passive_findings);
    }

    // Phase 8.6: Mixed-content / HTTPS↔HTTP availability. Probes the
    // root + sample of crawled paths over plain HTTP — flags any
    // 200 OK that means HTTPS isn't enforced.
    if run_phase("mixed-content") {
        eprintln!("{}", "Phase 8.6: Mixed-content probe...".cyan());
        let mixed_findings =
            signatures::mixed_content::check_mixed_content(&client, &target, &crawled_urls)
                .await;
        eprintln!("  {} findings", mixed_findings.len());
        requests_made += mixed_findings.len().max(1);
        stream_to_sink(&mut sink, &mixed_findings);
        all_findings.extend(mixed_findings);
    }

    // Phase 8.7: Vulnerable JS library scan (retire.js DB matching).
    // Walks every crawled HTML page, extracts <script src=> URLs, and
    // matches each against bundled retire.js patterns. Emits one
    // finding per (library, version, advisory) tuple.
    if run_phase("retirejs") {
        eprintln!("{}", "Phase 8.7: Vulnerable JS library scan...".cyan());
        let retire_findings =
            signatures::retirejs::check_retirejs(&client, &target, &crawled_urls).await;
        eprintln!("  {} findings", retire_findings.len());
        log(&mut log_lines, "phase",
            format!("Phase 8.7 (Vulnerable JS Library): {} findings", retire_findings.len()));
        requests_made += retire_findings.len().max(1);
        stream_to_sink(&mut sink, &retire_findings);
        all_findings.extend(retire_findings);
    }

    // Phase 8.5: Passive HTML analysis (CSRF tokens + SRI). Re-uses
    // the spider's URL list — no extra discovery, but does refetch
    // each HTML body to inspect form/script/link tags. Fast on small
    // sites, capped at 200 URLs.
    if run_phase("passive") {
        eprintln!("{}", "Phase 8.5: Passive HTML analysis...".cyan());
        let passive_findings =
            signatures::passive_html::check_passive(&client, &target, &crawled_urls).await;
        eprintln!("  {} findings", passive_findings.len());
        requests_made += passive_findings.len().max(1);
        stream_to_sink(&mut sink, &passive_findings);
        all_findings.extend(passive_findings);
    }

    // Phase 8.6: Mixed-content / HTTPS↔HTTP availability. Probes the
    // root + sample of crawled paths over plain HTTP — flags any
    // 200 OK that means HTTPS isn't enforced.
    if run_phase("mixed-content") {
        eprintln!("{}", "Phase 8.6: Mixed-content probe...".cyan());
        let mixed_findings =
            signatures::mixed_content::check_mixed_content(&client, &target, &crawled_urls)
                .await;
        eprintln!("  {} findings", mixed_findings.len());
        requests_made += mixed_findings.len().max(1);
        stream_to_sink(&mut sink, &mixed_findings);
        all_findings.extend(mixed_findings);
    }

    // Phase 8.8: Cross-account IDOR / BOLA probe. Runs when
    // --idor-probe is set and at least two throwaway accounts were
    // provisioned above. As account A it harvests resource references
    // from the authenticated surface (plus id-bearing crawled URLs);
    // as account B it re-requests them (GET only) and flags any case
    // where B gets A's data. Explicit opt-in flag, so gated on the flag
    // itself + the deadline (not the tuning phase set).
    if config.idor_probe
        && provisioned_accounts.iter().filter(|a| a.authenticated).count() >= 2
        && deadline_state.check("idor")
    {
        eprintln!("{}", "Phase 8.8: Cross-account IDOR probe...".cyan());
        let idor_findings = crate::account_provision::idor_probe(
            config.timeout_secs,
            config.rate_limit,
            &provisioned_accounts,
            &target,
            &crawled_urls,
            25,
        )
        .await;
        eprintln!("  {} access-control findings", idor_findings.len());
        log(&mut log_lines, "phase",
            format!("Phase 8.8 (IDOR): {} findings", idor_findings.len()));
        stream_to_sink(&mut sink, &idor_findings);
        all_findings.extend(idor_findings);
    } else if config.idor_probe {
        eprintln!(
            "  {} IDOR probe skipped — needs >=2 provisioned accounts with a session",
            "note:".dimmed(),
        );
    }

    // Phase 9: CVE matching
    eprintln!("{}", "Phase 9: CVE matching...".cyan());
    let cve_findings = signatures::cves::match_cves(&server_info);
    if !cve_findings.is_empty() {
        eprintln!("  {} known CVEs matched!", cve_findings.len().to_string().red().bold());
    } else {
        eprintln!("  No version-specific CVEs matched");
    }
    stream_to_sink(&mut sink, &cve_findings);
    all_findings.extend(cve_findings);

    // Phase 10: Mutate/bruteforce
    if config.mutate_mode > 0 && run_phase("mutate") {
        eprintln!(
            "{}",
            format!("Phase 10: Mutate — {} ...", crate::mutate::describe(config.mutate_mode)).cyan()
        );
        let mutate_findings = crate::mutate::run_mutate(
            &client, &target, config.mutate_mode, config.threads, baseline_hash,
        ).await;
        eprintln!("  {} findings", mutate_findings.len());
        requests_made += mutate_findings.len().max(1);
        stream_to_sink(&mut sink, &mutate_findings);
        all_findings.extend(mutate_findings);
    }

    // Evasion info (applied at request level, not a separate phase)
    if config.evasion_mode > 0 {
        eprintln!(
            "  {} Evasion mode {}: {}",
            "Note:".dimmed(),
            config.evasion_mode,
            crate::evasion::describe(config.evasion_mode),
        );
    }

    // Phase 11: OpenAPI/Swagger scanning
    if let Some(ref spec_url) = config.openapi_url {
        eprintln!("{}", format!("Phase 10: OpenAPI spec scanning ({spec_url})...").cyan());
        let api_findings = crate::openapi::scan_openapi(&client, spec_url, &target).await;
        eprintln!("  {} findings from API spec", api_findings.len());
        stream_to_sink(&mut sink, &api_findings);
        all_findings.extend(api_findings);
        requests_made += 10;
    } else {
        // Auto-discover OpenAPI spec — first the well-known path, then,
        // failing that, crawl-driven discovery over every URL the spider
        // observed (deep / non-standard spec paths + Swagger-UI/Redoc pages).
        let auto_spec = crate::openapi::scan_openapi(&client, &format!("{target}/openapi.json"), &target).await;
        if !auto_spec.is_empty() {
            eprintln!("{}", "Phase 10: OpenAPI spec auto-discovered...".cyan());
            eprintln!("  {} findings from API spec", auto_spec.len());
            stream_to_sink(&mut sink, &auto_spec);
            all_findings.extend(auto_spec);
            requests_made += 5;
        } else if config.spider_enabled && !crawl_nodes.is_empty() {
            let (spec_url, crawl_spec) =
                crate::openapi::discover_from_crawl(&client, &target, &crawl_nodes).await;
            if let Some(u) = spec_url {
                eprintln!("{}", format!("Phase 10: OpenAPI spec discovered via crawl ({u})...").cyan());
                eprintln!("  {} findings from API spec", crawl_spec.len());
                log(&mut log_lines, "phase",
                    format!("Phase 10 (OpenAPI): spec discovered via crawl at {u}, {} findings",
                            crawl_spec.len()));
                stream_to_sink(&mut sink, &crawl_spec);
                all_findings.extend(crawl_spec);
                requests_made += 10;
            }
        }
    }

    // Phase 12: Active fuzzing — context-aware, YAML-driven.
    // v0.8 Phase G — fuzz now also emits a list of HttpEvent rows
    // (timestamped request log) so the GUI's Active Scan tab can
    // render an active-scan transaction log.
    let mut fuzz_events: Vec<HttpEvent> = Vec::new();
    if config.fuzz_enabled && run_phase("fuzz") {
        eprintln!(
            "{}",
            format!("Phase 12: Active fuzzing ({})...", crate::fuzz::describe()).cyan()
        );
        let (fuzz_findings, evts) = crate::fuzz::run_fuzz(
            &client, &target, &server_info, &crawled_urls, baseline_hash,
            config.payloads_dir.as_deref(),
        ).await;
        eprintln!(
            "  {} injection vulnerabilities found · {} requests logged",
            fuzz_findings.len(), evts.len()
        );
        log(&mut log_lines, "phase",
            format!("Phase 12 (Active fuzzing): {} findings, {} requests sent",
                    fuzz_findings.len(), evts.len()));
        stream_to_sink(&mut sink, &fuzz_findings);
        all_findings.extend(fuzz_findings);
        fuzz_events = evts;
    }

    // Phase 13: Advanced templates (multi-step, extractors, third-party-compatible)
    // v0.8.6.1 — Heartbeat before templates. Templates are slow and
    // thousands of them may run against an authenticated route — if
    // the session died after rules but before templates, we'd waste
    // 10+ minutes scanning anonymously.
    session_heartbeat(session_monitor.as_ref()).await;

    if run_phase("templates") {
        let mut tpls = crate::templates::load_templates(config.templates_dir.as_deref());
        // v0.10 (#25) — `--templates-include xss,sqli,ssti` mirrors the old
        // `nuclei -tags` contract. We keep a template if ANY of its
        // `info.tags` contains ANY of the requested substrings (case-
        // insensitive). Empty list = run all templates (legacy behaviour).
        if !config.templates_include.is_empty() {
            let needles: Vec<String> = config.templates_include
                .iter().map(|s| s.to_lowercase()).collect();
            let before = tpls.len();
            tpls.retain(|t| {
                t.info.tags.iter().any(|tag| {
                    let tag_lc = tag.to_lowercase();
                    needles.iter().any(|n| tag_lc.contains(n.as_str()))
                })
            });
            eprintln!(
                "  {} templates scoped by --templates-include: {} → {}",
                "templates:".dimmed(),
                before, tpls.len()
            );
        }
        if !tpls.is_empty() {
            // Drop "({} templates)" from banner — count exposes our
            // template-store size which fingerprints the scanner.
            eprintln!("{}", "Phase 13: Template engine...".cyan());
            let (tpl_findings, tpl_coverage) = crate::templates::run_templates_with_coverage(
                &client, &target, &tpls, config.threads,
            ).await;
            eprintln!("  {} findings", tpl_findings.len());
            stream_to_sink(&mut sink, &tpl_findings);
            all_findings.extend(tpl_findings);
            check_coverage.extend(tpl_coverage);
        }
    }

    // Sprint 76 Phase 5 — Race condition probes. Intrusive; gated at the
    // platform side (`requires_intrusive_attestation`) before this rule
    // dispatches. Off by default in cyweb's scan-tuning; opt-in via
    // tuning="race".
    if run_phase("race") {
        eprintln!("{}", "Phase 14: Race condition probes...".cyan());
        let race_findings = crate::race::run_race(&client, &target, &crawled_urls).await;
        eprintln!("  {} race-condition findings", race_findings.len());
        stream_to_sink(&mut sink, &race_findings);
        all_findings.extend(race_findings);
    }

    // Sprint 76 Phase 7 — WebSocket hijacking probes. Non-intrusive but
    // can be slow against a /16 sweep; default-on but bounded by the
    // candidate-picker (common paths + WS-shaped URLs from the crawler).
    if run_phase("websocket") {
        eprintln!("{}", "Phase 15: WebSocket hijacking probes...".cyan());
        let ws_findings = crate::websocket::run_websocket(&target, &crawled_urls).await;
        eprintln!("  {} WebSocket findings", ws_findings.len());
        stream_to_sink(&mut sink, &ws_findings);
        all_findings.extend(ws_findings);
    }

    // Deduplicate findings
    // v0.8.6.1 — Drain SessionMonitor findings (re-login events,
    // exhaustion warnings) into the report so operators can audit
    // what happened mid-scan.
    if let Some(ref monitor) = session_monitor {
        let monitor_drained = monitor.drain_findings().await;
        stream_to_sink(&mut sink, &monitor_drained);
        all_findings.extend(monitor_drained);
    }

    all_findings.sort_by(|a, b| a.id.cmp(&b.id));
    all_findings.dedup_by(|a, b| a.id == b.id);

    // v0.8.6 — Apply vuln-class filter. When the operator passed
    // class slots in --tuning, drop findings whose vuln_class
    // doesn't match. Phase filtering already happened at run-time
    // by gating the producing stages.
    if !tuning_sel.classes.is_empty() {
        let before = all_findings.len();
        all_findings.retain(|f| tuning_sel.keep_finding(f));
        let dropped = before - all_findings.len();
        if dropped > 0 {
            eprintln!(
                "  {} {} finding(s) dropped by class filter ({})",
                "tuning:".dimmed(),
                dropped,
                tuning_sel.classes.iter().cloned().collect::<Vec<_>>().join(","),
            );
        }
    }

    let duration_ms = start.elapsed().as_millis() as u64;
    let completed_at = chrono::Utc::now().to_rfc3339();

    let summary = ScanSummary {
        total: all_findings.len(),
        critical: all_findings.iter().filter(|f| matches!(f.severity, Severity::Critical)).count(),
        high: all_findings.iter().filter(|f| matches!(f.severity, Severity::High)).count(),
        medium: all_findings.iter().filter(|f| matches!(f.severity, Severity::Medium)).count(),
        low: all_findings.iter().filter(|f| matches!(f.severity, Severity::Low)).count(),
        info: all_findings.iter().filter(|f| matches!(f.severity, Severity::Info)).count(),
        paths_checked,
        requests_made,
    };

    // Phase H — for each spider node, surface the highest-severity
    // finding raised on its URL. Lets the GUI's Spider tab show a
    // "Highest Alert" column. Severity rank: critical >
    // high > medium > low > info.
    fn sev_rank(s: &Severity) -> u8 {
        match s {
            Severity::Critical => 5,
            Severity::High     => 4,
            Severity::Medium   => 3,
            Severity::Low      => 2,
            Severity::Info     => 1,
        }
    }
    use std::collections::HashMap;
    let mut url_to_max: HashMap<&str, &Severity> = HashMap::new();
    for f in &all_findings {
        let cur = url_to_max.get(f.url.as_str());
        if cur.map_or(true, |s| sev_rank(&f.severity) > sev_rank(s)) {
            url_to_max.insert(&f.url, &f.severity);
        }
    }
    for n in crawl_nodes.iter_mut() {
        if let Some(sev) = url_to_max.get(n.url.as_str()) {
            n.highest_alert = Some(format!("{:?}", sev).to_lowercase());
        }
    }

    log(&mut log_lines, "info", format!(
        "Scan complete: {} findings ({} critical, {} high, {} medium, {} low, {} info), {}ms",
        summary.total, summary.critical, summary.high, summary.medium, summary.low, summary.info,
        duration_ms,
    ));

    // v0.8 Phase O — Aggregate per-rule stats from the active-scan
    // event log. The fuzz runner tagged each event with `source =
    // "fuzz:<payload-id>"`; we group by that to produce one row per
    // rule. Findings count is derived by matching `f.id` against the
    // payload-id pattern (CYWEB-FUZZ-<payload-id>-...).
    let mut rule_stats: Vec<RuleStat> = Vec::new();
    {
        use std::collections::HashMap;
        let mut by_rule: HashMap<String, (usize, u64)> = HashMap::new();
        for evt in &fuzz_events {
            let rid = evt.source.strip_prefix("fuzz:").unwrap_or(&evt.source).to_string();
            let entry = by_rule.entry(rid).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += evt.rtt_ms;
        }
        for (rid, (req_count, elapsed)) in by_rule {
            let findings_count = all_findings.iter()
                .filter(|f| f.id.contains(&format!("-{}-", rid))
                          || f.id.contains(&format!("-{}", rid)))
                .count();
            rule_stats.push(RuleStat {
                rule_id: rid,
                strength: "Medium".into(),
                requests: req_count,
                findings: findings_count,
                elapsed_ms: elapsed,
                status: "ok".into(),
            });
        }
        // Sort by findings desc, then requests desc — most useful
        // default for triage.
        rule_stats.sort_by(|a, b| {
            b.findings.cmp(&a.findings)
                .then(b.requests.cmp(&a.requests))
                .then(a.rule_id.cmp(&b.rule_id))
        });
    }

    // Fold the active-scan rule rollup into per-check coverage. Each rule
    // that emitted traffic (requests > 0) demonstrably ran: ran_found when it
    // fired a finding, ran_clean when it probed and matched nothing. A rule
    // with no requests sent is skipped. `status == "error"` maps to errored.
    for rs in &rule_stats {
        let outcome = if rs.status == "error" {
            "errored"
        } else if rs.status == "skipped" || rs.requests == 0 {
            "skipped"
        } else if rs.findings > 0 {
            "ran_found"
        } else {
            "ran_clean"
        };
        check_coverage.push(CheckCoverage {
            check_id: rs.rule_id.clone(),
            outcome: outcome.to_string(),
            findings: rs.findings,
        });
    }
    // De-duplicate on (check_id, outcome) so a repeated rule/template id does
    // not inflate the coverage list; keep the higher-signal outcome when a
    // check id appears with conflicting outcomes (ran_found > ran_clean >
    // skipped/errored), so a check that fired anywhere is never masked clean.
    {
        use std::collections::HashMap;
        fn rank(o: &str) -> u8 {
            match o { "ran_found" => 3, "ran_clean" => 2, "skipped" => 1, _ => 0 }
        }
        let mut best: HashMap<String, CheckCoverage> = HashMap::new();
        for cc in check_coverage.drain(..) {
            match best.get(&cc.check_id) {
                Some(existing) if rank(&existing.outcome) >= rank(&cc.outcome) => {}
                _ => { best.insert(cc.check_id.clone(), cc); }
            }
        }
        check_coverage = best.into_values().collect();
        check_coverage.sort_by(|a, b| a.check_id.cmp(&b.check_id));
    }

    let result = ScanResult {
        target,
        started_at,
        completed_at,
        duration_ms,
        findings: all_findings,
        summary,
        server_info,
        tls_info,
        spider_nodes: crawl_nodes,
        http_events: fuzz_events,
        log_lines,
        rule_stats,
        incomplete: deadline_state.is_expired(),
        stopped_phase: deadline_state.stopped_phase(),
        check_coverage,
    };
    (result, sink)
}

// ─── v0.10 (#26) — Max-duration deadline tracking ───────────────────────────
// Tracks whether the scan has exceeded the configured deadline. Phases call
// `check(<phase_name>)` between phases; if expired, the scan halts and the
// final ScanResult is built with `incomplete = true` plus the name of the
// phase that was about to run when the deadline tripped.

#[derive(Debug)]
struct DeadlineState {
    deadline:      Option<Instant>,
    stopped_phase: std::sync::Mutex<Option<String>>,
}

impl DeadlineState {
    fn new(start: Instant, max_duration_secs: Option<u64>) -> Self {
        Self {
            deadline: max_duration_secs.map(|s| start + Duration::from_secs(s)),
            stopped_phase: std::sync::Mutex::new(None),
        }
    }
    fn is_expired(&self) -> bool {
        match self.deadline {
            Some(d) => Instant::now() >= d,
            None => false,
        }
    }
    /// Returns true if the caller should PROCEED with the phase. Records the
    /// phase name as the "stopped" phase if the deadline has expired.
    fn check(&self, phase: &str) -> bool {
        if self.is_expired() {
            let mut g = self.stopped_phase.lock().unwrap();
            if g.is_none() {
                *g = Some(phase.to_string());
            }
            false
        } else {
            true
        }
    }
    fn stopped_phase(&self) -> Option<String> {
        self.stopped_phase.lock().unwrap().clone()
    }
}

async fn probe_server(client: &Client, target: &str) -> ServerInfo {
    match client.get(target).send().await {
        Ok(resp) => {
            let headers = resp.headers();
            ServerInfo {
                server: headers.get("server").and_then(|v| v.to_str().ok()).map(String::from),
                powered_by: headers.get("x-powered-by").and_then(|v| v.to_str().ok()).map(String::from),
                technologies: detect_technologies(headers),
                status_code: resp.status().as_u16(),
                redirect_url: headers.get("location").and_then(|v| v.to_str().ok()).map(String::from),
            }
        }
        Err(_) => ServerInfo::default(),
    }
}

fn detect_technologies(headers: &reqwest::header::HeaderMap) -> Vec<String> {
    let mut techs = Vec::new();
    if let Some(server) = headers.get("server").and_then(|v| v.to_str().ok()) {
        let s = server.to_lowercase();
        if s.contains("nginx") { techs.push("nginx".into()); }
        if s.contains("apache") { techs.push("Apache".into()); }
        if s.contains("iis") { techs.push("IIS".into()); }
        if s.contains("cloudflare") { techs.push("Cloudflare".into()); }
        if s.contains("litespeed") { techs.push("LiteSpeed".into()); }
    }
    if let Some(pb) = headers.get("x-powered-by").and_then(|v| v.to_str().ok()) {
        let p = pb.to_lowercase();
        if p.contains("php") { techs.push("PHP".into()); }
        if p.contains("asp.net") { techs.push("ASP.NET".into()); }
        if p.contains("express") { techs.push("Express.js".into()); }
        if p.contains("next.js") { techs.push("Next.js".into()); }
    }
    if headers.get("x-drupal-cache").is_some() { techs.push("Drupal".into()); }
    if headers.get("x-generator").and_then(|v| v.to_str().ok()).is_some_and(|v| v.contains("WordPress")) {
        techs.push("WordPress".into());
    }
    techs
}

/// TLS certificate analysis.
async fn check_tls(target: &str) -> (Option<TlsInfo>, Vec<Finding>) {
    use std::process::Command;
    let mut findings = Vec::new();

    let host = target
        .replace("https://", "")
        .replace("http://", "")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();

    if host.is_empty() {
        return (None, findings);
    }

    // Use openssl s_client to get cert info
    let output = Command::new("openssl")
        .args(["s_client", "-connect", &format!("{host}:443"), "-servername", &host])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output();

    let output = match output {
        Ok(o) => o,
        Err(_) => return (None, findings),
    };

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let combined = format!("{stdout}\n{stderr}");

    // Parse cert details with openssl x509
    let cert_output = Command::new("openssl")
        .args(["x509", "-noout", "-subject", "-issuer", "-dates", "-ext", "subjectAltName"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output();

    // Simpler approach: extract from s_client output
    let mut subject = String::new();
    let mut issuer = String::new();
    let mut valid_from = String::new();
    let mut valid_to = String::new();
    let mut protocol = String::new();
    let san: Vec<String> = Vec::new();

    for line in combined.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("subject=") || trimmed.starts_with("subject =") {
            subject = trimmed.splitn(2, '=').nth(1).unwrap_or("").trim().to_string();
        }
        if trimmed.starts_with("issuer=") || trimmed.starts_with("issuer =") {
            issuer = trimmed.splitn(2, '=').nth(1).unwrap_or("").trim().to_string();
        }
        if trimmed.contains("Protocol") && trimmed.contains("TLS") {
            protocol = trimmed.split(':').last().unwrap_or("").trim().to_string();
        }
        if trimmed.starts_with("notBefore=") || trimmed.starts_with("Not Before:") {
            valid_from = trimmed.splitn(2, '=').nth(1).or(trimmed.splitn(2, ':').nth(1)).unwrap_or("").trim().to_string();
        }
        if trimmed.starts_with("notAfter=") || trimmed.starts_with("Not After :") {
            valid_to = trimmed.splitn(2, '=').nth(1).or(trimmed.splitn(2, ':').nth(1)).unwrap_or("").trim().to_string();
        }
    }

    // Parse expiry for days remaining
    let days_remaining = parse_days_remaining(&valid_to);

    // Findings
    if days_remaining >= 0 && days_remaining <= 30 {
        findings.push(Finding {
            id: "CYWEB-TLS-001".into(),
            title: format!("TLS certificate expires in {} days", days_remaining),
            severity: if days_remaining <= 7 { Severity::Critical } else { Severity::High },
            category: "TLS/SSL".into(),
            description: format!("The TLS certificate expires on {valid_to}. Renew it before expiry to avoid service disruption."),
            evidence: format!("Expires: {valid_to} ({days_remaining} days remaining)"),
            url: target.into(),
            cwe: Some("CWE-295".into()),
            remediation: "Renew the TLS certificate before expiry.".into(),
            vuln_class: None,
        });
    }

    if days_remaining < 0 && days_remaining != i64::MAX {
        findings.push(Finding {
            id: "CYWEB-TLS-002".into(),
            title: "TLS certificate has expired".into(),
            severity: Severity::Critical,
            category: "TLS/SSL".into(),
            description: format!("The TLS certificate expired on {valid_to}."),
            evidence: format!("Expired: {valid_to}"),
            url: target.into(),
            cwe: Some("CWE-295".into()),
            remediation: "Replace the expired TLS certificate immediately.".into(),
            vuln_class: None,
        });
    }

    if protocol.contains("TLSv1.0") || protocol.contains("TLSv1.1") || protocol.contains("SSLv") {
        findings.push(Finding {
            id: "CYWEB-TLS-003".into(),
            title: format!("Weak TLS protocol: {protocol}"),
            severity: Severity::High,
            category: "TLS/SSL".into(),
            description: "The server supports deprecated TLS protocols vulnerable to known attacks.".into(),
            evidence: format!("Protocol: {protocol}"),
            url: target.into(),
            cwe: Some("CWE-326".into()),
            remediation: "Disable TLS 1.0, TLS 1.1, and SSLv3. Use TLS 1.2+ only.".into(),
            vuln_class: None,
        });
    }

    let tls = TlsInfo {
        subject,
        issuer,
        valid_from,
        valid_to,
        days_remaining,
        san,
        protocol,
    };

    (Some(tls), findings)
}

fn parse_days_remaining(date_str: &str) -> i64 {
    let trimmed = date_str.trim();
    if trimmed.is_empty() {
        return i64::MAX; // Unknown — don't flag
    }
    let formats = [
        "%b %d %H:%M:%S %Y GMT",
        "%b %e %H:%M:%S %Y GMT",
        "%b %d %H:%M:%S %Y",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M:%S",
        "%b %d %T %Y %Z",
    ];
    for fmt in &formats {
        if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(trimmed, fmt) {
            let expiry = dt.and_utc();
            return (expiry - chrono::Utc::now()).num_days();
        }
    }
    i64::MAX // Unknown — don't flag
}

fn normalize_url(url: &str) -> String {
    let u = if !url.starts_with("http://") && !url.starts_with("https://") {
        format!("https://{url}")
    } else {
        url.to_string()
    };
    u.trim_end_matches('/').to_string()
}

#[cfg(test)]
mod http_version_tests {
    use super::*;

    #[test]
    fn auto_builds_without_panic() {
        // Default — relies on ALPN; client should build cleanly.
        let _c = build_test_client("auto");
    }

    #[test]
    fn http1_only_builds_without_panic() {
        let _c = build_test_client("1");
        let _c = build_test_client("1.1");
        let _c = build_test_client("http1");
    }

    #[test]
    fn http2_prior_knowledge_builds_without_panic() {
        let _c = build_test_client("2");
        let _c = build_test_client("h2");
        let _c = build_test_client("http2");
    }

    #[test]
    fn unknown_value_falls_back_to_auto() {
        // Garbage value shouldn't fail — just behaves as auto.
        let _c = build_test_client("h3-please");
    }
}
