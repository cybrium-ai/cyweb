// Crate-wide allows for pre-existing dead_code / unused-import warnings
// the project hasn't cleaned up yet. Keeps CI's `cargo clippy --
// -D warnings` green without changing behaviour. Tighten module-by-
// module as the cleanup happens.
#![allow(dead_code, unused_imports, unused_variables, unused_assignments)]

//! cyweb — Fast web vulnerability scanner by Cybrium AI.
//!
//! Usage:
//!   cyweb scan <url> [--output json|sarif] [--threads N] [--timeout S]
//!   cyweb version

mod scanner;
mod signatures;
mod report;
mod crawler;
mod openapi;
mod checkpoint;
mod form_login;
mod evasion;
mod mutate;
mod ajax_spider;
mod fuzz;
mod gui;
mod proxy;
mod hardware_rot;
mod licensing;
mod templates;
mod template_convert;
// v0.8.5 — protocol runners (DNS / TCP / headless) + interactsh OAST.
mod protocol_runners;
mod interactsh;
// v0.8.6 — Two-axis tuning taxonomy (phase + vulnerability class).
mod tuning;
// v0.8.6 — Session re-login monitor (detects 401/redirect/sentinel,
// replays auth, retries the request).
mod session;
// v0.8.6 — Scripted authentication (multi-step / OAuth2 / SAML).
mod auth_script;
// Sprint 76 — modern vuln classes that need Rust runtime extensions.
// race needs concurrent-burst orchestration; websocket needs a WS client.
mod race;
mod websocket;
mod account_provision;

use clap::{Parser, Subcommand};
use colored::Colorize;
use std::process;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "cyweb", version, about = "Fast web vulnerability scanner by Cybrium AI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a target URL for vulnerabilities
    Scan {
        /// Target URL to scan (e.g., https://example.com)
        url: String,

        /// Output format: text, json, sarif
        #[arg(short, long, default_value = "text")]
        output: String,

        /// Number of concurrent threads
        #[arg(short, long, default_value = "10")]
        threads: usize,

        /// Request timeout in seconds
        #[arg(long, default_value = "10")]
        timeout: u64,

        /// Maximum path discovery depth
        #[arg(long, default_value = "200")]
        max_paths: usize,

        /// Follow redirects
        #[arg(long, default_value = "true")]
        follow_redirects: bool,

        /// Custom User-Agent string
        #[arg(long)]
        user_agent: Option<String>,

        /// Output file path (stdout if not specified)
        #[arg(short = 'f', long)]
        file: Option<String>,

        /// Enable spider/crawler to discover links
        #[arg(long)]
        spider: bool,

        /// Spider max depth
        #[arg(long, default_value = "3")]
        spider_depth: usize,

        /// Bearer token for authenticated scanning
        #[arg(long)]
        auth_bearer: Option<String>,

        /// Cookie header value (e.g., "session=abc123")
        #[arg(long)]
        auth_cookie: Option<String>,

        /// Basic auth (user:password)
        #[arg(long)]
        auth_basic: Option<String>,

        /// Custom header (repeatable, format: "Name: Value")
        #[arg(long = "header", short = 'H')]
        headers: Vec<String>,

        /// HTTP/SOCKS5 proxy URL (e.g., socks5://127.0.0.1:1080)
        #[arg(long)]
        proxy: Option<String>,

        /// Max requests per second (0 = unlimited)
        #[arg(long, default_value = "0")]
        rate_limit: u32,

        /// Enable TLS certificate analysis
        #[arg(long)]
        tls_check: bool,

        /// Extra YAML rules file
        #[arg(long)]
        rules: Option<String>,

        /// OpenAPI/Swagger spec URL to scan
        #[arg(long)]
        openapi: Option<String>,

        /// Resume a previously interrupted scan
        #[arg(long)]
        resume: bool,

        /// Form login: username (auto-detects login page and fields)
        #[arg(long)]
        login_user: Option<String>,

        /// Form login: password
        #[arg(long)]
        login_pass: Option<String>,

        /// Form login: explicit login page URL (optional, auto-discovered if omitted)
        #[arg(long)]
        login_url: Option<String>,

        /// v0.8.6 — Maximum re-login attempts when the target
        /// invalidates the session mid-scan. Set to 0 to disable
        /// re-login (legacy v0.8.5 behaviour). Default: 3.
        #[arg(long, default_value = "3")]
        session_max_relogins: usize,

        /// v0.8.6 — Regex matched against redirect Location headers
        /// to detect "kicked back to login" responses. By default
        /// cyweb checks for the substrings "login", "signin", "auth"
        /// — set this when your IdP uses a non-obvious URL pattern.
        #[arg(long)]
        session_expired_pattern: Option<String>,

        /// v0.8.6 — Extra body-substring sentinels (comma-separated)
        /// that indicate session expiry. Merged with built-in
        /// defaults ("session expired", "please log in", etc.).
        #[arg(long)]
        session_expired_sentinel: Option<String>,

        /// v0.8.6 — YAML scripted authentication (multi-step,
        /// OAuth2 PKCE, SAML POST, bearer-from-JSON). Mutually
        /// exclusive with --login-user/--login-pass; when both are
        /// supplied, the script runs and {{user}}/{{pass}} are
        /// pre-populated from the form-login flags. See
        /// examples/auth/ for working schemas.
        #[arg(long)]
        auth_script: Option<String>,

        /// v0.8.6.1 — HTTP version preference. "auto" (default) lets
        /// rustls negotiate via ALPN — h2 over TLS, h1 cleartext.
        /// "1" forces HTTP/1.1 (useful when h2 framing might mask
        /// signatures). "2" forces HTTP/2 (h2c on plaintext targets,
        /// h2 over TLS).
        #[arg(long, default_value = "auto")]
        http_version: String,

        /// v0.8.6.1 — Maximum rule strength (probe aggressiveness):
        /// low (passive only), medium (default), high (slow / noisy
        /// payloads enabled). Rules tagged above the configured
        /// level are skipped.
        #[arg(long, default_value = "medium")]
        strength: String,

        /// v0.8.6.1 — Maximum rule threshold (confidence required to
        /// emit): low keeps only the highest-confidence rules,
        /// medium balances, high (default) runs everything. Set
        /// `--threshold low` for a ZAP-style "low FP rate" pass.
        #[arg(long, default_value = "high")]
        threshold: String,

        /// Full scan with all 4,500+ rules (slower, more thorough)
        #[arg(long)]
        full: bool,

        /// Virtual host — override the Host header (e.g., internal.target.com)
        #[arg(long)]
        vhost: Option<String>,

        /// Client TLS certificate file (PEM)
        #[arg(long)]
        client_cert: Option<String>,

        /// Client TLS certificate key file (PEM)
        #[arg(long)]
        client_key: Option<String>,

        /// Tuning: filter scan by phase and/or vulnerability class
        /// (comma-separated). Phases gate scan stages; classes filter
        /// findings. Accepts canonical names ("sqli", "paths") and
        /// Nikto-style numeric/letter slots ("0", "9", "a"). Run
        /// `cyweb tuning-list` for the full 33-slot taxonomy.
        #[arg(long)]
        tuning: Option<String>,

        /// Save positive responses to this directory
        #[arg(long)]
        save: Option<String>,

        /// Disable DNS lookups (use IP directly)
        #[arg(long)]
        no_lookup: bool,

        /// Target platform filter: nix, win, all (filters path checks)
        #[arg(long, default_value = "all")]
        platform: String,

        /// Evasion technique (1-9): 1=URI encoding, 2=dir self-ref, 3=null byte,
        /// 4=random prepend, 5=fake param, 7=random case, 8=windows sep, 9=all
        #[arg(long, short = 'e')]
        evasion: Option<u8>,

        /// Mutate mode (1-6): 1=backup extensions, 2=password files,
        /// 3=Apache ~user, 4=cgiwrap, 5=common dirs, 6=all
        #[arg(long, short = 'm')]
        mutate: Option<u8>,

        /// Active fuzzing: inject SQLi, XSS, SSTI, CMDi, SSRF, path traversal
        /// payloads into discovered parameters and analyze responses
        #[arg(long)]
        fuzz: bool,

        /// Custom payloads directory for active fuzzing (YAML files)
        #[arg(long)]
        payloads: Option<String>,

        /// Template directory for advanced multi-step scanning
        #[arg(long)]
        templates: Option<String>,

        /// After the scan completes, start a local web UI showing the
        /// findings table with severity filters, search, and JSON/CSV/
        /// Markdown export. Bound to 127.0.0.1 only — no auth, localhost
        /// access only. The UI keeps running until Ctrl-C.
        #[arg(long)]
        gui: bool,

        /// Port for the local web UI (only meaningful with --gui).
        #[arg(long, default_value = "8990")]
        gui_port: u16,

        /// v0.8 Phase N — drive a headless Chromium via Chrome DevTools
        /// Protocol to crawl JS-rendered SPAs. Requires Chrome /
        /// Chromium installed locally (auto-discovered, or override
        /// via CYWEB_CHROME_PATH env). Slower than the static spider
        /// but discovers routes that only appear after JS executes.
        #[arg(long)]
        ajax_spider: bool,

        /// v0.10 (#26) — Hard upper bound on total scan runtime in
        /// seconds. When the deadline expires the current phase finishes
        /// its in-flight request, the rest are skipped, and the partial
        /// findings get emitted normally (the JSON / JSONL output carries
        /// `"incomplete": true` + the `"stopped_phase"` name). 0 = no
        /// limit (default — legacy behaviour). Pairs cleanly with
        /// `--output jsonl` for CI-style fast scans.
        #[arg(long, default_value = "0")]
        max_duration: u64,

        /// v0.10 (#25) — Per-tag template filter for Phase 13. Same
        /// contract as the old `nuclei -tags xss,sqli,ssti` flag: only
        /// templates whose `info.tags` field contains at least one of
        /// the comma-separated substrings (case-insensitive) will run.
        /// Empty (default) runs the full template set. Composes with
        /// `--tuning` (which gates phases) and `--skip-templates` (which
        /// skips Phase 13 entirely).
        #[arg(long)]
        templates_include: Option<String>,

        /// v0.10 (#28) — Skip Phase 13 (template engine) entirely.
        /// Convenience for CI / Adversary Engine reconnaissance scans
        /// where Phases 1-12 (5-min budget) produce ~10 findings against
        /// a real target and Phase 13's 9,878-template enumeration would
        /// otherwise add 1-3 hours. Equivalent to excluding `templates`
        /// from `--tuning`.
        #[arg(long)]
        skip_templates: bool,

        /// Self-service provisioning — register throwaway account(s)
        /// and drive the authenticated crawl + fuzz under a session the
        /// scanner mints itself. Lets cyweb reach the logged-in surface
        /// without the operator handing over a test login. Detects the
        /// signup form (or falls back to unauthenticated scanning when
        /// none is found). Ignored when operator credentials / cookies
        /// are already supplied.
        #[arg(long)]
        auto_register: bool,

        /// Number of throwaway accounts to register when
        /// `--auto-register` is set. Two or more are required for the
        /// cross-account IDOR probe. Default: 2.
        #[arg(long, default_value = "2")]
        register_accounts: usize,

        /// Explicit registration endpoint URL, overriding detection.
        /// Accepts an HTML signup page or a JSON registration API.
        #[arg(long)]
        register_url: Option<String>,

        /// Cross-account IDOR / BOLA probe. As one provisioned account,
        /// collect resource references; as a second account, re-request
        /// them (GET only) and flag any case where the second account
        /// gets the first account's data back. Requires
        /// `--auto-register` with at least two accounts.
        #[arg(long)]
        idor_probe: bool,
    },
    /// Update signature rules from GitHub
    UpdateRules,
    /// Check for updates and self-update the binary
    Update,
    /// Convert third-party YAML scan templates to cyweb format.
    /// Accepts the common "external template" YAML schema (info /
    /// http / requests / matchers blocks) and emits cyweb's own
    /// template format under ~/.cyweb/templates/.
    ConvertTemplates {
        /// Input directory containing third-party templates
        #[arg(long, short = 'i')]
        input: String,
        /// Output directory for converted cyweb templates (default: ~/.cyweb/templates/)
        #[arg(long, short = 'o')]
        output: Option<String>,
    },
    /// Show version info
    Version,

    /// v0.8.6 — Print the full tuning taxonomy (33 slots: 20 vuln
    /// classes + 13 phases). Use any combination with `--tuning
    /// <a>,<b>,...` on `cyweb scan`. Accepts canonical names
    /// ("sqli", "paths") AND Nikto-style numeric/letter slots
    /// ("0", "9", "a") — including the full Nikto -Tuning surface
    /// (slots 0-9 and a-e) plus cyweb extensions (ssrf, xxe, ssti,
    /// tls, secrets).
    TuningList,

    /// Local intercept proxy. Listens on 127.0.0.1 and captures every
    /// request your browser sends through it, surfacing them in the
    /// GUI's History tab. Plain HTTP is fully captured; HTTPS CONNECT
    /// is tunneled (body not inspected in this release).
    ///
    /// NOTE: This is a lightweight quick-capture mode — for serious
    /// proxy work (HTTPS MITM with a generated CA, intercept queue,
    /// breakpoints, session replay), use the dedicated `cyproxy`
    /// tool. `cyweb proxy` is for "I just want to record a few
    /// requests without setting anything up" cases.
    Proxy {
        /// Port for the HTTP intercept proxy.
        #[arg(long, default_value = "8989")]
        port: u16,
        /// Port for the local web UI showing captured history.
        #[arg(long, default_value = "8990")]
        gui_port: u16,
    },

    /// Report this host's hardware Root of Trust (TPM / Secure Enclave).
    /// Detection only — feeds scanner-identity and tamper-detection
    /// flows. JSON output: {kind, vendor, present}.
    Rot,

    /// v0.9 — Launch the local web UI without running a scan first.
    /// The browser shows a target input + options form; clicking
    /// "Start scan" posts to `/api/scan` and the page polls progress
    /// until the scan completes, then renders findings in the same
    /// table the `--gui` flag produces. Useful for OSS users who
    /// prefer a UI over CLI flags, and for demos.
    ///
    /// Bound to 127.0.0.1 — no auth, no TLS. Stop with Ctrl-C.
    Gui {
        /// Port for the local web UI.
        #[arg(long, default_value = "8990")]
        port: u16,
    },

    /// v0.11 — Sprint 127 Phase 1: print the stable hardware fingerprint
    /// for this host. Sourced from TPM / Secure Enclave when available,
    /// falling back to firmware UUID / machine-id. The `host_id_source`
    /// field discloses which class of identifier was used.
    Fingerprint,

    /// v0.11 — Sprint 127 Phase 1: per-host license-state CRUD. Local
    /// only, no network, no refuse-to-run enforcement yet. Phase 3 wires
    /// the enforcement guard once the backend licensing endpoint ships.
    #[command(subcommand)]
    License(LicenseCommand),
}

#[derive(Subcommand)]
enum LicenseCommand {
    /// Show the current license-state file, or `{"bound": false}` when none.
    Show,
    /// Bind this host to the given license key. Phase 1: local only.
    Activate {
        /// License key issued by Cybrium.
        #[arg(required = true)]
        key: String,
    },
    /// Remove the local license-state file.
    Deactivate,
    /// Re-read the current hardware fingerprint and compare to stored.
    /// Exits non-zero on mismatch.
    Verify,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("cyweb=info".parse().unwrap()))
        .without_time()
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            url,
            output,
            threads,
            timeout,
            max_paths,
            follow_redirects,
            user_agent,
            file,
            spider,
            spider_depth,
            auth_bearer,
            auth_cookie,
            auth_basic,
            headers,
            proxy,
            rate_limit,
            tls_check,
            rules,
            openapi,
            resume,
            full,
            login_user,
            login_pass,
            login_url,
            vhost,
            client_cert,
            client_key,
            tuning,
            save,
            no_lookup,
            platform,
            evasion,
            mutate,
            fuzz,
            payloads,
            templates,
            gui,
            gui_port,
            ajax_spider,
            // v0.8.6 — flags consumed via session.rs after form_login
            // succeeds. The values are stashed onto SessionConfig in
            // scanner.rs; main.rs just propagates them through
            // ScanConfig (added below).
            session_max_relogins,
            session_expired_pattern,
            session_expired_sentinel,
            auth_script,
            http_version,
            strength,
            threshold,
            // v0.10 (#25, #26, #28) — new CLI surface for scoped fast scans.
            max_duration,
            templates_include,
            skip_templates,
            auto_register,
            register_accounts,
            register_url,
            idor_probe,
        } => {
            print_banner();

            let mut config = scanner::ScanConfig {
                target: url.clone(),
                threads,
                timeout_secs: timeout,
                max_paths,
                follow_redirects,
                user_agent: user_agent.unwrap_or_else(|| {
                    format!("cyweb/{} (https://cybrium.ai)", env!("CARGO_PKG_VERSION"))
                }),
                spider_enabled: spider,
                spider_depth,
                auth_bearer,
                auth_cookie,
                auth_basic,
                custom_headers: headers,
                proxy,
                rate_limit,
                tls_check,
                rules_file: rules,
                openapi_url: openapi,
                resume,
                full_scan: full,
                vhost: vhost.clone(),
                client_cert,
                client_key,
                tuning: tuning.clone(),
                save_dir: save,
                no_lookup,
                platform,
                evasion_mode: evasion.unwrap_or(0),
                mutate_mode: mutate.unwrap_or(0),
                fuzz_enabled: fuzz,
                payloads_dir: payloads,
                templates_dir: templates,
                ajax_spider,
                session_max_relogins,
                session_expired_pattern: session_expired_pattern.clone(),
                session_expired_sentinel: session_expired_sentinel.clone(),
                http_version: http_version.clone(),
                strength: strength.clone(),
                threshold: threshold.clone(),
                // v0.8.6.1 — propagate creds into ScanConfig so the
                // scanner can build a SessionMonitor and run the
                // auth heartbeat. Empty when --auth-script was used.
                login_user: if auth_script.is_none() { login_user.clone() } else { None },
                login_pass: if auth_script.is_none() { login_pass.clone() } else { None },
                login_url_explicit: if auth_script.is_none() { login_url.clone() } else { None },
                // v0.10 — scoped fast-scan surface
                max_duration_secs: if max_duration == 0 { None } else { Some(max_duration) },
                templates_include: templates_include
                    .as_deref()
                    .map(|s| s.split(',').map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect())
                    .unwrap_or_default(),
                skip_templates,
                // Self-service provisioning + cross-account IDOR.
                auto_register,
                register_accounts,
                register_url,
                idor_probe,
            };

            // v0.8.6 — Scripted authentication. Runs before form-login.
            // When the script succeeds, its captured cookies + apply
            // headers get merged into ScanConfig so every subsequent
            // scan request authenticates correctly.
            if let Some(ref path) = auth_script {
                eprintln!("{} {}", "Auth script:".cyan(), path);
                match auth_script::load(path) {
                    Ok(script) => {
                        let auth_client = reqwest::Client::builder()
                            .timeout(std::time::Duration::from_secs(config.timeout_secs))
                            .user_agent(&config.user_agent)
                            .danger_accept_invalid_certs(true)
                            .cookie_store(true)
                            .build()
                            .unwrap();
                        let result = auth_script::run(
                            &auth_client,
                            &script,
                            login_user.as_deref(),
                            login_pass.as_deref(),
                        ).await;
                        match result {
                            Ok(art) => {
                                eprintln!(
                                    "  {} script `{}` produced {} header(s) and {} cookie pair(s)",
                                    "OK".green().bold(),
                                    script.name,
                                    art.headers.len(),
                                    art.cookies.matches(';').count() + (if art.cookies.is_empty() { 0 } else { 1 }),
                                );
                                if !art.cookies.is_empty() {
                                    config.auth_cookie = Some(match config.auth_cookie {
                                        Some(existing) => format!("{existing}; {}", art.cookies),
                                        None => art.cookies,
                                    });
                                }
                                // Bake apply.headers into custom_headers
                                // so the scanner attaches them on every
                                // request.
                                for (k, v) in art.headers {
                                    config.custom_headers.push(format!("{}: {}", k, v));
                                }
                            }
                            Err(e) => {
                                eprintln!("  {} {}", "FAILED".red().bold(), e);
                                eprintln!("  Continuing scan without scripted authentication");
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("  {} {}", "FAILED".red().bold(), e);
                        eprintln!("  Continuing scan without scripted authentication");
                    }
                }
            }

            // Form-based login: auto-detect login page, submit creds, inject cookies
            if auth_script.is_none() {
            if let (Some(ref user), Some(ref pass)) = (&login_user, &login_pass) {
                eprintln!("{}", "Form login: authenticating...".cyan());
                let login_client = reqwest::Client::builder()
                    .timeout(std::time::Duration::from_secs(config.timeout_secs))
                    .user_agent(&config.user_agent)
                    .cookie_store(true)
                    .danger_accept_invalid_certs(true)
                    .build()
                    .unwrap();
                let result = form_login::form_login(
                    &login_client,
                    &config.target,
                    user,
                    pass,
                    login_url.as_deref(),
                ).await;
                if result.success {
                    eprintln!("  {} Logged in (cookies: {})", "OK".green().bold(), &result.cookies[..result.cookies.len().min(50)]);
                    // Inject session cookies into the scan config
                    config.auth_cookie = Some(match config.auth_cookie {
                        Some(existing) => format!("{existing}; {}", result.cookies),
                        None => result.cookies,
                    });
                } else {
                    eprintln!("  {} {}", "FAILED".red().bold(), result.error.unwrap_or_default());
                    eprintln!("  Continuing scan without authentication");
                }
            }
            } // end auth_script.is_none() guard around form-login

            eprintln!(
                "{} {} (threads={}, timeout={}s)",
                "TARGET".cyan().bold(),
                url.white().bold(),
                threads,
                timeout
            );
            eprintln!();

            // v0.11 — when --output is jsonl, build a streaming sink so
            // each finding flushes as it's discovered. If the scan is
            // killed (timeout, SIGINT, OOM), the partial output up to
            // that moment is still readable line-by-line. The sink is
            // returned by the scanner so we can finalize() it with the
            // trailing scan_complete row without reopening the file.
            let jsonl_sink: Option<report::JsonlSink> =
                if matches!(output.as_str(), "jsonl" | "ndjson") {
                    match &file {
                        Some(path) => match report::JsonlSink::file(path) {
                            Ok(s) => Some(s),
                            Err(e) => {
                                eprintln!("cyweb: cannot open --file {path}: {e}");
                                None
                            }
                        },
                        None => Some(report::JsonlSink::stdout()),
                    }
                } else {
                    None
                };

            let (result, sink_out) = scanner::run_scan_with_sink(config, jsonl_sink).await;

            // Finalize the streamed sink — writes the scan_complete summary
            // row on the same writer the per-phase findings went out on.
            if let Some(mut s) = sink_out {
                if let Err(e) = s.finalize(&result) {
                    eprintln!("cyweb: scan_complete summary write failed: {e}");
                }
                if let Some(path) = &file {
                    eprintln!("\n{} {}", "JSONL report written to".green(), path);
                }
            }

            match output.as_str() {
                "json" => {
                    let json = report::to_json(&result);
                    if let Some(path) = &file {
                        std::fs::write(path, &json).expect("Failed to write output file");
                        eprintln!("\n{} {}", "Report written to".green(), path);
                    } else {
                        println!("{json}");
                    }
                }
                "jsonl" | "ndjson" => {
                    // Streamed above. Nothing to emit here.
                }
                "sarif" => {
                    let sarif = report::to_sarif(&result);
                    if let Some(path) = &file {
                        std::fs::write(path, &sarif).expect("Failed to write output file");
                        eprintln!("\n{} {}", "SARIF report written to".green(), path);
                    } else {
                        println!("{sarif}");
                    }
                }
                "csv" => {
                    let csv = report::to_csv(&result);
                    if let Some(path) = &file {
                        std::fs::write(path, &csv).expect("Failed to write output file");
                        eprintln!("\n{} {}", "CSV report written to".green(), path);
                    } else {
                        println!("{csv}");
                    }
                }
                "xml" => {
                    let xml = report::to_xml(&result);
                    if let Some(path) = &file {
                        std::fs::write(path, &xml).expect("Failed to write output file");
                        eprintln!("\n{} {}", "XML report written to".green(), path);
                    } else {
                        println!("{xml}");
                    }
                }
                "html" | "htm" => {
                    let html = report::to_html(&result);
                    if let Some(path) = &file {
                        std::fs::write(path, &html).expect("Failed to write output file");
                        eprintln!("\n{} {}", "HTML report written to".green(), path);
                    } else {
                        println!("{html}");
                    }
                }
                _ => {
                    report::print_text(&result);
                    if let Some(path) = &file {
                        let json = report::to_json(&result);
                        std::fs::write(path, &json).expect("Failed to write output file");
                        eprintln!("\n{} {}", "Report written to".green(), path);
                    }
                }
            }

            // v0.8 Phase D — local web UI. After the scan completes
            // (and any --output report was written above), start the
            // axum server and block on it. Ctrl-C stops the server.
            // Skipped silently when --gui isn't set so the binary
            // exits with the standard "found vulns?" exit code.
            if gui {
                if let Err(e) = gui::start_server(result, gui_port).await {
                    eprintln!("\n{} {}", "GUI server failed:".red(), e);
                    process::exit(2);
                }
                process::exit(0);
            }

            let exit_code = if result.findings.is_empty() { 0 } else { 1 };
            process::exit(exit_code);
        }
        Commands::UpdateRules => {
            eprintln!("Fetching latest rules from GitHub...");
            let url = "https://raw.githubusercontent.com/cybrium-ai/cyweb/main/rules/default.yaml";
            match reqwest::get(url).await {
                Ok(resp) => {
                    if resp.status().is_success() {
                        let body = resp.text().await.unwrap_or_default();
                        let rules_dir = dirs::home_dir()
                            .map(|h| h.join(".cyweb"))
                            .unwrap_or_else(|| std::path::PathBuf::from(".cyweb"));
                        std::fs::create_dir_all(&rules_dir).ok();
                        let path = rules_dir.join("default.yaml");
                        std::fs::write(&path, &body).expect("Failed to write rules file");
                        // Count rules
                        let count = body.matches("- id:").count();
                        eprintln!(
                            "{} {} rules saved to {}",
                            "Updated!".green().bold(),
                            count,
                            path.display()
                        );
                    } else {
                        eprintln!("{} HTTP {}", "Failed:".red(), resp.status());
                        process::exit(2);
                    }
                }
                Err(e) => {
                    eprintln!("{} {}", "Failed:".red(), e);
                    process::exit(2);
                }
            }
        }
        Commands::Update => {
            let current = env!("CARGO_PKG_VERSION");
            eprintln!("Current version: {}", current.yellow());
            eprintln!("Checking for updates...");

            // Fetch latest release from GitHub API
            let client = reqwest::Client::builder()
                .user_agent(format!("cyweb/{current}"))
                .build()
                .unwrap();

            match client.get("https://api.github.com/repos/cybrium-ai/cyweb/releases/latest")
                .header("Accept", "application/vnd.github+json")
                .send().await
            {
                Ok(resp) if resp.status().is_success() => {
                    let data: serde_json::Value = resp.json().await.unwrap_or_default();
                    let latest = data["tag_name"].as_str().unwrap_or("unknown").trim_start_matches('v');

                    if latest == current {
                        eprintln!("{}", "Already up to date!".green().bold());
                        return;
                    }

                    eprintln!("New version available: {} -> {}", current.dimmed(), latest.green().bold());

                    // Determine platform binary name
                    let binary_name = if cfg!(target_os = "macos") && cfg!(target_arch = "aarch64") {
                        "cyweb-darwin-arm64"
                    } else if cfg!(target_os = "macos") && cfg!(target_arch = "x86_64") {
                        "cyweb-darwin-amd64"
                    } else if cfg!(target_os = "linux") && cfg!(target_arch = "aarch64") {
                        "cyweb-linux-arm64"
                    } else {
                        "cyweb-linux-amd64"
                    };

                    // Find download URL
                    let assets = data["assets"].as_array();
                    let download_url = assets.and_then(|a| {
                        a.iter().find(|asset| {
                            asset["name"].as_str().map_or(false, |n| n == binary_name)
                        }).and_then(|asset| asset["browser_download_url"].as_str())
                    });

                    let url = match download_url {
                        Some(u) => u,
                        None => {
                            eprintln!("{} No binary found for your platform ({})", "Error:".red(), binary_name);
                            process::exit(2);
                        }
                    };

                    eprintln!("Downloading {}...", binary_name);
                    match client.get(url).send().await {
                        Ok(resp) if resp.status().is_success() => {
                            let bytes = resp.bytes().await.unwrap_or_default();
                            if bytes.is_empty() {
                                eprintln!("{} Download returned empty", "Error:".red());
                                process::exit(2);
                            }

                            // Get current executable path
                            let exe_path = std::env::current_exe().expect("Cannot determine executable path");
                            let backup = exe_path.with_extension("old");

                            // Backup current → replace → make executable
                            if let Err(e) = std::fs::rename(&exe_path, &backup) {
                                eprintln!("{} Cannot backup current binary: {}", "Error:".red(), e);
                                eprintln!("Try: sudo cyweb update");
                                process::exit(2);
                            }

                            if let Err(e) = std::fs::write(&exe_path, &bytes) {
                                // Restore backup
                                std::fs::rename(&backup, &exe_path).ok();
                                eprintln!("{} Cannot write new binary: {}", "Error:".red(), e);
                                process::exit(2);
                            }

                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt;
                                std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755)).ok();
                            }

                            // Remove backup
                            std::fs::remove_file(&backup).ok();

                            eprintln!("{} Updated to v{}", "Success!".green().bold(), latest);

                            // Also update rules
                            eprintln!("Updating rules...");
                            if let Ok(r) = client.get("https://raw.githubusercontent.com/cybrium-ai/cyweb/main/rules/default.yaml").send().await {
                                if r.status().is_success() {
                                    let body = r.text().await.unwrap_or_default();
                                    let rules_dir = dirs::home_dir()
                                        .map(|h| h.join(".cyweb"))
                                        .unwrap_or_else(|| std::path::PathBuf::from(".cyweb"));
                                    std::fs::create_dir_all(&rules_dir).ok();
                                    std::fs::write(rules_dir.join("default.yaml"), &body).ok();
                                    let count = body.matches("- id:").count();
                                    eprintln!("  {} rules updated", count);
                                }
                            }
                        }
                        _ => {
                            eprintln!("{} Download failed", "Error:".red());
                            process::exit(2);
                        }
                    }
                }
                _ => {
                    eprintln!("{} Cannot reach GitHub API", "Error:".red());
                    process::exit(2);
                }
            }
        }
        Commands::ConvertTemplates { input, output } => {
            let out = output.unwrap_or_else(|| {
                dirs::home_dir()
                    .map(|h| h.join(".cyweb/templates").to_string_lossy().to_string())
                    .unwrap_or_else(|| "templates-out".to_string())
            });
            eprintln!("{}", format!("Converting templates: {} -> {}", input, out).cyan());
            let result = template_convert::convert_directory(&input, &out);
            eprintln!("{}", format!(
                "Done: {} total, {} converted, {} skipped, {} errors",
                result.total, result.converted, result.skipped, result.errors
            ).green());
            if !result.error_details.is_empty() && result.error_details.len() <= 10 {
                for detail in &result.error_details {
                    eprintln!("  {}", detail.dimmed());
                }
            }
            if result.converted > 0 {
                eprintln!("{}", format!("Templates ready at: {}", out).green().bold());
                eprintln!("Run: cyweb scan <url> --templates {}", out);
            }
        }
        Commands::TuningList => {
            print!("{}", tuning::render_list());
        }

        Commands::Version => {
            let current = env!("CARGO_PKG_VERSION");
            println!("cyweb {} — Cybrium AI Web Scanner", current);
            println!("https://github.com/cybrium-ai/cyweb");

            // Check for updates in background
            let client = reqwest::Client::builder()
                .user_agent(format!("cyweb/{current}"))
                .timeout(std::time::Duration::from_secs(3))
                .build()
                .unwrap();
            if let Ok(resp) = client.get("https://api.github.com/repos/cybrium-ai/cyweb/releases/latest")
                .header("Accept", "application/vnd.github+json")
                .send().await
            {
                if let Ok(data) = resp.json::<serde_json::Value>().await {
                    let latest = data["tag_name"].as_str().unwrap_or("").trim_start_matches('v');
                    if !latest.is_empty() && latest != current {
                        println!(
                            "\n{} v{} available (run: {})",
                            "Update:".yellow().bold(),
                            latest.green(),
                            "cyweb update".cyan()
                        );
                    }
                }
            }
        }

        Commands::Proxy { port, gui_port } => {
            eprintln!();
            eprintln!("\x1b[1;35m  cyweb proxy mode\x1b[0m");
            eprintln!("\x1b[2m  HTTP intercept on port {} · GUI History tab on http://127.0.0.1:{}\x1b[0m", port, gui_port);
            eprintln!();
            if let Err(e) = proxy::run_proxy_subcommand(port, gui_port).await {
                eprintln!("\x1b[1;31m  proxy failed: {}\x1b[0m", e);
                process::exit(2);
            }
        }

        Commands::Rot => {
            let r = hardware_rot::detect();
            match serde_json::to_string_pretty(&r) {
                Ok(j)  => println!("{j}"),
                Err(e) => eprintln!("error serialising root-of-trust: {e}"),
            }
        }

        Commands::Gui { port } => {
            print_banner();
            if let Err(e) = gui::start_server_idle(port).await {
                eprintln!("\n{} {}", "GUI server failed:".red(), e);
                std::process::exit(1);
            }
        }

        Commands::Fingerprint => {
            let fp = licensing::fingerprint();
            match serde_json::to_string_pretty(&fp) {
                Ok(j) => println!("{j}"),
                Err(e) => {
                    eprintln!("error serialising fingerprint: {e}");
                    std::process::exit(1);
                }
            }
        }

        Commands::License(sub) => match sub {
            LicenseCommand::Show => match licensing::load_license() {
                Ok(Some(state)) => match serde_json::to_string_pretty(&state) {
                    Ok(j) => println!("{j}"),
                    Err(e) => {
                        eprintln!("error: {e}");
                        std::process::exit(1);
                    }
                },
                Ok(None) => println!("{{\"bound\": false}}"),
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            },
            LicenseCommand::Activate { key } => match licensing::activate_local(&key) {
                Ok(state) => {
                    let path = licensing::license_path().ok();
                    eprintln!(
                        "Bound to license_id={}{}",
                        state.license_id,
                        path.as_ref()
                            .map(|p| format!(" at {}", p.display()))
                            .unwrap_or_default()
                    );
                    eprintln!(
                        "Phase 1: local-only binding (no server signature). Fingerprint source: {} ({})",
                        state.fingerprint.host_id_source,
                        state.fingerprint.root_of_trust.kind.as_str()
                    );
                }
                Err(e) => {
                    eprintln!("activate failed: {e}");
                    std::process::exit(1);
                }
            },
            LicenseCommand::Deactivate => match licensing::remove_license() {
                Ok(true) => eprintln!("License removed."),
                Ok(false) => eprintln!("No license file to remove."),
                Err(e) => {
                    eprintln!("deactivate failed: {e}");
                    std::process::exit(1);
                }
            },
            LicenseCommand::Verify => match licensing::verify_binding() {
                Ok(true) => eprintln!("OK — current hardware fingerprint matches stored license."),
                Ok(false) => {
                    eprintln!(
                        "MISMATCH — current hardware fingerprint differs from the one stored at activation."
                    );
                    std::process::exit(2);
                }
                Err(e) => {
                    eprintln!("verify failed: {e}");
                    std::process::exit(1);
                }
            },
        },
    }
}

fn print_banner() {
    eprintln!(
        "{}",
        r#"
   ___  _   _ __      __ ___  ___
  / __|| | | |\ \    / /| __|| _ \
 | (__ | |_| | \ \/\/ / | _| | _ \
  \___| \__, |  \_/\_/  |___||___/
        |___/
"#
        .purple()
    );
    eprintln!(
        "  {} v{} — {}",
        "cyweb".purple().bold(),
        env!("CARGO_PKG_VERSION"),
        "Cybrium AI Web Scanner".dimmed()
    );
    eprintln!();
}
