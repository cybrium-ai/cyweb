//! Self-service account provisioning + cross-account IDOR.
//!
//! Historically cyweb could only authenticate with operator-supplied
//! credentials (`form_login.rs`) and held a single session for the
//! whole scan. That left two gaps a real DAST needs to close:
//!
//! 1. **Authenticated surface without credentials.** Most public web
//!    apps let anyone register. If the scanner can register its own
//!    throwaway account it reaches the logged-in surface (dashboards,
//!    profile pages, APIs) that an anonymous crawl never sees — the
//!    operator doesn't have to mint and hand over a test login.
//!
//! 2. **Horizontal access control (IDOR / BOLA).** The single most
//!    common real-world API bug: user B can read user A's objects by
//!    guessing/borrowing A's resource ids. Proving it needs *two*
//!    accounts under the scanner's control — register account A,
//!    collect the resources A can see, then re-request them as account
//!    B and check whether B gets A's data back.
//!
//! Everything here is read-only for the confirmation step (GET only,
//! never a destructive verb), rate-limit aware, probe-capped, and
//! fails safe: if no signup surface exists the caller falls back to an
//! ordinary unauthenticated scan. No path panics.

use crate::scanner::RateLimiter;
use crate::signatures::{Finding, Severity};
use rand::Rng;
use reqwest::Client;
use scraper::{Html, Selector};
use std::collections::HashSet;
use std::time::Duration;
use tracing::{debug, info};

/// How a registration request is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentType {
    /// `application/x-www-form-urlencoded` — a classic HTML `<form>`.
    FormEncoded,
    /// `application/json` — a JSON registration API.
    Json,
}

/// A detected signup surface: where to register and what the fields
/// are called.
#[derive(Debug, Clone)]
pub struct SignupForm {
    /// Absolute URL the registration request is sent to.
    pub endpoint: String,
    /// HTTP method (almost always POST).
    pub method: String,
    pub content_type: ContentType,
    /// Field name that takes a username, when the form has one.
    pub username_field: Option<String>,
    /// Field name that takes an email, when the form has one.
    pub email_field: Option<String>,
    /// Field name that takes the password. Required — a form with no
    /// password field is not a registration form.
    pub password_field: String,
    /// Confirm-password field, when the form repeats the password.
    pub confirm_field: Option<String>,
    /// Hidden fields (CSRF tokens etc.) to echo back verbatim.
    pub extra_fields: Vec<(String, String)>,
}

/// Randomly-generated throwaway credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountCreds {
    pub username: String,
    pub email: String,
    pub password: String,
}

/// A provisioned account: its credentials plus whatever live session
/// the registration (or a follow-up login) handed back.
#[derive(Debug, Clone)]
pub struct ProvisionedAccount {
    pub creds: AccountCreds,
    /// `name=value; name2=value2` cookie string, empty when none.
    pub cookies: String,
    /// Bearer/API token lifted from a JSON registration response.
    pub bearer: Option<String>,
    /// True when we captured a usable session (cookie or token).
    pub authenticated: bool,
}

impl ProvisionedAccount {
    /// The identity marker most likely to appear inside this account's
    /// own resources — used to decide, during the IDOR probe, whether
    /// another account is seeing *this* account's data.
    pub fn marker(&self) -> &str {
        &self.creds.username
    }
}

/// Result of a provisioning run.
pub struct ProvisionOutcome {
    pub accounts: Vec<ProvisionedAccount>,
    pub findings: Vec<Finding>,
}

/// HTML-ish registration paths worth a GET + form parse.
const SIGNUP_HTML_PATHS: &[&str] = &[
    "/register",
    "/signup",
    "/sign-up",
    "/account/register",
    "/accounts/register",
    "/users/new",
    "/auth/register",
    "/join",
];

/// API-ish registration paths that usually only answer POST + JSON.
const SIGNUP_API_PATHS: &[&str] = &[
    "/api/register",
    "/api/signup",
    "/api/users",
    "/api/auth/register",
    "/api/v1/register",
    "/api/v1/users",
    "/users",
];

/// Top-level orchestration: detect a signup surface and, if found,
/// register `n` throwaway accounts. Safe to call unconditionally —
/// returns an empty outcome (and a fall-back-to-anonymous posture)
/// when no signup surface is discovered.
pub async fn auto_provision(
    client: &Client,
    target: &str,
    n: usize,
    override_url: Option<&str>,
    crawled_urls: &[String],
) -> ProvisionOutcome {
    let n = n.max(1);
    let form = match detect_signup(client, target, override_url, crawled_urls).await {
        Some(f) => f,
        None => {
            info!("account_provision: no signup surface found — staying anonymous");
            return ProvisionOutcome { accounts: Vec::new(), findings: Vec::new() };
        }
    };
    info!(
        "account_provision: signup surface at {} ({:?}, method {})",
        form.endpoint, form.content_type, form.method
    );
    provision_accounts(client, target, &form, n).await
}

/// Detect the registration surface. Order of preference: an explicit
/// operator override, then a parseable HTML form at a common path or a
/// registration-looking crawled URL, then a JSON API endpoint.
pub async fn detect_signup(
    client: &Client,
    target: &str,
    override_url: Option<&str>,
    crawled_urls: &[String],
) -> Option<SignupForm> {
    let base = normalize(target);

    // 1. Operator override — try to parse it as an HTML form first; if
    //    that fails treat it as a JSON API endpoint with default fields.
    if let Some(ov) = override_url {
        let ov_abs = resolve(&base, ov).unwrap_or_else(|| ov.to_string());
        if let Some(body) = fetch_text(client, &ov_abs).await {
            if let Some(f) = parse_signup_form(&body, &ov_abs) {
                return Some(f);
            }
        }
        return Some(json_signup(&ov_abs));
    }

    // 2. Common HTML registration pages.
    for path in SIGNUP_HTML_PATHS {
        let url = format!("{}{}", base, path);
        if let Some(body) = fetch_text(client, &url).await {
            if let Some(f) = parse_signup_form(&body, &url) {
                return Some(f);
            }
        }
    }

    // 3. Registration-looking URLs the spider already surfaced (capped).
    for url in crawled_urls.iter().filter(|u| looks_like_signup_path(u)).take(10) {
        if let Some(body) = fetch_text(client, url).await {
            if let Some(f) = parse_signup_form(&body, url) {
                return Some(f);
            }
        }
    }

    // 4. JSON API endpoints — we can't introspect their schema, so we
    //    probe for existence (a GET that is NOT a hard 404 is a hint the
    //    route is there and simply wants a POST) and fall back to the
    //    conventional {username,email,password} body shape.
    for path in SIGNUP_API_PATHS {
        let url = format!("{}{}", base, path);
        if api_endpoint_present(client, &url).await {
            return Some(json_signup(&url));
        }
    }

    None
}

/// Register `n` accounts against a detected form. Always returns the
/// accounts it managed to create (possibly fewer than `n`, possibly
/// zero) plus any findings worth surfacing.
pub async fn provision_accounts(
    client: &Client,
    target: &str,
    form: &SignupForm,
    n: usize,
) -> ProvisionOutcome {
    // Generate all credentials up front in a tight scope so the
    // non-Send `ThreadRng` is never held across an await point (keeps
    // the whole scan future `Send`, which the GUI's boxed future needs).
    let creds_list: Vec<AccountCreds> = {
        let mut rng = rand::thread_rng();
        (0..n).map(|_| generate_account(&mut rng)).collect()
    };
    let mut accounts: Vec<ProvisionedAccount> = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();

    for creds in &creds_list {
        match register_once(client, target, form, creds).await {
            Some(acct) => accounts.push(acct),
            None => debug!("account_provision: registration attempt failed for {}", creds.username),
        }
    }

    let authed = accounts.iter().filter(|a| a.authenticated).count();
    if !accounts.is_empty() {
        findings.push(Finding {
            id: "CYWEB-REG-001".into(),
            title: "Self-service account registration is open".into(),
            severity: Severity::Info,
            category: "Authentication".into(),
            description:
                "The application lets an unauthenticated visitor create accounts with no \
                 operator approval. This is often intended, but it also hands an attacker a \
                 foothold on the authenticated surface and the account pool needed for \
                 horizontal access-control testing. Confirm that rate-limiting, email \
                 verification, and abuse controls are in place."
                    .into(),
            evidence: format!(
                "Registered {} throwaway account(s) at {}; {} received a working session \
                 immediately.",
                accounts.len(),
                redact_url(&form.endpoint),
                authed,
            ),
            url: form.endpoint.clone(),
            cwe: Some("CWE-306".into()),
            remediation:
                "Require email/phone verification before the account is usable, rate-limit \
                 registration per source, and consider CAPTCHA or approval for sensitive apps."
                    .into(),
            vuln_class: None,
        });

        // Immediate authenticated session with no verification step is
        // worth calling out on its own.
        if authed > 0 {
            findings.push(Finding {
                id: "CYWEB-REG-002".into(),
                title: "Registration grants an authenticated session without verification".into(),
                severity: Severity::Low,
                category: "Authentication".into(),
                description:
                    "A freshly-registered account was handed a live session (cookie or token) in \
                     the registration response itself, i.e. before any email/phone verification. \
                     An attacker can script unlimited usable accounts."
                        .into(),
                evidence: format!(
                    "{} of {} registrations returned a usable session at {}.",
                    authed,
                    accounts.len(),
                    redact_url(&form.endpoint),
                ),
                url: form.endpoint.clone(),
                cwe: Some("CWE-287".into()),
                remediation:
                    "Gate session issuance behind a verification step, or issue only an \
                     unprivileged pending session until verification completes."
                        .into(),
                vuln_class: None,
            });
        }
    }

    ProvisionOutcome { accounts, findings }
}

/// Perform one registration and capture whatever session comes back.
/// Falls back to `form_login` when registration succeeds but hands no
/// session directly.
async fn register_once(
    client: &Client,
    target: &str,
    form: &SignupForm,
    creds: &AccountCreds,
) -> Option<ProvisionedAccount> {
    let resp = match form.content_type {
        ContentType::FormEncoded => {
            let mut params: Vec<(String, String)> = Vec::new();
            if let Some(uf) = &form.username_field {
                params.push((uf.clone(), creds.username.clone()));
            }
            if let Some(ef) = &form.email_field {
                params.push((ef.clone(), creds.email.clone()));
            }
            params.push((form.password_field.clone(), creds.password.clone()));
            if let Some(cf) = &form.confirm_field {
                params.push((cf.clone(), creds.password.clone()));
            }
            params.extend(form.extra_fields.iter().cloned());
            if form.method.eq_ignore_ascii_case("GET") {
                client.get(&form.endpoint).query(&params).send().await
            } else {
                client.post(&form.endpoint).form(&params).send().await
            }
        }
        ContentType::Json => {
            let body = serde_json::json!({
                form.username_field.clone().unwrap_or_else(|| "username".into()): creds.username,
                form.email_field.clone().unwrap_or_else(|| "email".into()): creds.email,
                form.password_field.clone(): creds.password,
            });
            client.post(&form.endpoint).json(&body).send().await
        }
    };

    let resp = match resp {
        Ok(r) => r,
        Err(e) => {
            debug!("account_provision: registration request failed: {e}");
            return None;
        }
    };

    let status = resp.status();
    let cookies = collect_cookies(resp.headers());
    let body = resp.text().await.unwrap_or_default();
    let bearer = extract_token(&body);

    // Registration is considered to have *worked* when the server
    // didn't reject it outright. 2xx, or a redirect away from the
    // signup page, both count. A 4xx (validation error, duplicate) does
    // not.
    let looks_ok = status.is_success() || status.is_redirection();
    if !looks_ok {
        debug!(
            "account_provision: registration for {} returned HTTP {}",
            creds.username, status
        );
        return None;
    }

    // If registration handed back a session, we're done. Otherwise try
    // a conventional form login with the creds we just registered.
    if !cookies.is_empty() || bearer.is_some() {
        return Some(ProvisionedAccount {
            creds: creds.clone(),
            cookies,
            bearer,
            authenticated: true,
        });
    }

    let login = crate::form_login::form_login(
        client,
        target,
        &creds.username,
        &creds.password,
        None,
    )
    .await;
    if login.success && !login.cookies.is_empty() {
        Some(ProvisionedAccount {
            creds: creds.clone(),
            cookies: login.cookies,
            bearer: None,
            authenticated: true,
        })
    } else {
        // Account may exist but we couldn't get a session (email
        // verification, etc.). Keep it, flagged unauthenticated, so the
        // caller knows a signup surface exists even if IDOR can't run.
        Some(ProvisionedAccount {
            creds: creds.clone(),
            cookies: String::new(),
            bearer: None,
            authenticated: false,
        })
    }
}

// ───────────────────────────── IDOR ─────────────────────────────────

/// A single response reduced to the bits the IDOR oracle cares about.
#[derive(Debug, Clone)]
pub struct ProbeResp {
    pub status: u16,
    pub body: String,
}

/// IDOR confirmation verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdorVerdict {
    /// Account B provably retrieved account A's data.
    Confirmed,
    /// Account B got back A's exact content but without an identity
    /// marker to clinch it — strong signal, lower confidence.
    Likely,
    /// No horizontal access demonstrated.
    NotConfirmed,
}

/// Cross-account IDOR probe. As account A, collect resource references
/// from A's authenticated surface; as account B, re-request them and
/// decide whether B saw A's data. GET only, rate-limit aware,
/// probe-capped. Needs at least two authenticated accounts.
pub async fn idor_probe(
    timeout_secs: u64,
    rate_limit: u32,
    accounts: &[ProvisionedAccount],
    target: &str,
    crawled_urls: &[String],
    max_probes: usize,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    let authed: Vec<&ProvisionedAccount> = accounts.iter().filter(|a| a.authenticated).collect();
    if authed.len() < 2 {
        debug!("account_provision: IDOR needs >=2 authenticated accounts, have {}", authed.len());
        return findings;
    }
    let (acct_a, acct_b) = (authed[0], authed[1]);

    // Dedicated cookieless client — we attach each account's session
    // explicitly per request so A and B never share a jar.
    let client = match Client::builder()
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            debug!("account_provision: IDOR client build failed: {e}");
            return findings;
        }
    };
    let limiter = RateLimiter::new(rate_limit);

    // ── Phase 1: as account A, gather candidate resource URLs. ───────
    let base = match url::Url::parse(&normalize(target)) {
        Ok(u) => u,
        Err(_) => return findings,
    };
    let mut candidates: HashSet<String> = HashSet::new();
    // Crawled URLs that already look like a specific resource are
    // candidates in their own right.
    for u in crawled_urls {
        if let Ok(parsed) = url::Url::parse(u) {
            if looks_like_resource(&parsed) {
                candidates.insert(u.clone());
            }
        }
    }
    // Plus references harvested from A's authenticated pages.
    let seed_pages: Vec<String> = std::iter::once(normalize(target))
        .chain(crawled_urls.iter().cloned())
        .take(15)
        .collect();
    for page in &seed_pages {
        if candidates.len() >= max_probes * 4 {
            break;
        }
        acquire(&limiter).await;
        if let Some(resp) = get_as(&client, page, acct_a).await {
            if resp.status == 200 {
                for r in extract_resource_refs(&resp.body, &base) {
                    candidates.insert(r);
                }
            }
        }
    }

    // ── Phase 2: as A then B, compare. ───────────────────────────────
    let mut probed = 0usize;
    for url in candidates {
        if probed >= max_probes {
            break;
        }
        acquire(&limiter).await;
        let resp_a = match get_as(&client, &url, acct_a).await {
            Some(r) => r,
            None => continue,
        };
        // Only interesting if A can actually see it and it carries A's
        // identity (otherwise there's no "A's private data" to leak).
        if resp_a.status != 200 || resp_a.body.len() < 16 {
            continue;
        }
        acquire(&limiter).await;
        let resp_b = match get_as(&client, &url, acct_b).await {
            Some(r) => r,
            None => continue,
        };
        probed += 1;

        let verdict = classify_idor(&resp_a, &resp_b, acct_a.marker(), acct_b.marker());
        match verdict {
            IdorVerdict::Confirmed | IdorVerdict::Likely => {
                let (sev, confidence) = match verdict {
                    IdorVerdict::Confirmed => (Severity::High, "confirmed"),
                    _ => (Severity::Medium, "likely"),
                };
                findings.push(Finding {
                    id: format!("CYWEB-IDOR-{:03}", findings.len() + 1),
                    title: "Insecure Direct Object Reference (horizontal access control)".into(),
                    severity: sev,
                    category: "Access Control".into(),
                    description:
                        "A second account was able to retrieve a resource that belongs to a \
                         different account by requesting the same URL. The server authorised the \
                         request on identity alone without checking ownership of the referenced \
                         object (IDOR / BOLA). Verified read-only with GET; no data was modified."
                            .into(),
                    evidence: format!(
                        "GET {} returned HTTP 200 for both accounts; account B's response \
                         carried account A's identity marker ({}). Confidence: {}.",
                        redact_url(&url),
                        redact_value(acct_a.marker()),
                        confidence,
                    ),
                    url: url.clone(),
                    cwe: Some("CWE-639".into()),
                    remediation:
                        "Enforce per-object authorisation on the server: check that the \
                         authenticated principal owns (or is explicitly granted access to) the \
                         referenced object before returning it. Prefer unguessable identifiers \
                         as defence in depth, never as the control itself."
                            .into(),
                    vuln_class: Some("idor".into()),
                });
            }
            IdorVerdict::NotConfirmed => {}
        }
    }

    info!("account_provision: IDOR probe examined {} resource(s)", probed);
    findings
}

/// The IDOR oracle. Pure so it can be unit-tested with synthetic
/// responses — no network. Decides whether B's response demonstrates
/// access to A's resource.
pub fn classify_idor(
    a: &ProbeResp,
    b: &ProbeResp,
    a_marker: &str,
    b_marker: &str,
) -> IdorVerdict {
    // A must actually be able to see its own resource.
    if a.status != 200 || a.body.is_empty() {
        return IdorVerdict::NotConfirmed;
    }
    // B must have been served the resource, not an error / login wall.
    if b.status != 200 || body_indicates_denied(&b.body) {
        return IdorVerdict::NotConfirmed;
    }

    let a_marker = a_marker.trim();
    let b_marker = b_marker.trim();

    // Clinching signal: A's identity marker shows up in B's response,
    // and it isn't just B's own marker coinciding.
    let b_sees_a_identity =
        !a_marker.is_empty() && b.body.contains(a_marker) && a_marker != b_marker;
    if b_sees_a_identity {
        return IdorVerdict::Confirmed;
    }

    // Corroborating signal: B received (near) identical content to A
    // for what the caller already determined is a *specific object*
    // reference (looks_like_resource gates the candidate set upstream,
    // so public pages that return the same body to everyone don't reach
    // here), and it is not B's own resource (B's marker absent). This is
    // deliberately a lower-confidence tier — without an identity marker
    // echoed in the body we cannot fully rule out a shared/public object,
    // hence Likely rather than Confirmed.
    let b_has_own = !b_marker.is_empty() && b.body.contains(b_marker);
    if !b_has_own && similarity(&a.body, &b.body) >= 0.90 {
        return IdorVerdict::Likely;
    }

    IdorVerdict::NotConfirmed
}

// ─────────────────────────── helpers ────────────────────────────────

/// Generate a unique-ish throwaway identity. `rng` is injected so tests
/// can seed it deterministically.
pub fn generate_account<R: Rng + ?Sized>(rng: &mut R) -> AccountCreds {
    const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    const PASS: &[u8] =
        b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*-_";

    let suffix: String = (0..12).map(|_| LOWER[rng.gen_range(0..LOWER.len())] as char).collect();
    let username = format!("cyweb_{suffix}");
    let email = format!("{username}@example.com");
    // Strong 20-char password drawn from a mixed alphabet.
    let password: String =
        (0..20).map(|_| PASS[rng.gen_range(0..PASS.len())] as char).collect();

    AccountCreds { username, email, password }
}

/// Parse a registration form out of an HTML body. Pure — no network.
/// Heuristic: a `<form>` that has a password field **and** at least one
/// email- or username-ish text field. A second password field is read
/// as the confirm-password field.
pub fn parse_signup_form(html: &str, page_url: &str) -> Option<SignupForm> {
    let doc = Html::parse_document(html);
    let form_sel = Selector::parse("form").ok()?;
    let input_sel = Selector::parse("input").ok()?;

    for form_el in doc.select(&form_sel) {
        let mut password_fields: Vec<String> = Vec::new();
        let mut email_field: Option<String> = None;
        let mut username_field: Option<String> = None;
        let mut extra_fields: Vec<(String, String)> = Vec::new();

        for input in form_el.select(&input_sel) {
            let itype = input.value().attr("type").unwrap_or("text").to_lowercase();
            let name = input.value().attr("name").unwrap_or("").to_string();
            let value = input.value().attr("value").unwrap_or("").to_string();
            if name.is_empty() {
                continue;
            }
            let name_l = name.to_lowercase();
            match itype.as_str() {
                "password" => password_fields.push(name),
                "email" => {
                    if email_field.is_none() {
                        email_field = Some(name);
                    }
                }
                "hidden" => extra_fields.push((name, value)),
                "text" | "" => {
                    if email_field.is_none() && name_l.contains("email") {
                        email_field = Some(name);
                    } else if username_field.is_none()
                        && (name_l.contains("user")
                            || name_l.contains("login")
                            || name_l == "name"
                            || name_l.contains("handle")
                            || name_l == "uid")
                    {
                        username_field = Some(name);
                    }
                }
                _ => {}
            }
        }

        // Must have a password and some identity field.
        if password_fields.is_empty() || (email_field.is_none() && username_field.is_none()) {
            continue;
        }

        let password_field = password_fields[0].clone();
        let confirm_field = password_fields.get(1).cloned();

        let action_raw = form_el.value().attr("action").unwrap_or("");
        let endpoint = if action_raw.is_empty() {
            page_url.to_string()
        } else {
            resolve_page(page_url, action_raw).unwrap_or_else(|| page_url.to_string())
        };
        let method = form_el.value().attr("method").unwrap_or("POST").to_string();

        return Some(SignupForm {
            endpoint,
            method,
            content_type: ContentType::FormEncoded,
            username_field,
            email_field,
            password_field,
            confirm_field,
            extra_fields,
        });
    }
    None
}

/// Pull resource-reference URLs out of a response body (HTML or JSON).
/// Keeps only URLs that look like they address a *specific* object
/// (numeric id segment, UUID, or an id-ish query parameter) and drops
/// static assets. Pure — no network.
pub fn extract_resource_refs(body: &str, base: &url::Url) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    // Quoted attribute/string values: href/src/action="...", plus any
    // JSON string that is a URL or an absolute path.
    let attr_re = match regex::Regex::new(r#"(?:href|src|action)\s*=\s*["']([^"']+)["']"#) {
        Ok(r) => r,
        Err(_) => return out,
    };
    let quoted_re = match regex::Regex::new(r#"["'](https?://[^"'\s<>]+|/[^"'\s<>]+)["']"#) {
        Ok(r) => r,
        Err(_) => return out,
    };

    let push = |raw: &str, out: &mut Vec<String>, seen: &mut HashSet<String>| {
        if is_static_asset(raw) {
            return;
        }
        if let Ok(abs) = base.join(raw) {
            if !matches!(abs.scheme(), "http" | "https") {
                return;
            }
            if looks_like_resource(&abs) {
                let s = abs.to_string();
                if seen.insert(s.clone()) {
                    out.push(s);
                }
            }
        }
    };

    for cap in attr_re.captures_iter(body) {
        if let Some(m) = cap.get(1) {
            push(m.as_str(), &mut out, &mut seen);
        }
    }
    for cap in quoted_re.captures_iter(body) {
        if let Some(m) = cap.get(1) {
            push(m.as_str(), &mut out, &mut seen);
        }
    }
    out
}

/// True when a URL addresses a specific object — numeric path segment,
/// UUID path segment, or an id-ish query parameter with a value.
pub fn looks_like_resource(u: &url::Url) -> bool {
    let uuid_re = regex::Regex::new(
        r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    );
    if let Some(segs) = u.path_segments() {
        for seg in segs {
            if !seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit()) {
                return true;
            }
            if let Ok(ref re) = uuid_re {
                if re.is_match(seg) {
                    return true;
                }
            }
        }
    }
    for (k, v) in u.query_pairs() {
        if v.is_empty() {
            continue;
        }
        let k = k.to_lowercase();
        if k == "id"
            || k.ends_with("_id")
            || k.ends_with("id")
            || k == "uid"
            || k == "user"
            || k == "account"
            || k.starts_with("doc")
            || k.starts_with("file")
            || k.starts_with("order")
        {
            return true;
        }
    }
    false
}

/// Jaccard similarity over whitespace tokens, capped so huge bodies
/// don't blow up. 0.0 (nothing in common) … 1.0 (identical token sets).
pub fn similarity(a: &str, b: &str) -> f64 {
    const CAP: usize = 4000;
    let sa: HashSet<&str> = a.split_whitespace().take(CAP).collect();
    let sb: HashSet<&str> = b.split_whitespace().take(CAP).collect();
    if sa.is_empty() && sb.is_empty() {
        return 1.0;
    }
    if sa.is_empty() || sb.is_empty() {
        return 0.0;
    }
    let inter = sa.intersection(&sb).count() as f64;
    let union = sa.union(&sb).count() as f64;
    if union == 0.0 {
        0.0
    } else {
        inter / union
    }
}

/// Body substrings that mean "you were denied / not logged in."
fn body_indicates_denied(body: &str) -> bool {
    const DENIED: &[&str] = &[
        "access denied",
        "forbidden",
        "not authorized",
        "not authorised",
        "unauthorized",
        "unauthorised",
        "permission denied",
        "please log in",
        "please sign in",
        "login required",
        "authentication required",
        "you do not have access",
    ];
    let b = body.to_lowercase();
    DENIED.iter().any(|s| b.contains(s))
}

/// Build a JSON-API signup descriptor with conventional field names.
fn json_signup(endpoint: &str) -> SignupForm {
    SignupForm {
        endpoint: endpoint.to_string(),
        method: "POST".into(),
        content_type: ContentType::Json,
        username_field: Some("username".into()),
        email_field: Some("email".into()),
        password_field: "password".into(),
        confirm_field: None,
        extra_fields: Vec::new(),
    }
}

/// Lightweight existence probe for an API route: a GET that doesn't hard
/// 404 is a hint the route exists and simply wants a different verb.
async fn api_endpoint_present(client: &Client, url: &str) -> bool {
    match client.get(url).send().await {
        Ok(r) => {
            let s = r.status().as_u16();
            // 404 / 410 → absent. Anything else (200/401/403/405/400…)
            // suggests the route is wired up.
            s != 404 && s != 410
        }
        Err(_) => false,
    }
}

/// Fetch a URL as text, swallowing all errors into None.
async fn fetch_text(client: &Client, url: &str) -> Option<String> {
    let resp = client.get(url).send().await.ok()?;
    if resp.status().as_u16() == 404 {
        return None;
    }
    resp.text().await.ok()
}

/// GET a URL with a specific account's session attached.
async fn get_as(client: &Client, url: &str, acct: &ProvisionedAccount) -> Option<ProbeResp> {
    let mut req = client.get(url);
    if !acct.cookies.is_empty() {
        req = req.header("Cookie", &acct.cookies);
    }
    if let Some(tok) = &acct.bearer {
        req = req.header("Authorization", format!("Bearer {tok}"));
    }
    let resp = req.send().await.ok()?;
    let status = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    Some(ProbeResp { status, body })
}

/// Collect `name=value` cookie pairs from Set-Cookie headers.
fn collect_cookies(headers: &reqwest::header::HeaderMap) -> String {
    headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|v| v.split(';').next().unwrap_or("").to_string())
        .filter(|c| !c.is_empty())
        .collect::<Vec<_>>()
        .join("; ")
}

/// Look for an auth token in a JSON registration response. Shallow scan
/// of common key names at the top level and under `data`/`user`.
fn extract_token(body: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    const KEYS: &[&str] = &[
        "token",
        "access_token",
        "accessToken",
        "jwt",
        "id_token",
        "api_key",
        "apiKey",
        "session_token",
        "sessionToken",
    ];
    let scan = |obj: &serde_json::Value| -> Option<String> {
        for k in KEYS {
            if let Some(s) = obj.get(*k).and_then(|x| x.as_str()) {
                if !s.is_empty() {
                    return Some(s.to_string());
                }
            }
        }
        None
    };
    scan(&v)
        .or_else(|| v.get("data").and_then(scan))
        .or_else(|| v.get("user").and_then(scan))
}

/// Registration-looking path heuristic for crawled URLs.
fn looks_like_signup_path(u: &str) -> bool {
    let l = u.to_lowercase();
    l.contains("regist") || l.contains("signup") || l.contains("sign-up") || l.contains("/join")
}

/// Static-asset extensions we never treat as a resource reference.
fn is_static_asset(raw: &str) -> bool {
    let lower = raw.split(['?', '#']).next().unwrap_or(raw).to_lowercase();
    const EXT: &[&str] = &[
        ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
        ".ttf", ".eot", ".map", ".webp", ".mp4", ".pdf",
    ];
    EXT.iter().any(|e| lower.ends_with(e))
}

/// Redact an identity marker for evidence output (keep it recognisable
/// to the operator, don't print it verbatim).
fn redact_value(s: &str) -> String {
    let s = s.trim();
    if s.len() <= 4 {
        return "***".into();
    }
    format!("{}***{}", &s[..2], &s[s.len() - 2..])
}

/// Redact query values from a URL in evidence, keeping the path shape.
fn redact_url(u: &str) -> String {
    match u.split_once('?') {
        Some((base, _)) => format!("{base}?<redacted>"),
        None => u.to_string(),
    }
}

/// Normalise a target the way the scanner does (scheme default, no
/// trailing slash). Local copy to keep this module self-contained.
fn normalize(url: &str) -> String {
    let u = if !url.starts_with("http://") && !url.starts_with("https://") {
        format!("https://{url}")
    } else {
        url.to_string()
    };
    u.trim_end_matches('/').to_string()
}

/// Resolve `href` against a base target string.
fn resolve(base: &str, href: &str) -> Option<String> {
    url::Url::parse(base).ok()?.join(href).ok().map(|u| u.to_string())
}

/// Resolve `href` against a full page URL string.
fn resolve_page(page_url: &str, href: &str) -> Option<String> {
    url::Url::parse(page_url).ok()?.join(href).ok().map(|u| u.to_string())
}

/// Acquire a rate-limit permit when a limiter is configured.
async fn acquire(limiter: &Option<RateLimiter>) {
    if let Some(l) = limiter {
        l.acquire().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    // ── signup-form detection ────────────────────────────────────────

    #[test]
    fn detects_registration_form_positive() {
        let html = r#"
            <html><body>
            <form action="/account/create" method="post">
                <input type="text" name="username" />
                <input type="email" name="email" />
                <input type="password" name="password" />
                <input type="password" name="password_confirm" />
                <input type="hidden" name="csrf" value="tok123" />
                <button>Register</button>
            </form>
            </body></html>
        "#;
        let f = parse_signup_form(html, "https://app.example.com/register")
            .expect("should detect a registration form");
        assert_eq!(f.endpoint, "https://app.example.com/account/create");
        assert_eq!(f.content_type, ContentType::FormEncoded);
        assert_eq!(f.username_field.as_deref(), Some("username"));
        assert_eq!(f.email_field.as_deref(), Some("email"));
        assert_eq!(f.password_field, "password");
        assert_eq!(f.confirm_field.as_deref(), Some("password_confirm"));
        assert_eq!(f.extra_fields, vec![("csrf".to_string(), "tok123".to_string())]);
    }

    #[test]
    fn detects_email_only_registration_form() {
        // No username field, but email + password is still a signup form.
        let html = r#"
            <form method="post" action="/signup">
                <input type="email" name="user_email" />
                <input type="password" name="pwd" />
            </form>
        "#;
        let f = parse_signup_form(html, "https://x.test/signup").expect("email+password is a form");
        assert_eq!(f.email_field.as_deref(), Some("user_email"));
        assert!(f.username_field.is_none());
        assert_eq!(f.password_field, "pwd");
        assert!(f.confirm_field.is_none());
    }

    #[test]
    fn rejects_login_form_without_identity_field_as_not_signup() {
        // A lone password field (e.g. an unlock form) is NOT a signup form.
        let html = r#"
            <form method="post" action="/unlock">
                <input type="password" name="password" />
            </form>
        "#;
        assert!(parse_signup_form(html, "https://x.test/unlock").is_none());
    }

    #[test]
    fn rejects_search_form_as_not_signup() {
        let html = r#"
            <form method="get" action="/search">
                <input type="text" name="q" />
                <button>Search</button>
            </form>
        "#;
        assert!(parse_signup_form(html, "https://x.test/").is_none());
    }

    // ── randomized-account uniqueness ────────────────────────────────

    #[test]
    fn generated_accounts_are_unique_and_well_formed() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut usernames = HashSet::new();
        let mut emails = HashSet::new();
        let mut passwords = HashSet::new();
        for _ in 0..500 {
            let a = generate_account(&mut rng);
            assert!(a.username.starts_with("cyweb_"));
            assert!(a.email.contains('@'));
            assert!(a.email.starts_with(&a.username));
            assert_eq!(a.password.len(), 20);
            assert!(usernames.insert(a.username), "duplicate username generated");
            assert!(emails.insert(a.email));
            passwords.insert(a.password);
        }
        assert_eq!(usernames.len(), 500);
        // Passwords should overwhelmingly differ too.
        assert!(passwords.len() > 490, "passwords not sufficiently random");
    }

    // ── IDOR comparison logic ────────────────────────────────────────

    fn resp(status: u16, body: &str) -> ProbeResp {
        ProbeResp { status, body: body.to_string() }
    }

    #[test]
    fn idor_confirmed_when_b_sees_a_identity() {
        // A's resource shows A's username; B requesting the same URL
        // gets A's data back verbatim.
        let a = resp(200, r#"{"owner":"cyweb_alice","balance":"1000"}"#);
        let b = resp(200, r#"{"owner":"cyweb_alice","balance":"1000"}"#);
        assert_eq!(
            classify_idor(&a, &b, "cyweb_alice", "cyweb_bob"),
            IdorVerdict::Confirmed
        );
    }

    #[test]
    fn idor_not_confirmed_when_b_denied() {
        let a = resp(200, r#"{"owner":"cyweb_alice"}"#);
        let b = resp(403, "Access denied");
        assert_eq!(
            classify_idor(&a, &b, "cyweb_alice", "cyweb_bob"),
            IdorVerdict::NotConfirmed
        );
    }

    #[test]
    fn idor_not_confirmed_when_b_sees_own_data() {
        // Same endpoint, but B gets B's own record — correct behaviour.
        let a = resp(200, r#"{"owner":"cyweb_alice","balance":"1000"}"#);
        let b = resp(200, r#"{"owner":"cyweb_bob","balance":"5"}"#);
        assert_eq!(
            classify_idor(&a, &b, "cyweb_alice", "cyweb_bob"),
            IdorVerdict::NotConfirmed
        );
    }

    #[test]
    fn idor_not_confirmed_when_b_gets_login_wall() {
        let a = resp(200, r#"{"owner":"cyweb_alice"}"#);
        let b = resp(200, "<html><body>Please log in to continue</body></html>");
        assert_eq!(
            classify_idor(&a, &b, "cyweb_alice", "cyweb_bob"),
            IdorVerdict::NotConfirmed
        );
    }

    #[test]
    fn idor_likely_on_identical_content_without_marker() {
        // No usable identity marker echoed, but B got A's exact content
        // and it is not B's own (B's marker absent) → Likely.
        let doc = "Quarterly report figures: revenue up, margins stable, headcount flat, \
                   roadmap on track, risks nominal across every tracked workstream.";
        let a = resp(200, doc);
        let b = resp(200, doc);
        assert_eq!(
            classify_idor(&a, &b, "cyweb_alice", "cyweb_bob"),
            IdorVerdict::Likely
        );
    }

    #[test]
    fn idor_not_confirmed_when_a_cannot_see_resource() {
        let a = resp(404, "");
        let b = resp(200, "whatever");
        assert_eq!(
            classify_idor(&a, &b, "cyweb_alice", "cyweb_bob"),
            IdorVerdict::NotConfirmed
        );
    }

    // ── resource-reference extraction ────────────────────────────────

    #[test]
    fn extracts_id_bearing_urls_and_skips_static() {
        let base = url::Url::parse("https://app.example.com/dashboard").unwrap();
        let body = r#"
            <a href="/users/42">profile</a>
            <a href="/api/orders/7">order</a>
            <a href="/docs/550e8400-e29b-41d4-a716-446655440000">doc</a>
            <a href="/account?doc_id=99">export</a>
            <a href="/about">about</a>
            <script src="/static/app.js"></script>
            <img src="/img/logo.png" />
        "#;
        let refs = extract_resource_refs(body, &base);
        assert!(refs.iter().any(|r| r.ends_with("/users/42")));
        assert!(refs.iter().any(|r| r.ends_with("/api/orders/7")));
        assert!(refs.iter().any(|r| r.contains("550e8400-e29b-41d4")));
        assert!(refs.iter().any(|r| r.contains("doc_id=99")));
        // Non-resource + static assets excluded.
        assert!(!refs.iter().any(|r| r.ends_with("/about")));
        assert!(!refs.iter().any(|r| r.ends_with("app.js")));
        assert!(!refs.iter().any(|r| r.ends_with("logo.png")));
    }

    #[test]
    fn extracts_from_json_body() {
        let base = url::Url::parse("https://api.example.com/").unwrap();
        let body = r#"{"self":"/api/v1/users/1001","avatar":"/static/a.png","next":"/api/v1/users/1002"}"#;
        let refs = extract_resource_refs(body, &base);
        assert!(refs.iter().any(|r| r.ends_with("/api/v1/users/1001")));
        assert!(refs.iter().any(|r| r.ends_with("/api/v1/users/1002")));
        assert!(!refs.iter().any(|r| r.ends_with("a.png")));
    }

    #[test]
    fn looks_like_resource_numeric_uuid_and_query() {
        assert!(looks_like_resource(&url::Url::parse("https://x/users/5").unwrap()));
        assert!(looks_like_resource(
            &url::Url::parse("https://x/a/550e8400-e29b-41d4-a716-446655440000").unwrap()
        ));
        assert!(looks_like_resource(&url::Url::parse("https://x/export?order_id=9").unwrap()));
        assert!(!looks_like_resource(&url::Url::parse("https://x/about/team").unwrap()));
        assert!(!looks_like_resource(&url::Url::parse("https://x/?q=hello").unwrap()));
    }

    #[test]
    fn redaction_hides_values() {
        assert_eq!(redact_value("cyweb_alice"), "cy***ce");
        assert_eq!(redact_value("abc"), "***");
        assert_eq!(redact_url("https://x/users/42?token=secret"), "https://x/users/42?<redacted>");
    }
}
