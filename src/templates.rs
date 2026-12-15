//! Advanced template engine — multi-step requests, extractors, matcher DSL.
//!
//! Templates define a sequence of HTTP requests with extractors that pull
//! values from responses and feed them into subsequent requests. Matchers
//! support AND/OR logic, regex, status, size, word, binary, and DSL
//! conditions. Compatible with the broad community template-YAML schema
//! (see `cyweb convert-templates`).
//!
//! Templates are loaded from `templates/` (embedded) or `~/.cyweb/templates/`.

use crate::signatures::{Finding, Severity};
use colored::Colorize;
use futures::stream::{self, StreamExt};
use regex::Regex;
use reqwest::Client;
use serde::Deserialize;
use std::collections::HashMap;

// ── Template schema ──────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Clone)]
pub struct Template {
    pub id: String,
    pub info: TemplateInfo,
    #[serde(default)]
    pub variables: HashMap<String, String>,
    #[serde(default)]
    pub requests: Vec<RequestStep>,
    /// DNS protocol checks.
    #[serde(default)]
    pub dns: Vec<DnsStep>,
    /// Raw TCP checks.
    #[serde(default)]
    pub tcp: Vec<TcpStep>,
    /// v0.8.4 — workflow chaining. Templates with this block don't
    /// have their own `requests:` — they reference other templates
    /// by path / tag and conditionally fire subtemplates when the
    /// parent matches.
    #[serde(default)]
    pub workflows: Vec<WorkflowStep>,
}

impl Template {
    /// Returns the template ID with any legacy third-party-converter
    /// prefix stripped, suitable for user-facing display (reports,
    /// CLI output). Templates converted by an older `cyweb
    /// convert-nuclei` flow carry a "nuclei-" prefix in their `id`
    /// field; emitting that string in user-visible output leaks the
    /// upstream tool name. The on-disk storage keeps the raw `id`
    /// (we don't rewrite the disk format); display sites must call
    /// this helper instead of touching `self.id` directly.
    pub fn display_id(&self) -> &str {
        self.id.strip_prefix("nuclei-").unwrap_or(&self.id)
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct WorkflowStep {
    /// Path to a referenced template, relative to the templates
    /// root. Mutually exclusive with `tags`.
    #[serde(default)]
    pub template: String,
    /// Tag selector — fire any template whose tag list contains
    /// any of these. Mutually exclusive with `template`.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Match conditions that gate subtemplates. Empty = always
    /// fire subtemplates if the parent ran (regardless of match).
    #[serde(default)]
    pub matchers: Vec<WorkflowMatcher>,
    /// Nested workflow steps that only fire when this step's
    /// matchers fire.
    #[serde(default)]
    pub subtemplates: Vec<WorkflowStep>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct WorkflowMatcher {
    pub name: String,
    /// "and" / "or" — how subtemplates are gated.
    #[serde(default = "default_condition")]
    pub condition: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct TemplateInfo {
    pub name: String,
    pub severity: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub reference: Vec<String>,
    #[serde(default)]
    pub cwe: Vec<String>,
    #[serde(default)]
    pub remediation: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct RequestStep {
    /// HTTP method (GET, POST, PUT, DELETE, etc.)
    #[serde(default = "default_method")]
    pub method: String,
    /// Path(s) to test — supports {{BaseURL}} and {{extracted_var}} placeholders.
    #[serde(default)]
    pub path: Vec<String>,
    /// Raw HTTP request body.
    #[serde(default)]
    pub body: String,
    /// Extra headers.
    #[serde(default)]
    pub headers: HashMap<String, String>,
    /// Matchers to evaluate against the response.
    #[serde(default)]
    pub matchers: Vec<Matcher>,
    /// How matchers combine: "and" (all must match) or "or" (any must match).
    #[serde(default = "default_condition")]
    pub matchers_condition: String,
    /// Extractors to pull values from the response.
    #[serde(default)]
    pub extractors: Vec<Extractor>,
    /// Redirect following for this step.
    #[serde(default = "default_true")]
    pub redirects: bool,
    /// Max redirects to follow.
    #[serde(default = "default_max_redirects")]
    pub max_redirects: u8,
    /// Cookie reuse from previous steps.
    #[serde(default = "default_true")]
    pub cookie_reuse: bool,
}

fn default_method() -> String { "GET".into() }
fn default_condition() -> String { "or".into() }
fn default_true() -> bool { true }
fn default_max_redirects() -> u8 { 10 }

#[derive(Debug, Deserialize, Clone)]
pub struct Matcher {
    /// Type: status, word, regex, size, binary, dsl
    #[serde(rename = "type")]
    pub matcher_type: String,
    /// Values to match against (interpretation depends on type).
    #[serde(default)]
    pub words: Vec<String>,
    /// Regex patterns.
    #[serde(default)]
    pub regex: Vec<String>,
    /// HTTP status codes.
    #[serde(default)]
    pub status: Vec<u16>,
    /// Response body size.
    #[serde(default)]
    pub size: Vec<usize>,
    /// Binary patterns (hex-encoded).
    #[serde(default)]
    pub binary: Vec<String>,
    /// DSL expressions (e.g., "status_code == 200 && contains(body, 'admin')").
    #[serde(default)]
    pub dsl: Vec<String>,
    /// Where to match: body, header, all (default: body).
    #[serde(default = "default_part")]
    pub part: String,
    /// Negate the match.
    #[serde(default)]
    pub negative: bool,
    /// Internal condition: and/or for multiple values within this matcher.
    #[serde(default = "default_condition")]
    pub condition: String,
    /// `internal: true` matchers gate a multi-step flow (and feed
    /// extractors) but must NEVER themselves emit a finding. Upstream
    /// templates mark their liveness/extraction steps this way; the
    /// reporting matcher is a separate, non-internal one. Honouring this
    /// flag is what stops an intermediate `status == 200` gate from being
    /// reported as a standalone vulnerability.
    #[serde(default)]
    pub internal: bool,
}

fn default_part() -> String { "body".into() }

#[derive(Debug, Deserialize, Clone)]
pub struct Extractor {
    /// Type: regex, kval (key-value from headers), json, xpath
    #[serde(rename = "type")]
    pub extractor_type: String,
    /// Name of the variable to store the extracted value.
    pub name: String,
    /// Regex patterns with capture groups.
    #[serde(default)]
    pub regex: Vec<String>,
    /// JSON path expressions.
    #[serde(default)]
    pub json: Vec<String>,
    /// Header names to extract values from.
    #[serde(default)]
    pub kval: Vec<String>,
    /// Which capture group to use (default: 0 = full match).
    #[serde(default)]
    pub group: usize,
    /// Where to extract from: body, header, all.
    #[serde(default = "default_part")]
    pub part: String,
    /// Internal: is this extractor just for variable setting (true) or also finding evidence (false)?
    #[serde(default = "default_true")]
    pub internal: bool,
}

#[derive(Debug, Deserialize, Clone)]
pub struct DnsStep {
    pub name: String,
    #[serde(rename = "type")]
    pub query_type: String,
    #[serde(default)]
    pub matchers: Vec<Matcher>,
    #[serde(default)]
    pub extractors: Vec<Extractor>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct TcpStep {
    pub host: String,
    #[serde(default)]
    pub data: String,
    #[serde(default)]
    pub matchers: Vec<Matcher>,
    #[serde(default)]
    pub extractors: Vec<Extractor>,
}

// ── Template loading ─────────────────────────────────────────────────────────

pub fn load_templates(extra_dir: Option<&str>) -> Vec<Template> {
    let mut templates = Vec::new();
    let mut sources: Vec<(String, usize)> = Vec::new();

    // Sprint v0.8.1 — image-baked templates take precedence. The
    // release image ships pre-converted templates at
    // /opt/cyweb/templates/ (refreshed by the nightly CI conversion
    // job — see .github/workflows/refresh-templates.yml). Operators
    // running cyweb from the binary can override the path via the
    // CYWEB_TEMPLATES_DIR env var, which lets a CI runner point at
    // a freshly-converted set without rebuilding the image.
    let bundled_dir = std::env::var("CYWEB_TEMPLATES_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("/opt/cyweb/templates"));
    if bundled_dir.exists() {
        let before = templates.len();
        templates.extend(load_from_dir(&bundled_dir));
        sources.push((bundled_dir.display().to_string(), templates.len() - before));
    }

    // Operator-local templates override / supplement the image-baked
    // set. Same-id templates win for whichever source loads last;
    // we load the local set after the bundled one so a hand-edited
    // override takes precedence over the upstream-converted version.
    if let Some(home) = dirs::home_dir() {
        let tpl_dir = home.join(".cyweb").join("templates");
        if tpl_dir.exists() {
            let before = templates.len();
            templates.extend(load_from_dir(&tpl_dir));
            sources.push((tpl_dir.display().to_string(), templates.len() - before));
        }
    }

    // --templates flag — explicit path. Loaded last, wins ties.
    if let Some(dir) = extra_dir {
        let before = templates.len();
        templates.extend(load_from_dir(std::path::Path::new(dir)));
        sources.push((dir.to_string(), templates.len() - before));
    }

    if !sources.is_empty() {
        // Per Cybrium UI security rule: never leak template counts or
        // local paths to scan output. The count + per-source breakdown
        // exposes our internal template-store size and on-disk layout,
        // which lets adversaries fingerprint the scanner. Aggregate
        // findings count is still surfaced at the phase summary.
        eprintln!("  {}", "Template engine ready".to_string());
    }

    templates
}

fn load_from_dir(dir: &std::path::Path) -> Vec<Template> {
    let mut templates = Vec::new();
    if !dir.exists() {
        return templates;
    }
    if let Ok(entries) = walkdir(dir) {
        for path in entries {
            if path.extension().map(|e| e == "yaml" || e == "yml").unwrap_or(false) {
                if let Ok(content) = std::fs::read_to_string(&path) {
                    match serde_yaml::from_str::<Template>(&content) {
                        Ok(tpl) => templates.push(tpl),
                        Err(_) => {} // silently skip invalid templates
                    }
                }
            }
        }
    }
    templates
}

fn walkdir(dir: &std::path::Path) -> Result<Vec<std::path::PathBuf>, std::io::Error> {
    let mut results = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            results.extend(walkdir(&path)?);
        } else {
            results.push(path);
        }
    }
    Ok(results)
}

// ── Template execution engine ────────────────────────────────────────────────

pub async fn run_templates(
    client: &Client,
    target: &str,
    templates: &[Template],
    concurrency: usize,
) -> Vec<Finding> {
    run_templates_with_coverage(client, target, templates, concurrency).await.0
}

/// Like `run_templates`, but also returns per-check coverage — one
/// [`crate::scanner::CheckCoverage`] row per template that actually ran
/// against the target, with the per-check outcome:
///   * `ran_found`  — the template executed and raised ≥1 finding.
///   * `ran_clean`  — the template executed, reached the target, matched nothing.
///   * `errored`    — every request errored before reaching the target (so we
///                    have NO proof the check assessed it; never ran_clean).
///
/// The Cybrium platform folds these into its ScanCoverage spine so remediation
/// closure can stand on positive proof that a specific check re-ran clean,
/// rather than inferring a fix from the absence of a new finding.
pub async fn run_templates_with_coverage(
    client: &Client,
    target: &str,
    templates: &[Template],
    concurrency: usize,
) -> (Vec<Finding>, Vec<crate::scanner::CheckCoverage>) {
    if templates.is_empty() {
        return (Vec::new(), Vec::new());
    }

    // v0.8.6 — Build a TemplateRegistry once so workflow templates
    // can resolve their `template:` and `tags:` references at runtime
    // (instead of just describing the chain as findings).
    let registry = TemplateRegistry::build(templates);

    // v0.9 — clone-on-iterate + own the registry inside each closure
    // so neither `tpl` nor `registry` borrows escape the future. The
    // borrowed-Registry version made the run_scan future non-`Send`
    // for `tokio::spawn`, which broke the GUI's POST /api/scan path.
    // Registry is an Arc-cheap clone, Template clone is small.
    let registry_owned = registry.clone();
    let runs: Vec<(String, TemplateRun)> = stream::iter(templates.iter().cloned())
        .map(|tpl| {
            let client = client.clone();
            let target = target.to_string();
            let registry = registry_owned.clone();
            async move {
                // display_id() strips any legacy converter prefix so the
                // check_id never leaks the upstream tool name.
                let check_id = tpl.display_id().to_string();
                let mut visited = std::collections::HashSet::new();
                let run = execute_template(&client, &target, &tpl, &registry, &mut visited, 0).await;
                (check_id, run)
            }
        })
        .buffer_unordered(concurrency)
        .collect()
        .await;

    let mut findings: Vec<Finding> = Vec::new();
    let mut coverage: Vec<crate::scanner::CheckCoverage> = Vec::new();
    for (check_id, run) in runs {
        let n = run.findings.len();
        // A finding means the check demonstrably fired → ran_found, whatever
        // the transport flag says. With zero findings the `responded` flag is
        // what separates an honest ran_clean (reached the target, matched
        // nothing) from an errored check that never assessed it — we never
        // record ran_clean off the absence of a finding alone.
        let outcome = if n > 0 {
            "ran_found"
        } else if run.responded {
            "ran_clean"
        } else {
            "errored"
        };
        coverage.push(crate::scanner::CheckCoverage {
            check_id,
            outcome: outcome.to_string(),
            findings: n,
        });
        findings.extend(run.findings);
    }
    (findings, coverage)
}

/// v0.8.6 — Index of loaded templates so workflow steps can resolve
/// `template:` (path) and `tags:` (selector) references at runtime.
/// Built once per `run_templates` call from the input slice — cheap
/// to construct, lifetime-tied to the templates slice.
#[derive(Clone)]
pub struct TemplateRegistry<'a> {
    by_path: HashMap<String, &'a Template>,
    by_tag:  HashMap<String, Vec<&'a Template>>,
}

impl<'a> TemplateRegistry<'a> {
    pub fn build(templates: &'a [Template]) -> Self {
        let mut by_path: HashMap<String, &'a Template> = HashMap::new();
        let mut by_tag:  HashMap<String, Vec<&'a Template>> = HashMap::new();
        for tpl in templates {
            // Index by full id (e.g., "cyweb-tmpl-CVE-2021-1234") AND
            // by the trailing component after any cyweb- prefix, so
            // upstream `template: cves/2021/CVE-2021-1234.yaml` can
            // resolve via best-effort suffix match.
            by_path.insert(tpl.id.clone(), tpl);
            for tag in &tpl.info.tags {
                by_tag.entry(tag.clone()).or_default().push(tpl);
            }
        }
        Self { by_path, by_tag }
    }

    /// Resolve a workflow step's references to a slice of matching
    /// templates. `template:` matches by id (exact or suffix);
    /// `tags:` returns the union of all templates for any of the
    /// listed tags.
    pub fn resolve(&self, wf: &WorkflowStep) -> Vec<&'a Template> {
        let mut out: Vec<&'a Template> = Vec::new();
        if !wf.template.is_empty() {
            // Exact id match first
            if let Some(t) = self.by_path.get(&wf.template) {
                out.push(*t);
            } else {
                // Suffix-of-id fallback: upstream uses paths like
                // "cves/2021/CVE-2021-1234.yaml" but our ids are
                // "cyweb-tmpl-CVE-2021-1234" — extract a trailing
                // CVE-style token and match by id-suffix.
                let needle = wf.template
                    .rsplit('/').next().unwrap_or(&wf.template)
                    .trim_end_matches(".yaml")
                    .trim_end_matches(".yml");
                for (id, tpl) in &self.by_path {
                    if id.ends_with(needle) {
                        out.push(*tpl);
                    }
                }
            }
        }
        for tag in &wf.tags {
            if let Some(v) = self.by_tag.get(tag) {
                for t in v {
                    if !out.iter().any(|existing| existing.id == t.id) {
                        out.push(*t);
                    }
                }
            }
        }
        out
    }
}

/// Hard depth cap on workflow recursion. Matches upstream nuclei.
const MAX_WORKFLOW_DEPTH: usize = 5;

/// Outcome of running one template: the findings it raised plus whether it
/// actually reached the target. `responded` is true when at least one HTTP
/// request got a response, or a DNS / TCP / headless runner executed against
/// the target. When `responded` is false (every request errored, or the
/// template was skipped via the cycle / depth cap) coverage must NOT record
/// `ran_clean` — we have no proof the check assessed the target.
pub(crate) struct TemplateRun {
    pub findings: Vec<Finding>,
    pub responded: bool,
}

async fn execute_template(
    client: &Client,
    target: &str,
    tpl: &Template,
    registry: &TemplateRegistry<'_>,
    visited: &mut std::collections::HashSet<String>,
    depth: usize,
) -> TemplateRun {
    let mut findings = Vec::new();
    let mut responded = false;
    let mut variables: HashMap<String, String> = tpl.variables.clone();
    variables.insert("BaseURL".to_string(), target.to_string());

    // v0.8.5 — interactsh OAST. If any step references
    // {{interactsh-url}} / {{interactsh-host}}, mint a per-template
    // token and stash it in `variables` so resolve_vars substitutes
    // the token-namespaced subdomain at render time. Callbacks for
    // this token are polled at the end of the template run.
    let needs_oast = tpl.requests.iter().any(|r|
        r.body.contains("interactsh")
        || r.path.iter().any(|p| p.contains("interactsh"))
        || r.headers.values().any(|v| v.contains("interactsh"))
    );
    let oast_token = if needs_oast {
        let token = crate::interactsh::mint_token();
        let host = crate::interactsh::oast_host();
        variables.insert("interactsh-url".into(), format!("{}.{}", token, host));
        variables.insert("interactsh-host".into(), format!("{}.{}", token, host));
        variables.insert("interactsh-protocol".into(), "http".into());
        Some(token)
    } else {
        None
    };

    // v0.8.5 — Non-HTTP protocol dispatch. DNS-only, TCP-only, and
    // headless templates run through their own module. We dispatch
    // BEFORE the HTTP path so a template that only carries `dns:`
    // or `tcp:` blocks doesn't fall through into the HTTP request
    // loop with zero requests.
    if !tpl.dns.is_empty() {
        findings.extend(crate::protocol_runners::run_dns(target, tpl).await);
        responded = true;
    }
    if !tpl.tcp.is_empty() {
        findings.extend(crate::protocol_runners::run_tcp(target, tpl).await);
        responded = true;
    }
    let is_headless = tpl.info.tags.iter().any(|t| t == "headless");
    if is_headless {
        findings.extend(crate::protocol_runners::run_headless(target, tpl).await);
        // Headless templates carry their HTTP `requests:` block but
        // it's been routed through Chrome — don't double-execute.
        return TemplateRun { findings, responded: true };
    }
    if !tpl.requests.is_empty() && (!tpl.dns.is_empty() || !tpl.tcp.is_empty()) && tpl.workflows.is_empty() {
        // Mixed templates (DNS + HTTP, TCP + HTTP) still continue to
        // the HTTP path below — DNS/TCP just augment what we found.
    }

    // v0.8.6 — Workflow execution. Each workflow step references one
    // or more templates (by path or tag). We resolve them via the
    // registry, run the parents, evaluate the workflow's matchers
    // against the parent findings, and conditionally fire
    // subtemplates recursively.
    //
    // Cycle protection: `visited` tracks template ids in the current
    // call chain; if a workflow points back at an ancestor we skip
    // it instead of recursing forever. Depth-capped at 5 to match
    // upstream nuclei.
    if !tpl.workflows.is_empty() {
        if depth >= MAX_WORKFLOW_DEPTH {
            return TemplateRun { findings, responded }; // hard cap; silently truncate
        }
        // Mark this template visited for the duration of the
        // workflow chain. We pop on the way out so siblings can
        // legitimately reference us.
        if !visited.insert(tpl.id.clone()) {
            return TemplateRun { findings, responded }; // already in chain — cycle
        }

        for wf in &tpl.workflows {
            let parents = registry.resolve(wf);
            let target_label = if !wf.template.is_empty() {
                wf.template.clone()
            } else if !wf.tags.is_empty() {
                format!("tags={}", wf.tags.join(","))
            } else {
                "(unspecified)".into()
            };

            if parents.is_empty() {
                // No matching parent — emit a low-severity Info so
                // the operator knows the chain referenced something
                // that didn't load.
                findings.push(Finding {
                    id: format!("CYWEB-WORKFLOW-UNRESOLVED-{}-{}", tpl.display_id(), target_label),
                    title: format!("Workflow reference unresolved: {} → {}", tpl.info.name, target_label),
                    severity: Severity::Info,
                    category: "Workflow".into(),
                    description: format!(
                        "Template `{}` references `{}` but no loaded template matched. \
                         Either the referenced template did not convert cleanly, or the \
                         path / tag didn't match any id in the registry.",
                        tpl.display_id(), target_label,
                    ),
                    evidence: format!("workflow step: {}", target_label),
                    url: target.to_string(),
                    cwe: None,
                    remediation: tpl.info.remediation.clone(),
                    vuln_class: None,
                });
                continue;
            }

            // Run each parent recursively; collect its findings
            let mut parent_findings: Vec<Finding> = Vec::new();
            for parent in &parents {
                if visited.contains(&parent.id) {
                    continue; // cycle
                }
                // Box::pin — async recursion needs heap-allocated future.
                let nested = Box::pin(execute_template(
                    client, target, parent, registry, visited, depth + 1,
                )).await;
                responded |= nested.responded;
                parent_findings.extend(nested.findings);
            }

            // Evaluate workflow matchers against parent findings.
            // Empty matchers = always fire subtemplates if parents
            // produced ANY findings. Named matchers correlate against
            // parent_findings by title/id substring (best-effort:
            // upstream matcher names map to template-internal matcher
            // names which we don't carry forward, so substring is the
            // closest practical heuristic).
            let matched = if wf.matchers.is_empty() {
                !parent_findings.is_empty()
            } else {
                let any_named = parent_findings.iter().any(|f| {
                    wf.matchers.iter().any(|m|
                        f.id.to_lowercase().contains(&m.name.to_lowercase())
                        || f.title.to_lowercase().contains(&m.name.to_lowercase())
                    )
                });
                let all_named = parent_findings.iter().any(|f| {
                    wf.matchers.iter().all(|m|
                        f.id.to_lowercase().contains(&m.name.to_lowercase())
                        || f.title.to_lowercase().contains(&m.name.to_lowercase())
                    )
                });
                // condition on first matcher decides AND vs OR
                let condition = wf.matchers.first()
                    .map(|m| m.condition.as_str()).unwrap_or("or");
                if condition == "and" { all_named } else { any_named }
            };

            findings.extend(parent_findings);

            if matched {
                for sub in &wf.subtemplates {
                    let sub_parents = registry.resolve(sub);
                    for sp in sub_parents {
                        if visited.contains(&sp.id) { continue; }
                        let nested = Box::pin(execute_template(
                            client, target, sp, registry, visited, depth + 1,
                        )).await;
                        responded |= nested.responded;
                        findings.extend(nested.findings);
                    }
                }
            }
        }
        visited.remove(&tpl.id);
        return TemplateRun { findings, responded };
    }

    // Execute HTTP request steps in sequence (multi-step)
    for (step_idx, step) in tpl.requests.iter().enumerate() {
        let paths = if step.path.is_empty() {
            vec!["/".to_string()]
        } else {
            step.path.iter().map(|p| resolve_vars(p, &variables)).collect()
        };

        for path in &paths {
            let url = if path.starts_with("http") {
                path.clone()
            } else {
                format!("{}{}", target, path)
            };

            let method = match step.method.to_uppercase().as_str() {
                "POST" => reqwest::Method::POST,
                "PUT" => reqwest::Method::PUT,
                "DELETE" => reqwest::Method::DELETE,
                "PATCH" => reqwest::Method::PATCH,
                "HEAD" => reqwest::Method::HEAD,
                "OPTIONS" => reqwest::Method::OPTIONS,
                _ => reqwest::Method::GET,
            };

            let body = resolve_vars(&step.body, &variables);

            let mut req = client.request(method, &url);

            // Add headers with variable resolution
            for (k, v) in &step.headers {
                req = req.header(k.as_str(), resolve_vars(v, &variables).as_str());
            }

            if !body.is_empty() {
                req = req.body(body);
            }

            let resp = match req.send().await {
                Ok(r) => { responded = true; r }
                Err(_) => continue,
            };

            let status = resp.status().as_u16();
            let resp_headers = resp.headers().clone();
            let resp_body = resp.text().await.unwrap_or_default();

            // Run extractors — store values for subsequent steps
            for extractor in &step.extractors {
                if let Some(value) = run_extractor(extractor, &resp_body, &resp_headers) {
                    variables.insert(extractor.name.clone(), value);
                }
            }

            // Evaluate matchers for a *reportable* finding. This skips
            // `internal: true` gate matchers and requires at least one
            // genuine confirmation signal — see `evaluate_report_matchers`.
            let matched = evaluate_report_matchers(
                &step.matchers,
                &step.matchers_condition,
                &resp_body,
                &resp_headers,
                status,
                &variables,
            );

            if matched {
                // Evidence is built only from the reporting (non-internal)
                // matchers so we never surface an internal gate's values.
                let report_matchers: Vec<Matcher> =
                    step.matchers.iter().filter(|m| !m.internal).cloned().collect();
                let evidence = build_evidence(&report_matchers, &resp_body, &resp_headers, status);

                findings.push(Finding {
                    id: format!("{}-step{}", tpl.display_id(), step_idx),
                    title: tpl.info.name.clone(),
                    severity: parse_severity(&tpl.info.severity),
                    category: tpl.info.tags.first().cloned().unwrap_or_else(|| "template".into()),
                    description: tpl.info.description.clone(),
                    evidence,
                    url,
                    cwe: tpl.info.cwe.first().cloned(),
                    remediation: tpl.info.remediation.clone(),
                    vuln_class: None,
                });

                // Per-template MATCH printout suppressed: tpl.id may
                // carry a third-party prefix (e.g. "nuclei-") from
                // older conversions, and tpl.info.name often contains
                // the targeted vendor/product. Both leak adversary-
                // relevant intel about our scanner library. Aggregate
                // count is printed by the phase caller.
            }
        }
    }

    // v0.8.5 — Poll OAST callbacks. If the template referenced
    // interactsh and any callback hit our token-namespaced
    // subdomain, that's a confirmed blind interaction (blind SSRF /
    // RCE / XXE). Each callback becomes a high-severity finding.
    if let Some(token) = oast_token {
        let callbacks = crate::interactsh::poll_callbacks(client, &token).await;
        for cb in callbacks {
            findings.push(Finding {
                id: format!("CYWEB-OAST-{}", tpl.display_id()),
                title: format!("Out-of-band interaction confirmed: {}", tpl.info.name),
                severity: Severity::High,
                category: "Blind Interaction (OAST)".into(),
                description: format!(
                    "Target initiated a {} callback to the OAST canary subdomain — \
                     proves the injected payload reached a code path that performed \
                     network egress on attacker-controlled input. Caller: {}.",
                    cb.protocol, cb.remote_address,
                ),
                evidence: cb.raw_request,
                url: target.to_string(),
                cwe: tpl.info.cwe.first().cloned(),
                remediation: tpl.info.remediation.clone(),
                vuln_class: None,
            });
        }
    }

    TemplateRun { findings, responded }
}

// ── Variable resolution ──────────────────────────────────────────────────────

fn resolve_vars(template: &str, vars: &HashMap<String, String>) -> String {
    let mut result = template.to_string();
    for (key, value) in vars {
        result = result.replace(&format!("{{{{{}}}}}", key), value);
    }
    // Built-in helpers
    result = result.replace("{{rand_int}}", &rand_int());
    result = result.replace("{{rand_text}}", &rand_text(8));
    result = result.replace("{{unix_time}}", &chrono::Utc::now().timestamp().to_string());
    result
}

fn rand_int() -> String {
    use rand::Rng;
    rand::thread_rng().gen_range(10000..99999).to_string()
}

fn rand_text(len: usize) -> String {
    use rand::Rng;
    let chars: Vec<char> = "abcdefghijklmnopqrstuvwxyz0123456789".chars().collect();
    let mut rng = rand::thread_rng();
    (0..len).map(|_| chars[rng.gen_range(0..chars.len())]).collect()
}

// ── Extractor engine ─────────────────────────────────────────────────────────

fn run_extractor(
    extractor: &Extractor,
    body: &str,
    headers: &reqwest::header::HeaderMap,
) -> Option<String> {
    let source = match extractor.part.as_str() {
        "header" => headers_to_string(headers),
        _ => body.to_string(),
    };

    match extractor.extractor_type.as_str() {
        "regex" => {
            for pattern in &extractor.regex {
                if let Ok(re) = Regex::new(pattern) {
                    if let Some(caps) = re.captures(&source) {
                        let group = extractor.group;
                        if let Some(m) = caps.get(group) {
                            return Some(m.as_str().to_string());
                        } else if let Some(m) = caps.get(0) {
                            return Some(m.as_str().to_string());
                        }
                    }
                }
            }
            None
        }
        "kval" => {
            for header_name in &extractor.kval {
                if let Some(val) = headers.get(header_name.as_str()) {
                    if let Ok(s) = val.to_str() {
                        return Some(s.to_string());
                    }
                }
            }
            None
        }
        "json" => {
            for path in &extractor.json {
                if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&source) {
                    if let Some(val) = json_path(&parsed, path) {
                        return Some(val);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn json_path(value: &serde_json::Value, path: &str) -> Option<String> {
    let parts: Vec<&str> = path.trim_start_matches('.').split('.').collect();
    let mut current = value;
    for part in parts {
        match current {
            serde_json::Value::Object(map) => {
                current = map.get(part)?;
            }
            serde_json::Value::Array(arr) => {
                let idx: usize = part.parse().ok()?;
                current = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    match current {
        serde_json::Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

fn headers_to_string(headers: &reqwest::header::HeaderMap) -> String {
    headers
        .iter()
        .map(|(k, v)| format!("{}: {}", k, v.to_str().unwrap_or("")))
        .collect::<Vec<_>>()
        .join("\n")
}

// ── Matcher engine ───────────────────────────────────────────────────────────

/// Decide whether a request step should emit a *finding*.
///
/// Two rules, both aimed at the "a 200 came back" false-positive class:
///
/// 1. `internal: true` matchers are excluded. Upstream multi-step templates
///    use them to gate the flow / feed extractors; the reporting matcher is
///    a separate non-internal one. A step whose matchers are *all* internal
///    therefore reports nothing.
/// 2. The match must be carried by at least one *confirming* matcher — one
///    that tests actual response content or an out-of-band interaction, not
///    merely the HTTP status (`type: status`, a `size` check, a bare
///    negative matcher, or a dsl expression that only compares
///    `status_code`). A step whose only satisfied matcher is "the server
///    answered 2xx" is not a vulnerability.
fn evaluate_report_matchers(
    matchers: &[Matcher],
    condition: &str,
    body: &str,
    headers: &reqwest::header::HeaderMap,
    status: u16,
    variables: &HashMap<String, String>,
) -> bool {
    let report: Vec<&Matcher> = matchers.iter().filter(|m| !m.internal).collect();
    if report.is_empty() {
        return false;
    }

    // (matched, confirming) per reporting matcher.
    let results: Vec<(bool, bool)> = report.iter().map(|m| {
        let raw = evaluate_single_matcher(m, body, headers, status, variables);
        let matched = if m.negative { !raw } else { raw };
        (matched, matcher_is_confirming(m))
    }).collect();

    let combined = match condition {
        "and" => results.iter().all(|&(matched, _)| matched),
        _ => results.iter().any(|&(matched, _)| matched), // "or" default
    };
    if !combined {
        return false;
    }

    // Require genuine confirmation. For "and" every matcher matched, so the
    // set just needs to contain one confirming matcher. For "or" the
    // specific matcher(s) that matched must include a confirming one, so a
    // lone `status == 200` matching inside an OR never reports.
    match condition {
        "and" => results.iter().any(|&(_, confirming)| confirming),
        _ => results.iter().any(|&(matched, confirming)| matched && confirming),
    }
}

/// Whether a matcher, when it matches, constitutes genuine confirmation of a
/// vulnerability rather than mere liveness ("the server answered").
fn matcher_is_confirming(m: &Matcher) -> bool {
    match m.matcher_type.as_str() {
        // Status/size alone only prove the server responded.
        "status" | "size" => false,
        // A lone negative matcher ("string absent") matches almost any page
        // and is only meaningful as a post-exploitation gate in a flow we
        // don't replay — never a standalone confirmation.
        "word" | "regex" | "binary" => !m.negative,
        // A dsl matcher confirms only if some expression tests real content
        // or an out-of-band interaction, not just status/timing.
        "dsl" => m.dsl.iter().any(|e| dsl_expr_is_confirming(e)),
        _ => false,
    }
}

/// Whether a single dsl expression inspects real response content (the body,
/// the response headers, or the full response) or an out-of-band interaction
/// — i.e. something that could actually evidence a vulnerability, as opposed
/// to a liveness / response-shape check.
///
/// The test keys off the content *source* referenced, not the function used:
/// `contains(body, …)` confirms, but `contains(content_type, …)` does not —
/// a content-type (`text/html`) is a shape signal, no more evidence of a
/// vulnerability than a 200 status is, since every HTML page returns it. Such
/// a check is still a legitimate *conjunct* in an AND matcher (it continues to
/// gate), but on its own it must not promote a bare 200 into a finding.
///
/// Deliberately NOT confirming on their own: `status_code`, `content_type`,
/// `duration`, `unix_time`, and bare numeric comparisons.
fn dsl_expr_is_confirming(expr: &str) -> bool {
    let e = expr.to_ascii_lowercase();
    // Content sources / evidence a real vuln signal would reference. A hash
    // or encoding call (`mmh3(base64(body))`) is listed because it is only
    // ever computed over response content.
    const SOURCE_TOKENS: &[&str] = &[
        "body", "header", "response", "interactsh", "oob_",
        "md5(", "sha1(", "sha256(", "mmh3", "base64",
    ];
    SOURCE_TOKENS.iter().any(|t| e.contains(t))
}

fn evaluate_single_matcher(
    matcher: &Matcher,
    body: &str,
    headers: &reqwest::header::HeaderMap,
    status: u16,
    _variables: &HashMap<String, String>,
) -> bool {
    let source = match matcher.part.as_str() {
        "header" => headers_to_string(headers),
        "all" | "response" | "raw" => format!("{}\n{}", headers_to_string(headers), body),
        // Out-of-band interaction channels (OAST / interactsh). This
        // engine's synchronous HTTP path carries no interaction data, so
        // these parts are empty — a word/regex matcher against them must
        // therefore be FALSE, never fall through to the response body.
        // Falling back to `body` (the old `_` behaviour) let an
        // `interactsh_protocol` word matcher match incidental body text and
        // report a blind-RCE/SSRF finding against a page that never issued
        // any callback. Platform-side OAST correlation lives on a separate
        // code path.
        p if p.starts_with("interactsh") || p.starts_with("oob") => String::new(),
        _ => body.to_string(),
    };

    match matcher.matcher_type.as_str() {
        "status" => matcher.status.contains(&status),

        "word" => {
            let results: Vec<bool> = matcher.words.iter().map(|w| source.contains(w.as_str())).collect();
            match matcher.condition.as_str() {
                "and" => results.iter().all(|&r| r),
                _ => results.iter().any(|&r| r),
            }
        }

        "regex" => {
            let results: Vec<bool> = matcher.regex.iter().map(|pattern| {
                Regex::new(pattern).map(|re| re.is_match(&source)).unwrap_or(false)
            }).collect();
            match matcher.condition.as_str() {
                "and" => results.iter().all(|&r| r),
                _ => results.iter().any(|&r| r),
            }
        }

        "size" => matcher.size.contains(&body.len()),

        "binary" => {
            matcher.binary.iter().any(|hex| {
                if let Ok(bytes) = hex::decode(hex.replace(" ", "")) {
                    body.as_bytes().windows(bytes.len()).any(|w| w == bytes.as_slice())
                } else {
                    false
                }
            })
        }

        "dsl" => {
            // Each `dsl:` list item is a separate boolean expression. The
            // matcher's `condition` (and/or) combines them — exactly like
            // the `word`/`regex` arms above. This arm previously hard-coded
            // `.any()` (OR), ignoring `condition`. Converted upstream
            // templates almost universally AND a real signal with a
            // liveness guard, e.g.
            //     dsl:
            //       - contains(body, "WDMyCloud")
            //       - status_code == 200
            //     condition: and
            // With the old `.any()`, the always-true `status_code == 200`
            // alone fired the matcher on ANY bare 2xx response — the FP
            // class that emitted ~770 bogus criticals against a zero-vuln
            // page. Respecting `condition` means a finding now requires the
            // genuine confirmation expression to be true, not merely a 200.
            let results: Vec<bool> = matcher.dsl.iter()
                .map(|expr| evaluate_dsl(expr, body, headers, status))
                .collect();
            match matcher.condition.as_str() {
                "and" => results.iter().all(|&r| r),
                _ => results.iter().any(|&r| r), // "or" is the nuclei default
            }
        }

        _ => false,
    }
}

/// DSL evaluator for the common template-DSL patterns. v0.8.2 added
/// helper-function support (`md5`, `sha1`, `sha256`, `base64`,
/// `base64_decode`, `url_encode`, `url_decode`, `len(string)`,
/// `regex_match`) so upstream templates that use them in their
/// `dsl:` matcher expressions convert and run cleanly.
pub fn evaluate_dsl(expr: &str, body: &str, headers: &reqwest::header::HeaderMap, status: u16) -> bool {
    let expr = expr.trim();

    // AND/OR — short-circuit at the top so we don't accidentally
    // tokenise inside string literals further down. (Naive — doesn't
    // respect string-literal quoting yet; community templates rarely
    // put `&&` or `||` inside their literal strings.)
    if let Some(pos) = expr.find("&&") {
        return evaluate_dsl(&expr[..pos], body, headers, status)
            && evaluate_dsl(&expr[pos + 2..], body, headers, status);
    }
    if let Some(pos) = expr.find("||") {
        return evaluate_dsl(&expr[..pos], body, headers, status)
            || evaluate_dsl(&expr[pos + 2..], body, headers, status);
    }

    // status_code (==|!=|>=|<=|>|<) N
    if let Some(rest) = expr.strip_prefix("status_code") {
        let rest = rest.trim();
        for (op, want_eq, want_lt) in &[
            ("==", true,  false),
            ("!=", false, false),
            (">=", true,  false),
            ("<=", true,  false),
            (">",  false, false),
            ("<",  false, true),
        ] {
            if let Some(val) = rest.strip_prefix(op) {
                if let Ok(expected) = val.trim().parse::<u16>() {
                    return match *op {
                        "==" => status == expected,
                        "!=" => status != expected,
                        ">"  => status >  expected,
                        ">=" => status >= expected,
                        "<"  => status <  expected,
                        "<=" => status <= expected,
                        _    => *want_eq && !*want_lt,
                    };
                }
            }
        }
    }

    // contains_all(haystack, n1, n2, ...) — every needle must be present.
    // Must be tested before `contains` (whose prefix is a substring of this
    // name, though `call_args` is exact-prefix so order is not strictly
    // required). A very common nuclei helper; without it, templates whose
    // real confirmation is `contains_all(body, …)` could never fire.
    if let Some(args) = call_args(expr, "contains_all") {
        if args.len() >= 2 {
            let hay = eval_value(&args[0], body, headers, status);
            return args[1..].iter().all(|n| {
                hay.contains(eval_value(n, body, headers, status).as_str())
            });
        }
    }

    // contains_any(haystack, n1, n2, ...) — any needle present.
    if let Some(args) = call_args(expr, "contains_any") {
        if args.len() >= 2 {
            let hay = eval_value(&args[0], body, headers, status);
            return args[1..].iter().any(|n| {
                hay.contains(eval_value(n, body, headers, status).as_str())
            });
        }
    }

    // contains(haystack, needle) — both args may be value expressions.
    if let Some(args) = call_args(expr, "contains") {
        if args.len() == 2 {
            let hay = eval_value(&args[0], body, headers, status);
            let needle = eval_value(&args[1], body, headers, status);
            return hay.contains(needle.as_str());
        }
    }

    // regex_match(pattern, source) → bool
    if let Some(args) = call_args(expr, "regex_match") {
        if args.len() == 2 {
            let pattern = eval_value(&args[0], body, headers, status);
            let source  = eval_value(&args[1], body, headers, status);
            return Regex::new(&pattern).map(|r| r.is_match(&source)).unwrap_or(false);
        }
    }

    // len(x) (==|!=|>=|<=|>|<) N — works for body, headers, or any
    // value expression.
    if expr.starts_with("len(") {
        // Find the closing paren of the len(...) call, then a comparator.
        if let Some(close) = expr.find(')') {
            let inner = &expr[4..close];
            let lhs_len = eval_value(inner, body, headers, status).len();
            let rest = expr[close + 1..].trim();
            for op in &["==", "!=", ">=", "<=", ">", "<"] {
                if let Some(val) = rest.strip_prefix(op) {
                    if let Ok(n) = val.trim().parse::<usize>() {
                        return match *op {
                            "==" => lhs_len == n,
                            "!=" => lhs_len != n,
                            ">"  => lhs_len >  n,
                            ">=" => lhs_len >= n,
                            "<"  => lhs_len <  n,
                            "<=" => lhs_len <= n,
                            _    => false,
                        };
                    }
                }
            }
        }
    }

    // Generic value-expression equality:
    //   md5(body) == "expected-hex"
    //   base64("hello") == "aGVsbG8="
    //   header("Server") == "nginx"
    for op in &["==", "!="] {
        if let Some(pos) = expr.find(op) {
            let lhs = expr[..pos].trim();
            let rhs = expr[pos + op.len()..].trim();
            let lv = eval_value(lhs, body, headers, status);
            let rv = eval_value(rhs, body, headers, status);
            return match *op {
                "==" => lv == rv,
                "!=" => lv != rv,
                _    => false,
            };
        }
    }

    false
}

/// Evaluate a value expression to a string.
///
/// Supported forms:
///   "literal"               → unquoted literal
///   123                     → "123"
///   body                    → response body
///   status_code             → status as decimal string
///   md5(x), sha1(x),        → hex digest of x
///     sha256(x)
///   base64(x), base64_decode(x)
///   url_encode(x),
///     url_decode(x)
///   header("Server")        → response header (case-insensitive)
///   concat(a, b, ...)       → string concatenation
///   <unknown>               → returned as-is so equality compares the
///                             raw token (covers identifiers that other
///                             templates might use).
fn eval_value(expr: &str, body: &str, headers: &reqwest::header::HeaderMap, status: u16) -> String {
    use base64::Engine;
    let expr = expr.trim();

    // String literal: "..." or '...'
    if (expr.starts_with('"') && expr.ends_with('"') && expr.len() >= 2)
        || (expr.starts_with('\'') && expr.ends_with('\'') && expr.len() >= 2)
    {
        return expr[1..expr.len() - 1].to_string();
    }

    // Bareword identifiers
    match expr {
        "body" | "all" => return body.to_string(),
        // Full response (status line + headers + body) for
        // `contains(response, ...)` style matchers.
        "response" | "raw" => {
            return format!("{}\n{}", headers_to_string(headers), body);
        }
        // Content-Type header value — a very common liveness/shape token.
        "content_type" => {
            return headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
        }
        "status_code"  => return status.to_string(),
        // Out-of-band interaction tokens: no interaction data on this
        // path, so they resolve to empty. Returning the literal token name
        // (the old `<unknown>` fallthrough) risked `contains(interactsh_protocol, "protocol")`
        // style accidental matches.
        "interactsh_protocol" | "interactsh_request" | "interactsh_response"
        | "oob_protocol" | "oob_request" | "oob_response" => return String::new(),
        ""             => return String::new(),
        _ => {}
    }

    // Function calls
    if let Some(args) = call_args(expr, "md5") {
        if args.len() == 1 {
            use md5::{Md5, Digest};
            let v = eval_value(&args[0], body, headers, status);
            return format!("{:x}", Md5::digest(v.as_bytes()));
        }
    }
    if let Some(args) = call_args(expr, "sha1") {
        if args.len() == 1 {
            use sha1::{Sha1, Digest};
            let v = eval_value(&args[0], body, headers, status);
            return format!("{:x}", Sha1::digest(v.as_bytes()));
        }
    }
    if let Some(args) = call_args(expr, "sha256") {
        if args.len() == 1 {
            use sha2::{Sha256, Digest};
            let v = eval_value(&args[0], body, headers, status);
            return format!("{:x}", Sha256::digest(v.as_bytes()));
        }
    }
    if let Some(args) = call_args(expr, "base64") {
        if args.len() == 1 {
            let v = eval_value(&args[0], body, headers, status);
            return base64::engine::general_purpose::STANDARD.encode(v.as_bytes());
        }
    }
    if let Some(args) = call_args(expr, "base64_decode") {
        if args.len() == 1 {
            let v = eval_value(&args[0], body, headers, status);
            return base64::engine::general_purpose::STANDARD
                .decode(v.as_bytes())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
        }
    }
    if let Some(args) = call_args(expr, "url_encode") {
        if args.len() == 1 {
            let v = eval_value(&args[0], body, headers, status);
            return urlencoding::encode(&v).into_owned();
        }
    }
    if let Some(args) = call_args(expr, "url_decode") {
        if args.len() == 1 {
            let v = eval_value(&args[0], body, headers, status);
            return urlencoding::decode(&v)
                .map(|c| c.into_owned())
                .unwrap_or_default();
        }
    }
    if let Some(args) = call_args(expr, "header") {
        if args.len() == 1 {
            let name = eval_value(&args[0], body, headers, status);
            return headers
                .get(name.as_str())
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
        }
    }
    if let Some(args) = call_args(expr, "concat") {
        return args.iter()
            .map(|a| eval_value(a, body, headers, status))
            .collect::<Vec<_>>()
            .join("");
    }
    if let Some(args) = call_args(expr, "len") {
        if args.len() == 1 {
            return eval_value(&args[0], body, headers, status).len().to_string();
        }
    }

    // v0.8.5 — edge-case DSL helpers used by ~3% of upstream
    // templates. Each is a pure runtime expression — no side
    // effects, no I/O — so they're safe to evaluate inside the
    // matcher path.
    if expr == "unix_time()" || expr == "now()" {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs()).unwrap_or(0);
        return n.to_string();
    }
    if let Some(args) = call_args(expr, "unix_time") {
        // unix_time(offset_secs) — used by templates that want a
        // time stamp `N` seconds in the past/future.
        if args.len() == 1 {
            let offset: i64 = eval_value(&args[0], body, headers, status).parse().unwrap_or(0);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64).unwrap_or(0);
            return (now + offset).to_string();
        }
    }
    if let Some(args) = call_args(expr, "rand_int") {
        // rand_int(min, max) — inclusive bounds. Templates use
        // this for cache-busting query params.
        use rand::Rng;
        if args.len() == 2 {
            let lo: i64 = eval_value(&args[0], body, headers, status).parse().unwrap_or(0);
            let hi: i64 = eval_value(&args[1], body, headers, status).parse().unwrap_or(lo + 1);
            if hi > lo {
                return rand::thread_rng().gen_range(lo..=hi).to_string();
            }
            return lo.to_string();
        }
        // rand_int() — full i32 range.
        if args.is_empty() {
            return rand::thread_rng().gen::<i32>().to_string();
        }
    }
    if let Some(args) = call_args(expr, "gen_random") {
        // gen_random(n) — n random alphanumeric characters.
        // Used heavily for blind-injection markers.
        use rand::Rng;
        let n: usize = if args.is_empty() {
            8
        } else {
            eval_value(&args[0], body, headers, status).parse().unwrap_or(8)
        };
        const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let mut rng = rand::thread_rng();
        return (0..n).map(|_| ALPHA[rng.gen_range(0..ALPHA.len())] as char).collect();
    }
    if let Some(args) = call_args(expr, "repeat") {
        // repeat(s, n) — repeat the string n times. Buffer-overflow
        // probes use repeat("A", 5000).
        if args.len() == 2 {
            let s = eval_value(&args[0], body, headers, status);
            let n: usize = eval_value(&args[1], body, headers, status).parse().unwrap_or(0);
            // Cap at 1 MiB to keep a malformed template from OOM-ing
            // the scanner.
            let n = n.min(1_048_576 / s.len().max(1));
            return s.repeat(n);
        }
    }
    if let Some(args) = call_args(expr, "to_lower") {
        if args.len() == 1 {
            return eval_value(&args[0], body, headers, status).to_lowercase();
        }
    }
    if let Some(args) = call_args(expr, "to_upper") {
        if args.len() == 1 {
            return eval_value(&args[0], body, headers, status).to_uppercase();
        }
    }
    if let Some(args) = call_args(expr, "trim") {
        if args.len() == 1 {
            return eval_value(&args[0], body, headers, status).trim().to_string();
        }
    }
    if let Some(args) = call_args(expr, "replace") {
        if args.len() == 3 {
            let s = eval_value(&args[0], body, headers, status);
            let from = eval_value(&args[1], body, headers, status);
            let to = eval_value(&args[2], body, headers, status);
            return s.replace(&from, &to);
        }
    }
    if let Some(args) = call_args(expr, "hex_encode") {
        if args.len() == 1 {
            let v = eval_value(&args[0], body, headers, status);
            return hex::encode(v.as_bytes());
        }
    }
    if let Some(args) = call_args(expr, "hex_decode") {
        if args.len() == 1 {
            let v = eval_value(&args[0], body, headers, status);
            return hex::decode(v.as_bytes())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
        }
    }

    // Number literal — return as-is (callers compare strings)
    if expr.parse::<i64>().is_ok() {
        return expr.to_string();
    }

    // Unknown identifier — return as-is so equality compares the raw
    // token (covers `foo == bar` template patterns where one side is
    // a known identifier we don't handle yet).
    expr.to_string()
}

/// Parse a function call `name(arg1, arg2, ...)` into its arg list.
/// Returns None if the input isn't a call to `name`. Handles balanced
/// parens and quoted strings so `concat(md5(body), "abc")` parses to
/// 2 args (`md5(body)` and `"abc"`), not 3.
fn call_args(expr: &str, name: &str) -> Option<Vec<String>> {
    let prefix = format!("{}(", name);
    let stripped = expr.strip_prefix(&prefix)?;
    let inner = stripped.strip_suffix(")")?;
    if inner.is_empty() {
        return Some(Vec::new());
    }

    let mut args: Vec<String> = Vec::new();
    let mut depth = 0i32;
    let mut in_str: Option<char> = None;
    let mut current = String::new();
    for ch in inner.chars() {
        if let Some(q) = in_str {
            current.push(ch);
            if ch == q { in_str = None; }
            continue;
        }
        match ch {
            '"' | '\'' => { in_str = Some(ch); current.push(ch); }
            '(' => { depth += 1; current.push(ch); }
            ')' => { depth -= 1; current.push(ch); }
            ',' if depth == 0 => {
                args.push(current.trim().to_string());
                current.clear();
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() || !args.is_empty() {
        args.push(current.trim().to_string());
    }
    Some(args)
}

fn build_evidence(
    matchers: &[Matcher],
    body: &str,
    headers: &reqwest::header::HeaderMap,
    status: u16,
) -> String {
    let mut parts = Vec::new();
    parts.push(format!("HTTP {}", status));

    for m in matchers {
        match m.matcher_type.as_str() {
            "word" => {
                for w in &m.words {
                    if body.contains(w.as_str()) {
                        parts.push(format!("Body contains: \"{}\"", truncate(w, 60)));
                    }
                }
            }
            "regex" => {
                for pattern in &m.regex {
                    if let Ok(re) = Regex::new(pattern) {
                        if let Some(mat) = re.find(body) {
                            parts.push(format!("Regex match: \"{}\"", truncate(mat.as_str(), 60)));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    parts.join(" | ")
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() > max { format!("{}...", &s[..max]) } else { s.to_string() }
}

pub fn parse_severity(s: &str) -> Severity {
    match s.to_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}

#[cfg(test)]
mod dsl_tests {
    use super::*;

    fn h() -> reqwest::header::HeaderMap {
        let mut m = reqwest::header::HeaderMap::new();
        m.insert("Server", "nginx/1.21".parse().unwrap());
        m.insert("Content-Type", "text/html".parse().unwrap());
        m
    }

    #[test] fn status_eq() {
        assert!( evaluate_dsl("status_code == 200", "", &h(), 200));
        assert!(!evaluate_dsl("status_code == 200", "", &h(), 404));
    }

    #[test] fn status_compare() {
        assert!( evaluate_dsl("status_code >= 400", "", &h(), 500));
        assert!( evaluate_dsl("status_code <  300", "", &h(), 200));
        assert!(!evaluate_dsl("status_code >= 400", "", &h(), 200));
    }

    #[test] fn contains_all_and_any() {
        assert!( evaluate_dsl("contains_all(body, \"foo\", \"bar\")", "x foo y bar z", &h(), 200));
        assert!(!evaluate_dsl("contains_all(body, \"foo\", \"bar\")", "x foo y", &h(), 200));
        assert!( evaluate_dsl("contains_any(body, \"nope\", \"bar\")", "only bar here", &h(), 200));
        assert!(!evaluate_dsl("contains_any(body, \"nope\", \"zip\")", "nothing matches", &h(), 200));
    }

    #[test] fn contains_body() {
        assert!( evaluate_dsl("contains(body, \"hello\")", "hello world", &h(), 200));
        assert!(!evaluate_dsl("contains(body, \"goodbye\")", "hello world", &h(), 200));
    }

    #[test] fn md5_eq_literal() {
        // md5("hello") == "5d41402abc4b2a76b9719d911017c592"
        let e = "md5(\"hello\") == \"5d41402abc4b2a76b9719d911017c592\"";
        assert!(evaluate_dsl(e, "", &h(), 200));
    }

    #[test] fn sha1_eq_literal() {
        // sha1("hello") == "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"
        let e = "sha1(\"hello\") == \"aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d\"";
        assert!(evaluate_dsl(e, "", &h(), 200));
    }

    #[test] fn sha256_eq_literal() {
        let e = "sha256(\"hello\") == \"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824\"";
        assert!(evaluate_dsl(e, "", &h(), 200));
    }

    #[test] fn base64_roundtrip() {
        assert!(evaluate_dsl("base64(\"hello\") == \"aGVsbG8=\"", "", &h(), 200));
        assert!(evaluate_dsl("base64_decode(\"aGVsbG8=\") == \"hello\"", "", &h(), 200));
    }

    #[test] fn url_encode_decode() {
        assert!(evaluate_dsl("url_encode(\"a b\") == \"a%20b\"", "", &h(), 200));
        assert!(evaluate_dsl("url_decode(\"a%20b\") == \"a b\"", "", &h(), 200));
    }

    #[test] fn header_lookup() {
        assert!(evaluate_dsl("header(\"Server\") == \"nginx/1.21\"", "", &h(), 200));
    }

    #[test] fn nested_md5_of_body() {
        // md5("hello") on the body
        let e = "md5(body) == \"5d41402abc4b2a76b9719d911017c592\"";
        assert!(evaluate_dsl(e, "hello", &h(), 200));
    }

    #[test] fn concat_with_md5() {
        // contains(concat(md5(body), "_suffix"), "_suffix")
        let e = "contains(concat(md5(body), \"_suffix\"), \"_suffix\")";
        assert!(evaluate_dsl(e, "hello", &h(), 200));
    }

    #[test] fn regex_match_works() {
        // Raw-string literals don't process escapes, so r#"\d+"# is
        // exactly four chars: \, d, +. Regex::new sees that as the
        // standard "one or more digits" pattern.
        assert!( evaluate_dsl(r#"regex_match("\d+", "abc 123 def")"#, "", &h(), 200));
        assert!(!evaluate_dsl(r#"regex_match("\d+", "abc def")"#,     "", &h(), 200));
    }

    #[test] fn len_string() {
        assert!(evaluate_dsl("len(\"hello\") == 5", "", &h(), 200));
        assert!(evaluate_dsl("len(body) >= 5", "hello world", &h(), 200));
    }

    #[test] fn compound_and() {
        let e = "status_code == 200 && contains(body, \"hello\")";
        assert!( evaluate_dsl(e, "hello", &h(), 200));
        assert!(!evaluate_dsl(e, "hello", &h(), 404));
        assert!(!evaluate_dsl(e, "world", &h(), 200));
    }

    #[test] fn call_args_balanced() {
        assert_eq!(
            call_args("foo(a, b, c)", "foo").unwrap(),
            vec!["a", "b", "c"]
        );
        // Nested parens stay grouped
        assert_eq!(
            call_args("concat(md5(body), \"x\")", "concat").unwrap(),
            vec!["md5(body)", "\"x\""]
        );
        // Comma inside string literal isn't a separator
        assert_eq!(
            call_args("contains(body, \"a, b\")", "contains").unwrap(),
            vec!["body", "\"a, b\""]
        );
    }

    // v0.8.5 — edge-case DSL helpers
    #[test] fn unix_time_nonzero() {
        let v = eval_value("unix_time()", "", &h(), 200);
        let n: u64 = v.parse().expect("unix_time should be numeric");
        assert!(n > 1_700_000_000, "unix_time should be a recent epoch second");
    }

    #[test] fn unix_time_with_offset() {
        let now: i64 = eval_value("unix_time()", "", &h(), 200).parse().unwrap();
        let plus_60: i64 = eval_value("unix_time(60)", "", &h(), 200).parse().unwrap();
        assert!(plus_60 >= now + 59 && plus_60 <= now + 61);
    }

    #[test] fn rand_int_range() {
        for _ in 0..50 {
            let v: i64 = eval_value("rand_int(10, 20)", "", &h(), 200).parse().unwrap();
            assert!(v >= 10 && v <= 20, "rand_int(10,20) returned {}", v);
        }
    }

    #[test] fn gen_random_length_and_charset() {
        let s = eval_value("gen_random(16)", "", &h(), 200);
        assert_eq!(s.len(), 16);
        assert!(s.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test] fn repeat_string() {
        let s = eval_value("repeat(\"AB\", 3)", "", &h(), 200);
        assert_eq!(s, "ABABAB");
    }

    #[test] fn repeat_capped() {
        // repeat with crazy counts must not blow memory — should cap.
        let s = eval_value("repeat(\"AAAA\", 99999999)", "", &h(), 200);
        assert!(s.len() <= 1_048_576);
    }

    #[test] fn to_lower_to_upper_trim() {
        assert_eq!(eval_value("to_lower(\"HELLO\")", "", &h(), 200), "hello");
        assert_eq!(eval_value("to_upper(\"hello\")", "", &h(), 200), "HELLO");
        assert_eq!(eval_value("trim(\"  hi  \")", "", &h(), 200), "hi");
    }

    #[test] fn replace_substring() {
        assert_eq!(
            eval_value("replace(\"hello world\", \"world\", \"cyweb\")", "", &h(), 200),
            "hello cyweb"
        );
    }

    #[test] fn hex_encode_decode_roundtrip() {
        let enc = eval_value("hex_encode(\"abc\")", "", &h(), 200);
        assert_eq!(enc, "616263");
        let dec = eval_value("hex_decode(\"616263\")", "", &h(), 200);
        assert_eq!(dec, "abc");
    }

    // ── Regression: dsl matcher must respect `condition` ──────────────────
    // Guards the FP class where a bare HTTP 200 on a zero-vuln page fired
    // ~770 bogus criticals because the dsl matcher arm hard-coded OR and
    // ignored `condition: and`.

    fn dsl_matcher(exprs: &[&str], condition: &str) -> Matcher {
        Matcher {
            matcher_type: "dsl".into(),
            words: vec![],
            regex: vec![],
            status: vec![],
            size: vec![],
            binary: vec![],
            dsl: exprs.iter().map(|s| s.to_string()).collect(),
            part: "body".into(),
            negative: false,
            condition: condition.into(),
            internal: false,
        }
    }

    #[test] fn dsl_and_requires_all_expressions() {
        // The canonical converted-template shape: a real body signal ANDed
        // with a liveness guard. On a bare 200 page whose body lacks the
        // signal, the matcher must NOT fire.
        let m = dsl_matcher(
            &["contains(body, \"WDMyCloud\")", "status_code == 200"],
            "and",
        );
        let vars = HashMap::new();
        // Zero-vuln page: 200, body has no "WDMyCloud" → must be false.
        assert!(
            !evaluate_single_matcher(&m, "Hello World", &h(), 200, &vars),
            "status_code==200 alone must not satisfy a condition:and dsl matcher"
        );
        // Genuine target: body carries the signal → must fire (recall kept).
        assert!(
            evaluate_single_matcher(&m, "welcome to WDMyCloud", &h(), 200, &vars),
            "condition:and dsl matcher must still fire when every expression is true"
        );
        // 200 present but body signal missing on a different page → false.
        assert!(
            !evaluate_single_matcher(&m, "unrelated body", &h(), 200, &vars),
        );
    }

    #[test] fn dsl_or_fires_on_any_expression() {
        // An explicit condition:or still fires when any single expression
        // holds — recall for the (rare) OR-authored templates is preserved.
        let m = dsl_matcher(
            &["contains(body, \"never-present\")", "status_code == 200"],
            "or",
        );
        let vars = HashMap::new();
        assert!(evaluate_single_matcher(&m, "plain body", &h(), 200, &vars));
    }

    #[test] fn dsl_zero_vuln_page_yields_no_match() {
        // Full matcher-set evaluation over the exact zero-vuln shape:
        // a critical template that ANDs a vendor-specific body signal with
        // status_code == 200 must produce no match against a trivial page.
        let m = dsl_matcher(
            &["contains(body, \"1Password SCIM Bridge Login\")", "status_code == 200"],
            "and",
        );
        let vars = HashMap::new();
        let matched = evaluate_report_matchers(
            std::slice::from_ref(&m),
            "or", // request-level matchers_condition default
            "<!doctype html><html><body><h1>Hello</h1></body></html>",
            &h(),
            200,
            &vars,
        );
        assert!(!matched, "zero-vuln 200 page must not match a condition:and dsl template");
    }

    // ── Regression: a step must have a genuine confirmation signal ────────
    // `evaluate_report_matchers` skips `internal` matchers and requires the
    // match to be carried by a content/OAST matcher — not a bare 200.

    fn matcher(t: &str) -> Matcher {
        Matcher {
            matcher_type: t.into(),
            words: vec![], regex: vec![], status: vec![], size: vec![],
            binary: vec![], dsl: vec![], part: "body".into(),
            negative: false, condition: "or".into(), internal: false,
        }
    }

    #[test] fn status_only_matcher_does_not_report() {
        // `type: status, status: [200]` matching a 200 is liveness, not a vuln.
        let mut m = matcher("status");
        m.status = vec![200];
        let vars = HashMap::new();
        assert!(!evaluate_report_matchers(
            std::slice::from_ref(&m), "or", "hello", &h(), 200, &vars),
            "a bare status:200 matcher must never emit a finding");
    }

    #[test] fn internal_matcher_never_reports() {
        // An internal gate that happens to match must not emit a finding,
        // even though it's a real word match.
        let mut m = matcher("word");
        m.words = vec!["html".into()];
        m.internal = true;
        let vars = HashMap::new();
        assert!(!evaluate_report_matchers(
            std::slice::from_ref(&m), "or", "<html>", &h(), 200, &vars),
            "internal:true matchers must never emit a finding");
    }

    #[test] fn lone_negative_matcher_does_not_report() {
        // `word negative:true` ("string absent") matches almost any page;
        // alone it is not a confirmation.
        let mut m = matcher("word");
        m.words = vec!["admin-panel-marker".into()];
        m.negative = true;
        let vars = HashMap::new();
        assert!(!evaluate_report_matchers(
            std::slice::from_ref(&m), "or", "unrelated", &h(), 200, &vars),
            "a lone negative matcher must not emit a finding");
    }

    #[test] fn oast_word_matcher_against_empty_channel_is_false() {
        // A word matcher on the interactsh_protocol part must evaluate
        // against the (empty) OOB channel, not fall back to the body.
        let mut m = matcher("word");
        m.part = "interactsh_protocol".into();
        m.words = vec!["dns".into()];
        let vars = HashMap::new();
        // Body literally contains "dns" — must still NOT match, because the
        // part is the OOB channel, which carries no interaction here.
        assert!(!evaluate_single_matcher(&m, "resolve dns now", &h(), 200, &vars),
            "interactsh_protocol word matcher must not read the response body");
    }

    #[test] fn status_plus_body_word_still_reports() {
        // Positive control / recall guard: a real finding — status 200 AND a
        // genuine body signal — must still be reported.
        let mut status_m = matcher("status");
        status_m.status = vec![200];
        let mut word_m = matcher("word");
        word_m.words = vec!["Fortinet SSL-VPN".into()];
        let set = vec![status_m, word_m];
        let vars = HashMap::new();
        assert!(evaluate_report_matchers(
            &set, "and", "login page: Fortinet SSL-VPN", &h(), 200, &vars),
            "a status+content match must still report (no recall regression)");
    }

    #[test] fn dsl_with_body_signal_still_reports() {
        // Recall guard for dsl: a confirming dsl matcher that genuinely
        // matches must still fire.
        let m = dsl_matcher(
            &["status_code == 200", "contains(body, \"phpMyAdmin\")"],
            "and",
        );
        let vars = HashMap::new();
        // Body lacks the token → no match.
        assert!(!evaluate_report_matchers(
            std::slice::from_ref(&m), "or", "plain page", &h(), 200, &vars),
            "sanity: missing token must not match");
        // Body carries the token → confirming dsl matcher must still report.
        assert!(evaluate_report_matchers(
            std::slice::from_ref(&m), "or", "welcome to phpMyAdmin", &h(), 200, &vars),
            "a confirming dsl matcher that matches must still report");
    }
}

#[cfg(test)]
mod workflow_exec_tests {
    use super::*;

    fn tinfo(name: &str, sev: &str, tags: Vec<&str>) -> TemplateInfo {
        TemplateInfo {
            name: name.into(),
            severity: sev.into(),
            description: String::new(),
            tags: tags.into_iter().map(String::from).collect(),
            reference: vec![],
            cwe: vec![],
            remediation: String::new(),
        }
    }

    fn detection_template(id: &str, tag: &str) -> Template {
        Template {
            id: id.into(),
            info: tinfo("Detect X", "info", vec![tag]),
            variables: HashMap::new(),
            requests: vec![],
            dns: vec![],
            tcp: vec![],
            workflows: vec![],
        }
    }

    fn workflow_template(id: &str, ref_path: &str, has_subs: bool) -> Template {
        Template {
            id: id.into(),
            info: tinfo("Chain", "high", vec!["workflow"]),
            variables: HashMap::new(),
            requests: vec![],
            dns: vec![],
            tcp: vec![],
            workflows: vec![WorkflowStep {
                template: ref_path.into(),
                tags: vec![],
                matchers: vec![],
                subtemplates: if has_subs {
                    vec![WorkflowStep {
                        template: "subtemplate-x".into(),
                        tags: vec![],
                        matchers: vec![],
                        subtemplates: vec![],
                    }]
                } else { vec![] },
            }],
        }
    }

    #[test]
    fn registry_resolves_by_exact_id() {
        let templates = vec![
            detection_template("cyweb-tmpl-CVE-2024-1234", "rce"),
            detection_template("cyweb-tmpl-CVE-2024-9999", "sqli"),
        ];
        let reg = TemplateRegistry::build(&templates);
        let wf = WorkflowStep {
            template: "cyweb-tmpl-CVE-2024-1234".into(),
            tags: vec![], matchers: vec![], subtemplates: vec![],
        };
        let resolved = reg.resolve(&wf);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].id, "cyweb-tmpl-CVE-2024-1234");
    }

    #[test]
    fn registry_resolves_by_path_suffix() {
        // Upstream nuclei uses "cves/2024/CVE-2024-1234.yaml" style;
        // we should resolve to our suffix-matching id.
        let templates = vec![detection_template("cyweb-tmpl-CVE-2024-1234", "rce")];
        let reg = TemplateRegistry::build(&templates);
        let wf = WorkflowStep {
            template: "cves/2024/CVE-2024-1234.yaml".into(),
            tags: vec![], matchers: vec![], subtemplates: vec![],
        };
        let resolved = reg.resolve(&wf);
        assert_eq!(resolved.len(), 1);
    }

    #[test]
    fn registry_resolves_by_tags() {
        let templates = vec![
            detection_template("a", "rce"),
            detection_template("b", "rce"),
            detection_template("c", "sqli"),
        ];
        let reg = TemplateRegistry::build(&templates);
        let wf = WorkflowStep {
            template: String::new(),
            tags: vec!["rce".into()],
            matchers: vec![],
            subtemplates: vec![],
        };
        let resolved = reg.resolve(&wf);
        assert_eq!(resolved.len(), 2);
        assert!(resolved.iter().any(|t| t.id == "a"));
        assert!(resolved.iter().any(|t| t.id == "b"));
    }

    #[tokio::test]
    async fn unresolved_workflow_emits_info_finding() {
        // When the registry has nothing matching, we should emit
        // exactly one Info-severity placeholder per workflow step.
        let wf_tpl = workflow_template("workflow-1", "nonexistent", false);
        let templates = vec![wf_tpl.clone()];
        let reg = TemplateRegistry::build(&templates);
        let client = reqwest::Client::new();
        let mut visited = std::collections::HashSet::new();
        let findings = execute_template(
            &client, "https://example.com", &wf_tpl, &reg, &mut visited, 0,
        ).await.findings;
        assert_eq!(findings.len(), 1);
        assert!(findings[0].id.contains("WORKFLOW-UNRESOLVED"));
        assert_eq!(findings[0].severity, Severity::Info);
    }

    #[tokio::test]
    async fn cycle_protection_does_not_recurse_forever() {
        // Workflow A → Workflow A (self-cycle). Should terminate.
        let tpl = Template {
            id: "wf-cycle".into(),
            info: tinfo("Cycle", "info", vec![]),
            variables: HashMap::new(),
            requests: vec![],
            dns: vec![], tcp: vec![],
            workflows: vec![WorkflowStep {
                template: "wf-cycle".into(),
                tags: vec![], matchers: vec![], subtemplates: vec![],
            }],
        };
        let templates = vec![tpl.clone()];
        let reg = TemplateRegistry::build(&templates);
        let client = reqwest::Client::new();
        let mut visited = std::collections::HashSet::new();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            execute_template(&client, "https://x", &tpl, &reg, &mut visited, 0),
        ).await;
        assert!(result.is_ok(), "cycle protection failed — execute_template hung");
    }

    #[tokio::test]
    async fn depth_cap_truncates_long_chains() {
        // Build a chain of 10 workflows each pointing at the next.
        // Depth cap is 5 — execution should stop before reaching #9.
        let templates: Vec<Template> = (0..10).map(|i| {
            let next = format!("wf-{}", i + 1);
            Template {
                id: format!("wf-{}", i),
                info: tinfo(&format!("Step {}", i), "info", vec![]),
                variables: HashMap::new(),
                requests: vec![], dns: vec![], tcp: vec![],
                workflows: vec![WorkflowStep {
                    template: next,
                    tags: vec![], matchers: vec![], subtemplates: vec![],
                }],
            }
        }).collect();
        let reg = TemplateRegistry::build(&templates);
        let client = reqwest::Client::new();
        let mut visited = std::collections::HashSet::new();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            execute_template(&client, "https://x", &templates[0], &reg, &mut visited, 0),
        ).await;
        assert!(result.is_ok(), "depth cap failed — recursion exceeded 5 levels without bound");
    }

    // ── Per-check coverage emission ────────────────────────────────────────

    #[tokio::test]
    async fn coverage_empty_templates_is_empty() {
        let client = reqwest::Client::new();
        let (findings, coverage) =
            run_templates_with_coverage(&client, "https://example.com", &[], 4).await;
        assert!(findings.is_empty());
        assert!(coverage.is_empty());
    }

    #[tokio::test]
    async fn coverage_records_ran_found_when_template_fires() {
        // An unresolved-workflow template raises exactly one Info finding
        // without touching the network, so the check demonstrably fired →
        // ran_found, keyed by the template's display id.
        let wf_tpl = workflow_template("wf-cov", "nonexistent", false);
        let templates = vec![wf_tpl];
        let client = reqwest::Client::new();
        let (findings, coverage) =
            run_templates_with_coverage(&client, "https://example.com", &templates, 4).await;
        assert_eq!(findings.len(), 1);
        assert_eq!(coverage.len(), 1);
        assert_eq!(coverage[0].check_id, "wf-cov");
        assert_eq!(coverage[0].outcome, "ran_found");
        assert_eq!(coverage[0].findings, 1);
    }

    #[tokio::test]
    async fn coverage_records_errored_when_target_unreachable() {
        // A template whose single request cannot reach the target must NOT be
        // recorded ran_clean — we have no proof the check assessed anything.
        // 127.0.0.1:9 (discard) refuses immediately, so this stays offline-safe.
        let req: RequestStep = serde_json::from_str(r#"{"path":["/"]}"#).unwrap();
        let tpl = Template {
            id: "http-cov".into(),
            info: tinfo("Probe", "info", vec!["misc"]),
            variables: HashMap::new(),
            requests: vec![req],
            dns: vec![],
            tcp: vec![],
            workflows: vec![],
        };
        let templates = vec![tpl];
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(2))
            .build()
            .unwrap();
        let (findings, coverage) =
            run_templates_with_coverage(&client, "http://127.0.0.1:9", &templates, 4).await;
        assert!(findings.is_empty());
        assert_eq!(coverage.len(), 1);
        assert_eq!(coverage[0].check_id, "http-cov");
        assert_eq!(
            coverage[0].outcome, "errored",
            "an unreachable check must never be recorded ran_clean",
        );
    }
}
