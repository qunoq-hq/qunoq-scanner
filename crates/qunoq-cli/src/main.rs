//! qunoq: find the cryptography in your code, binaries, container images and endpoints, and see what
//! quantum computers will break.

mod policy;
mod project;
mod report;
mod style;
mod upload;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use policy::{FailOn, Policy};
use qunoq_engine::export::{to_cbom_for, to_csv, to_sarif_with, to_sbom, Suppressed};
use qunoq_engine::{report as summary, scan_path, Finding, ScanOptions};
use report::{EndpointReport, Gate, ScanReport};
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};
use style::Style;

#[derive(Parser)]
#[command(
    name = "qunoq",
    version,
    about = "Find the cryptography in your code, binaries, container images and endpoints, and see what quantum computers will break.",
    after_help = "Examples:\n  qunoq scan .                         Scan a repository\n  qunoq scan . --html report.html      Also write an HTML report\n  qunoq ci . --sarif qunoq.sarif       CI gate: fail on high findings, write SARIF\n  qunoq scan image.tar                 Scan a container image saved with `docker save`\n  qunoq tls example.com                Check a TLS endpoint for post-quantum key exchange\n  qunoq ssh git.example.com            Check an SSH server's algorithms\n\nDocs: https://github.com/qunoq-hq/qunoq-scanner"
)]
struct Cli {
    /// Disable colors (also honors NO_COLOR)
    #[arg(long, global = true)]
    no_color: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a directory, a single file or binary, or a container image archive
    Scan(ScanArgs),
    /// Scan with CI defaults: fail on high findings, skip build output and dependency folders
    Ci(ScanArgs),
    /// Check TLS endpoints: protocol versions, post-quantum key exchange, certificate
    Tls(EndpointArgs),
    /// Check SSH servers: key exchange (post-quantum or not), host key and cipher algorithms
    Ssh(EndpointArgs),
    /// Upload a JSON report's metadata to your Qunoq account (needs QUNOQ_TOKEN)
    Upload(UploadArgs),
    /// Write a starter qunoq.toml policy in the current directory
    Init,
    /// List the detection rules
    Rules {
        /// Print as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
    Cbom,
    /// CycloneDX 1.6 SBOM: every package the lockfiles and manifests name, with the links between them
    Sbom,
    Csv,
    Html,
    Markdown,
    /// The data behind the HTML report (used to develop the report UI).
    #[value(hide = true)]
    ReportData,
}

#[derive(Args)]
struct ScanArgs {
    /// Directory, file, binary, or image archive from `docker save` (default: current directory)
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Format written to stdout (or to --output)
    #[arg(short, long, default_value = "text")]
    format: Format,
    /// Write the --format output to this file instead of stdout
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Also write SARIF 2.1.0 (GitHub code scanning) to this file
    #[arg(long, value_name = "FILE")]
    sarif: Option<PathBuf>,
    /// Also write a CycloneDX 1.6 CBOM to this file
    #[arg(long, value_name = "FILE")]
    cbom: Option<PathBuf>,
    /// Also write a CycloneDX 1.6 SBOM (every package from the lockfiles, with dependencies) to this file
    #[arg(long, value_name = "FILE")]
    sbom: Option<PathBuf>,
    /// Also write the JSON report to this file
    #[arg(long, value_name = "FILE")]
    json: Option<PathBuf>,
    /// Also write a self-contained HTML report to this file
    #[arg(long, value_name = "FILE")]
    html: Option<PathBuf>,
    /// Also write a Markdown summary to this file (for CI job summaries and PR comments)
    #[arg(long, value_name = "FILE")]
    markdown: Option<PathBuf>,
    /// Skip paths matching this gitignore-style glob (repeatable)
    #[arg(long, value_name = "GLOB")]
    exclude: Vec<String>,
    /// Policy file (default: qunoq.toml in the scanned directory, if present)
    #[arg(long, value_name = "FILE")]
    policy: Option<PathBuf>,
    /// Exit with code 1 if a finding is at or above this severity: critical, high, medium, low, never
    #[arg(long, value_name = "SEVERITY")]
    fail_on: Option<String>,
    /// Let findings in tests and vendored code fail the build too
    #[arg(long)]
    gate_all_paths: bool,
    /// Do not analyze compiled binaries
    #[arg(long)]
    no_binaries: bool,
    /// Third-party audit of someone else's code: read every file (ignore files, docs and files up to 128 MB
    /// included) and do not apply the scanned directory's own qunoq.toml. Files still not read are listed.
    #[arg(long)]
    audit: bool,
    /// Images: also scan operating-system folders (bin, lib, usr/lib, ...)
    #[arg(long)]
    include_system: bool,
    /// List every finding in terminal output (default: top 10)
    #[arg(long)]
    all: bool,
    /// Upload findings metadata (never source code) to your Qunoq account. Needs QUNOQ_TOKEN.
    #[arg(long)]
    upload: bool,
    /// Replace file paths with hashes in the upload
    #[arg(long)]
    redact_paths: bool,
    /// Qunoq API base URL for --upload
    #[arg(long, env = "QUNOQ_API_URL", default_value = upload::DEFAULT_API, hide_default_value = true)]
    api_url: String,
    /// Print nothing except the requested output
    #[arg(short, long)]
    quiet: bool,
}

#[derive(Args)]
struct EndpointArgs {
    /// host, host:port or URL (repeatable)
    targets: Vec<String>,
    /// Read more targets from a file, one per line (# comments allowed)
    #[arg(long, value_name = "FILE")]
    targets_file: Option<PathBuf>,
    /// text, json, markdown or html
    #[arg(short, long, default_value = "text")]
    format: Format,
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Connection timeout in seconds
    #[arg(long, default_value_t = 8)]
    timeout: u64,
    /// Exit with code 1 if an endpoint has an issue at or above this severity: high, medium, low, never
    #[arg(long, default_value = "never")]
    fail_on: String,
    /// Upload results to your Qunoq account. Needs QUNOQ_TOKEN.
    #[arg(long)]
    upload: bool,
    #[arg(long, env = "QUNOQ_API_URL", default_value = upload::DEFAULT_API, hide_default_value = true)]
    api_url: String,
}

#[derive(Args)]
struct UploadArgs {
    /// JSON report from `qunoq scan --format json` or `qunoq tls/ssh --format json`
    file: PathBuf,
    /// Print exactly what would be sent, and send nothing
    #[arg(long)]
    dry_run: bool,
    /// Replace file paths with hashes
    #[arg(long)]
    redact_paths: bool,
    #[arg(long, env = "QUNOQ_API_URL", default_value = upload::DEFAULT_API, hide_default_value = true)]
    api_url: String,
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_env("QUNOQ_LOG"))
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("qunoq: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    let stdout_tty = std::io::stdout().is_terminal();
    match cli.command {
        Command::Scan(a) => scan(a, false, cli.no_color, stdout_tty),
        Command::Ci(a) => scan(a, true, cli.no_color, stdout_tty),
        Command::Tls(a) => endpoints(a, true, cli.no_color, stdout_tty),
        Command::Ssh(a) => endpoints(a, false, cli.no_color, stdout_tty),
        Command::Upload(a) => upload_file(a),
        Command::Init => {
            let p = Path::new(policy::FILE_NAME);
            if p.exists() {
                bail!("{} already exists", policy::FILE_NAME);
            }
            fs::write(p, policy::TEMPLATE)?;
            println!(
                "Wrote {}. Edit fail_on and [[allow]] entries, then commit it.",
                policy::FILE_NAME
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Rules { json } => {
            let rules = rules_list();
            if json {
                println!("{}", serde_json::to_string_pretty(&rules)?);
            } else {
                for r in &rules {
                    println!(
                        "{:<34} {:<8} {:<14} {}",
                        r["id"].as_str().unwrap_or(""),
                        r["severity"].as_str().unwrap_or(""),
                        r["algorithm"].as_str().unwrap_or(""),
                        r["title"].as_str().unwrap_or("")
                    );
                }
                eprintln!(
                    "\n{} pattern rules. Binary, OS package and container checks are built in.",
                    rules.len()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn rules_list() -> Vec<serde_json::Value> {
    let mut v: Vec<serde_json::Value> = qunoq_engine::rules()
        .iter()
        .map(|r| serde_json::json!({ "id": r.id, "title": r.title, "category": r.category, "algorithm": r.algorithm, "severity": r.severity, "languages": r.languages }))
        .collect();
    v.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    v
}

/// Write `body` to a file, or to stdout.
fn emit(body: &str, output: Option<&Path>) -> Result<()> {
    match output {
        Some(p) => fs::write(p, body).with_context(|| format!("writing {}", p.display())),
        None => {
            print!("{body}");
            Ok(())
        }
    }
}

fn scan(a: ScanArgs, ci: bool, no_color: bool, stdout_tty: bool) -> Result<ExitCode> {
    let started = Instant::now();
    if !a.path.exists() {
        bail!("{} does not exist", a.path.display());
    }
    // Policy: explicit file, else qunoq.toml in the scanned directory. An audit never lets the audited code decide
    // what is skipped or accepted, so it only uses a policy passed explicitly.
    let policy_path = a.policy.clone().or_else(|| {
        if a.audit {
            return None;
        }
        let p = if a.path.is_dir() {
            a.path.join(policy::FILE_NAME)
        } else {
            PathBuf::from(policy::FILE_NAME)
        };
        p.is_file().then_some(p)
    });
    let mut pol = match &policy_path {
        Some(p) => Policy::load(p)?,
        None => Policy::default(),
    };
    if policy_path.is_none() && ci {
        pol.fail_on = FailOn::At(qunoq_engine::Severity::High);
    }
    if let Some(f) = &a.fail_on {
        pol.fail_on = FailOn::parse(f)?;
    }
    if a.gate_all_paths {
        pol.gate_all_paths = true;
    }

    let mut opts = if ci {
        ScanOptions::for_ci()
    } else {
        ScanOptions::default()
    };
    opts.exclude.retain(|e| e != "corpus/**");
    if a.audit {
        opts.exclude.clear();
        opts.audit = true;
    }
    opts.exclude.extend(pol.exclude.iter().cloned());
    opts.exclude.extend(a.exclude.iter().cloned());
    opts.skip_binaries = a.no_binaries;
    opts.full_graph = a.sbom.is_some() || a.format == Format::Sbom;

    let progress = !a.quiet && std::io::stderr().is_terminal();
    if progress {
        eprint!("Scanning {}…\r", a.path.display());
    }
    let (result, kind, image) =
        if a.path.is_file() && qunoq_engine::image::is_image_archive(&a.path) {
            let (r, tag) = qunoq_engine::image::scan_image(&a.path, &opts, a.include_system)?;
            (r, "container image", tag)
        } else if a.path.is_file() {
            // A single file or binary: scan a private copy so paths read as the file name.
            let tmp = tempfile::tempdir()?;
            let name = a.path.file_name().context("file has no name")?;
            fs::copy(&a.path, tmp.path().join(name))?;
            let mut r = scan_path(tmp.path(), &opts)?;
            r.root = a.path.clone();
            (r, "file", None)
        } else {
            (scan_path(&a.path, &opts)?, "directory", None)
        };
    if progress {
        eprint!("{}\r", " ".repeat(60));
    }

    // Split findings into accepted-by-policy and active, then count what blocks the build.
    let by_id: std::collections::HashMap<&str, &qunoq_engine::CryptoAsset> =
        result.assets.iter().map(|x| (x.id.as_str(), x)).collect();
    let mut active: Vec<Finding> = Vec::new();
    let mut suppressed: Vec<(Finding, String)> = Vec::new();
    for f in &result.findings {
        match by_id.get(f.asset_id.as_str()).and_then(|x| pol.allowed(x)) {
            Some(reason) => suppressed.push((f.clone(), reason.to_string())),
            None => active.push(f.clone()),
        }
    }
    let blocking = active
        .iter()
        .filter(|f| {
            by_id
                .get(f.asset_id.as_str())
                .map(|x| pol.blocks(f, x))
                .unwrap_or(false)
        })
        .count();
    drop(by_id);
    let summary = summary::summarize(&result, &active);
    let report = ScanReport {
        target: a.path.display().to_string(),
        kind,
        image,
        result,
        active,
        suppressed,
        summary,
        gate: Gate {
            fail_on: pol.fail_on,
            all_paths: pol.gate_all_paths,
            blocking,
            policy: pol.source.clone(),
        },
        elapsed: started.elapsed(),
    };

    let render = |f: Format, color: bool| -> Result<String> {
        Ok(match f {
            Format::Text => report::text_scan(&report, Style { on: color }, a.all),
            Format::Json => serde_json::to_string_pretty(&report::json_scan(&report))? + "\n",
            Format::Sarif => {
                let sup: Vec<Suppressed> = report
                    .suppressed
                    .iter()
                    .map(|(f, r)| Suppressed {
                        finding: f,
                        reason: r.clone(),
                    })
                    .collect();
                to_sarif_with(&report.result, &report.active, &sup)? + "\n"
            }
            Format::Cbom => {
                let subject = project::subject(&a.path, report.kind, report.image.as_deref());
                to_cbom_for(&report.result, subject.as_ref())? + "\n"
            }
            Format::Sbom => to_sbom(&report.result)? + "\n",
            Format::Csv => to_csv(&report.result)?,
            Format::Html => report::render_page(&report::scan_view(&report)),
            Format::ReportData => serde_json::to_string_pretty(&report::scan_view(&report))? + "\n",
            Format::Markdown => report::markdown_scan(&report),
        })
    };
    let color = a.output.is_none() && Style::detect(no_color, stdout_tty).on;
    emit(&render(a.format, color)?, a.output.as_deref())?;
    for (path, f) in [
        (&a.sarif, Format::Sarif),
        (&a.cbom, Format::Cbom),
        (&a.sbom, Format::Sbom),
        (&a.json, Format::Json),
        (&a.html, Format::Html),
        (&a.markdown, Format::Markdown),
    ] {
        if let Some(p) = path {
            emit(&render(f, false)?, Some(p))?;
            if !a.quiet {
                eprintln!("Wrote {}", p.display());
            }
        }
    }
    // In CI, a text summary on stderr when stdout carries a machine format, so logs stay readable.
    if ci && !a.quiet && a.format != Format::Text && a.output.is_none() {
        eprint!(
            "{}",
            report::text_scan(
                &report,
                Style::detect(no_color, std::io::stderr().is_terminal()),
                false
            )
        );
    }

    if a.upload {
        let source = upload::source_context(Some(&a.path));
        let payload = upload::scan_payload(&report::json_scan(&report), source, a.redact_paths)?;
        match upload::token().and_then(|t| upload::send(&a.api_url, &t, &payload)) {
            Ok(_) => {
                if !a.quiet {
                    eprintln!(
                        "Uploaded findings metadata ({} assets) to {}",
                        report.result.assets.len(),
                        a.api_url
                    );
                }
            }
            // An upload problem never changes the build result; it is reported and the run continues.
            Err(e) => eprintln!("qunoq: warning: upload failed: {e:#}"),
        }
    }

    Ok(if report.gate.failed() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn endpoints(a: EndpointArgs, tls: bool, no_color: bool, stdout_tty: bool) -> Result<ExitCode> {
    let mut targets = a.targets.clone();
    if let Some(f) = &a.targets_file {
        let text = fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?;
        targets.extend(
            text.lines()
                .map(|l| l.split('#').next().unwrap_or("").trim().to_string())
                .filter(|l| !l.is_empty()),
        );
    }
    if targets.is_empty() {
        bail!(
            "give at least one target, for example: qunoq {} example.com",
            if tls { "tls" } else { "ssh" }
        );
    }
    let fail_on = FailOn::parse(&a.fail_on)?;
    let timeout = Duration::from_secs(a.timeout.max(1));
    let mut rep = EndpointReport {
        tls: Vec::new(),
        ssh: Vec::new(),
        errors: Vec::new(),
        gate: Gate {
            fail_on,
            all_paths: true,
            blocking: 0,
            policy: None,
        },
    };
    // Probe up to 8 endpoints at a time; results keep the order given.
    type Probed =
        Result<Result<qunoq_probe::tls::TlsReport, qunoq_probe::ssh::SshReport>, (String, String)>;
    let results: Vec<Probed> = std::thread::scope(|s| {
        let chunk = targets.len().div_ceil(8).max(1);
        let handles: Vec<_> = targets
            .chunks(chunk)
            .map(|part| {
                s.spawn(move || {
                    part.iter()
                        .map(|t| -> Probed {
                            if tls {
                                qunoq_probe::tls::probe(t, timeout)
                                    .map(Ok)
                                    .map_err(|e| (t.clone(), e.to_string()))
                            } else {
                                qunoq_probe::ssh::probe(t, timeout)
                                    .map(Err)
                                    .map_err(|e| (t.clone(), e.to_string()))
                            }
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    });
    for r in results {
        match r {
            Ok(Ok(t)) => rep.tls.push(t),
            Ok(Err(s)) => rep.ssh.push(s),
            Err(e) => rep.errors.push(e),
        }
    }
    let as_engine = |s: qunoq_probe::Severity| match s {
        qunoq_probe::Severity::High => qunoq_engine::Severity::High,
        qunoq_probe::Severity::Medium => qunoq_engine::Severity::Medium,
        qunoq_probe::Severity::Low => qunoq_engine::Severity::Low,
        qunoq_probe::Severity::Info => qunoq_engine::Severity::Info,
    };
    rep.gate.blocking = rep
        .tls
        .iter()
        .flat_map(|t| &t.issues)
        .chain(rep.ssh.iter().flat_map(|s| &s.issues))
        .filter(|i| fail_on.blocks(as_engine(i.severity)))
        .count();

    let body = match a.format {
        Format::Text => report::text_endpoints(
            &rep,
            Style {
                on: a.output.is_none() && Style::detect(no_color, stdout_tty).on,
            },
        ),
        Format::Json => serde_json::to_string_pretty(&report::json_endpoints(&rep))? + "\n",
        Format::Markdown => report::markdown_endpoints(&rep),
        Format::Html => report::render_page(&report::endpoint_view(&rep)),
        Format::ReportData => serde_json::to_string_pretty(&report::endpoint_view(&rep))? + "\n",
        _ => bail!("tls and ssh support text, json, markdown and html output"),
    };
    emit(&body, a.output.as_deref())?;
    if a.upload {
        let payload =
            upload::endpoint_payload(&report::json_endpoints(&rep), upload::source_context(None));
        match upload::token().and_then(|t| upload::send(&a.api_url, &t, &payload)) {
            Ok(_) => eprintln!(
                "Uploaded {} endpoint results to {}",
                rep.tls.len() + rep.ssh.len(),
                a.api_url
            ),
            Err(e) => eprintln!("qunoq: warning: upload failed: {e:#}"),
        }
    }
    Ok(if rep.tls.is_empty() && rep.ssh.is_empty() {
        ExitCode::from(2)
    } else if rep.gate.failed() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn upload_file(a: UploadArgs) -> Result<ExitCode> {
    let text =
        fs::read_to_string(&a.file).with_context(|| format!("reading {}", a.file.display()))?;
    let v: serde_json::Value = serde_json::from_str(&text)
        .context("the file is not JSON; use qunoq scan --format json")?;
    let source = upload::source_context(Some(Path::new(".")));
    let payload = if v.get("assets").is_some() {
        upload::scan_payload(&v, source, a.redact_paths)?
    } else if v.get("tls").is_some() || v.get("ssh").is_some() {
        upload::endpoint_payload(&v, source)
    } else {
        bail!("not a qunoq JSON report");
    };
    if a.dry_run {
        println!("{}", serde_json::to_string_pretty(&payload)?);
        eprintln!("Dry run: nothing was sent. This is the complete payload.");
        return Ok(ExitCode::SUCCESS);
    }
    let token = upload::token()?;
    let resp = upload::send(&a.api_url, &token, &payload)?;
    println!(
        "Uploaded to {}. {}",
        a.api_url,
        resp.chars().take(300).collect::<String>()
    );
    Ok(ExitCode::SUCCESS)
}
