use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use clap::{Parser, Subcommand};
use codechisel_core::{
    distill_context, run_pipeline, scan_secrets, shrink_terminal_output, strip_slop_comments,
    DistillOptions, Language, ParsedDocument, PipelineConfig,
};
use codechisel_index::{
    index_directory, save_observation, search_memory, search_symbols, ChiselStore,
};
use walkdir::WalkDir;

#[derive(Parser)]
#[command(
    name = "codechisel",
    version,
    about = "Single-Pass AST Firewall, Context Distiller, Symbol Index & Persistent Memory for AI Coding Agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan files for hardcoded API keys, tokens, and high-entropy secrets.
    Guard {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Detect or strip redundant AI-generated inline comments.
    Clean {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        write: bool,
    },
    /// Single-pass gatekeeper checking both secrets and AI comment slop.
    Check {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Distill source file(s) by folding irrelevant function bodies to save tokens.
    Pack {
        path: PathBuf,
        #[arg(long)]
        focus: Vec<String>,
        #[arg(long, default_value_t = 0)]
        depth: usize,
    },
    /// Compress noisy terminal output read from stdin.
    Shrink {
        #[arg(long, default_value_t = 80)]
        max_lines: usize,
    },
    /// Run a shell command and compress its stdout/stderr for AI agent consumption.
    Run {
        #[arg(long, default_value_t = 80)]
        max_lines: usize,
        #[arg(required = true, trailing_var_arg = true)]
        cmd: Vec<String>,
    },
    /// Index codebase symbols into .codechisel/index.db.
    Index {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Query indexed symbols without reading full files.
    Query {
        query: String,
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Save or recall persistent session memories.
    Memory {
        #[command(subcommand)]
        action: MemoryAction,
    },
    /// Start the MCP stdio server for AI coding agents.
    Mcp,
}

#[derive(Subcommand)]
enum MemoryAction {
    Save {
        category: String,
        title: String,
        content: String,
        #[arg(long)]
        session: Option<String>,
    },
    Recall {
        query: String,
        #[arg(long, default_value_t = 5)]
        limit: usize,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match cli.command {
        Commands::Guard { path } => {
            let files = collect_guard_files(&path)?;
            let mut total_findings = 0usize;
            for file in files {
                if is_env_file(&file) {
                    let src = std::fs::read_to_string(&file)?;
                    let wrapped: String = src
                        .lines()
                        .filter(|l| !l.trim_start().starts_with('#') && l.contains('='))
                        .map(|l| {
                            let (k, v) = l.split_once('=').unwrap();
                            let val = v.trim().trim_matches('"').trim_matches('\'');
                            format!("const {} = \"{}\";", k.trim(), val.replace('"', "\\\""))
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    let doc = ParsedDocument::parse(&wrapped, Language::TypeScript)?;
                    for f in scan_secrets(&doc, Some(&file)) {
                        total_findings += 1;
                        println!(
                            "{}:{}:{} [{}] {}",
                            file.display(),
                            f.line,
                            f.column,
                            f.rule,
                            f.redacted_preview
                        );
                    }
                    continue;
                }
                let Some(lang) = Language::from_path(&file) else {
                    continue;
                };
                let src = std::fs::read_to_string(&file)?;
                let doc = ParsedDocument::parse(&src, lang)?;
                let findings = scan_secrets(&doc, Some(&file));
                for f in findings {
                    total_findings += 1;
                    println!(
                        "{}:{}:{} [{}] {}",
                        file.display(),
                        f.line,
                        f.column,
                        f.rule,
                        f.redacted_preview
                    );
                }
            }
            if total_findings > 0 {
                return Ok(ExitCode::from(1));
            }
        }
        Commands::Clean { path, write } => {
            for file in collect_supported_files(&path)? {
                let Some(lang) = Language::from_path(&file) else {
                    continue;
                };
                let src = std::fs::read_to_string(&file)?;
                let doc = ParsedDocument::parse(&src, lang)?;
                let res = strip_slop_comments(&doc);
                if res.removed_count > 0 {
                    if write {
                        std::fs::write(&file, &res.cleaned_source)?;
                    }
                    println!("{}: {} slop comment(s)", file.display(), res.removed_count);
                }
            }
        }
        Commands::Check { path } => {
            let mut secret_count = 0usize;
            let mut slop_count = 0usize;
            for file in collect_guard_files(&path)? {
                if is_env_file(&file) {
                    let src = std::fs::read_to_string(&file)?;
                    let wrapped: String = src
                        .lines()
                        .filter(|l| !l.trim_start().starts_with('#') && l.contains('='))
                        .map(|l| {
                            let (k, v) = l.split_once('=').unwrap();
                            let val = v.trim().trim_matches('"').trim_matches('\'');
                            format!("const {} = \"{}\";", k.trim(), val.replace('"', "\\\""))
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    let doc = ParsedDocument::parse(&wrapped, Language::TypeScript)?;
                    for f in scan_secrets(&doc, Some(&file)) {
                        secret_count += 1;
                        println!(
                            "[SECRET] {}:{}:{} [{}] {}",
                            file.display(),
                            f.line,
                            f.column,
                            f.rule,
                            f.redacted_preview
                        );
                    }
                    continue;
                }
                let Some(lang) = Language::from_path(&file) else {
                    continue;
                };
                let src = std::fs::read_to_string(&file)?;
                let doc = ParsedDocument::parse(&src, lang)?;
                let report = run_pipeline(
                    &doc,
                    Some(&file),
                    &PipelineConfig {
                        run_secrets: true,
                        run_deslop: true,
                        run_distill: false,
                        run_symbols: false,
                        distill_options: DistillOptions::default(),
                    },
                );
                for f in &report.secrets {
                    secret_count += 1;
                    println!(
                        "[SECRET] {}:{}:{} [{}] {}",
                        file.display(),
                        f.line,
                        f.column,
                        f.rule,
                        f.redacted_preview
                    );
                }
                if let Some(deslop) = report.deslop {
                    for c in &deslop.findings {
                        slop_count += 1;
                        println!(
                            "[SLOP] {}:{} [{}] {}",
                            file.display(),
                            c.line,
                            c.reason,
                            c.text.trim()
                        );
                    }
                }
            }
            eprintln!("[codechisel] check complete: {secret_count} secret(s), {slop_count} slop comment(s)");
            if secret_count > 0 {
                return Ok(ExitCode::from(1));
            }
        }
        Commands::Pack { path, focus, depth } => {
            let lang = Language::from_path(&path)
                .ok_or_else(|| format!("unsupported file: {}", path.display()))?;
            let src = std::fs::read_to_string(&path)?;
            let doc = ParsedDocument::parse(&src, lang)?;
            let res = distill_context(
                &doc,
                &DistillOptions {
                    focus_symbols: focus,
                    neighborhood_depth: depth,
                },
            );
            println!("{}", res.distilled_source);
            eprintln!(
                "[codechisel] folded {} bodies ({:.1}% smaller: {} -> {} bytes, ~{} tokens saved)",
                res.folded_bodies,
                res.reduction_percent(),
                res.original_bytes,
                res.distilled_bytes,
                res.tokens_saved()
            );
        }
        Commands::Shrink { max_lines } => {
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf)?;
            let res = shrink_terminal_output(&buf, max_lines);
            println!("{}", res.compacted);
        }
        Commands::Run { max_lines, cmd } => {
            let (program, args) = cmd.split_first().ok_or("missing command")?;
            let output = Command::new(program).args(args).output()?;
            let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
            if !output.stderr.is_empty() {
                if !combined.is_empty() && !combined.ends_with('\n') {
                    combined.push('\n');
                }
                combined.push_str(&String::from_utf8_lossy(&output.stderr));
            }
            let res = shrink_terminal_output(&combined, max_lines);
            println!("{}", res.compacted);
            eprintln!(
                "[codechisel] compressed {} -> {} lines (profile: {:?})",
                res.original_lines, res.compacted_lines, res.profile_used
            );
            let code = output.status.code().unwrap_or(1) as u8;
            return Ok(ExitCode::from(code));
        }
        Commands::Index { path } => {
            let mut store = ChiselStore::open(&path.join(".codechisel").join("index.db"))?;
            let stats = index_directory(&mut store, &path)?;
            println!("{}", serde_json::to_string_pretty(&stats)?);
        }
        Commands::Query { query, limit } => {
            let store = ChiselStore::open(Path::new(".codechisel/index.db"))?;
            let hits = search_symbols(&store, &query, limit)?;
            println!("{}", serde_json::to_string_pretty(&hits)?);
        }
        Commands::Memory { action } => {
            let store = ChiselStore::open(Path::new(".codechisel/index.db"))?;
            match action {
                MemoryAction::Save {
                    category,
                    title,
                    content,
                    session,
                } => {
                    let id =
                        save_observation(&store, session.as_deref(), &category, &title, &content)?;
                    println!("saved memory #{id}");
                }
                MemoryAction::Recall { query, limit } => {
                    let hits = search_memory(&store, &query, limit)?;
                    println!("{}", serde_json::to_string_pretty(&hits)?);
                }
            }
        }
        Commands::Mcp => {
            codechisel_mcp::run_stdio_server()?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn is_env_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name == ".env" || name.starts_with(".env."))
}

fn collect_supported_files(path: &Path) -> Result<Vec<PathBuf>, std::io::Error> {
    if !path.exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("path does not exist: {}", path.display()),
        ));
    }
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    Ok(WalkDir::new(path)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !matches!(
                name.as_ref(),
                ".git" | "target" | "node_modules" | ".codechisel"
            )
        })
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file() && Language::from_path(e.path()).is_some())
        .map(|e| e.into_path())
        .collect())
}

fn collect_guard_files(path: &Path) -> Result<Vec<PathBuf>, std::io::Error> {
    if !path.exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("path does not exist: {}", path.display()),
        ));
    }
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    Ok(WalkDir::new(path)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !matches!(
                name.as_ref(),
                ".git" | "target" | "node_modules" | ".codechisel"
            )
        })
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_type().is_file()
                && (Language::from_path(e.path()).is_some() || is_env_file(e.path()))
        })
        .map(|e| e.into_path())
        .collect())
}
