use ammit::model::{DEFAULT_MODEL_PATH, MAX_MODEL_BYTES, Model};
use ammit::{check, context, date, diff, git, output, scan};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
Ammit weighs every change against your threat model.

Usage:
  ammit check   [--root DIR] [--model FILE] [--format text|json|sarif]
  ammit diff    --base REF [--root DIR] [--model FILE] [--format text|json|sarif]
  ammit context [--root DIR] [--model FILE] [--format text|json] PATH...
  ammit init    [--root DIR]
  ammit --version

`diff` compares with the threat model at a git commit and reports what the change
weakens.

Exit codes: 0 passed, 1 check or diff found errors, 2 Ammit could not run.";

struct Args {
    command: String,
    root: PathBuf,
    model: Option<PathBuf>,
    format: String,
    base: Option<String>,
    paths: Vec<String>,
}

fn parse_args() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let command = it.next().ok_or_else(|| USAGE.to_string())?;
    let mut args = Args {
        command,
        root: PathBuf::from("."),
        model: None,
        format: "text".into(),
        base: None,
        paths: Vec::new(),
    };
    while let Some(a) = it.next() {
        match a.as_str() {
            "--root" => args.root = it.next().ok_or("--root needs a directory")?.into(),
            "--model" => args.model = Some(it.next().ok_or("--model needs a file")?.into()),
            "--format" => args.format = it.next().ok_or("--format needs text, json or sarif")?,
            "--base" => args.base = Some(it.next().ok_or("--base needs a git ref")?),
            "--" => args.paths.extend(it.by_ref()),
            s if s.starts_with("--") => return Err(format!("unknown option {s}\n\n{USAGE}")),
            _ => args.paths.push(a),
        }
    }
    Ok(args)
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    match args.command.as_str() {
        "--version" | "-V" | "version" => {
            println!("ammit {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "--help" | "-h" | "help" => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        "check" => run_check(&args),
        "diff" => run_diff(&args),
        "context" => run_context(&args),
        "init" => run_init(&args),
        other => {
            eprintln!("unknown command {other}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn model_path(args: &Args) -> PathBuf {
    args.model
        .clone()
        .unwrap_or_else(|| args.root.join(DEFAULT_MODEL_PATH))
}

/// The model path relative to the root, with forward slashes, if it lies inside it.
fn model_rel(root: &Path, model: &Path) -> Option<String> {
    let root = root.canonicalize().ok()?;
    let model = model.canonicalize().ok()?;
    let rel = model.strip_prefix(&root).ok()?;
    Some(
        rel.components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/"),
    )
}

fn load(args: &Args) -> Result<(Model, scan::ScanResult, String), String> {
    let path = model_path(args);
    let model = Model::load(&path).map_err(|e| format!("{e} ({})", path.display()))?;
    let rel = model_rel(&args.root, &path);
    let scanned = scan::scan(&args.root, &model.scan.exclude, rel.as_deref())
        .map_err(|e| format!("cannot scan {}: {e}", args.root.display()))?;
    Ok((
        model,
        scanned,
        rel.unwrap_or_else(|| DEFAULT_MODEL_PATH.into()),
    ))
}

fn run_check(args: &Args) -> ExitCode {
    let (model, scanned, rel) = match load(args) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("ammit: {msg}");
            return ExitCode::from(2);
        }
    };
    let report = check::check(&model, &scanned, date::today());
    let text = match args.format.as_str() {
        "text" => output::text(&report),
        "json" => output::json(&report),
        "sarif" => output::sarif(&report.findings, &rel),
        other => {
            eprintln!("ammit: unknown format {other}");
            return ExitCode::from(2);
        }
    };
    println!("{}", text.trim_end());
    if report.failed() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// Everything `diff` needs: the current model and scan, and the
/// comparison with the base commit.
fn compare_with_base(
    args: &Args,
) -> Result<(Model, scan::ScanResult, String, diff::DiffReport), String> {
    let base = args
        .base
        .as_deref()
        .ok_or_else(|| format!("--base REF is required\n\n{USAGE}"))?;
    let (model, scanned, rel) = load(args)?;
    let root = &args.root;
    let commit = git::resolve(root, base).map_err(|e| e.to_string())?;
    let base_model = git::file_at(root, &commit, &rel, MAX_MODEL_BYTES as usize)
        .map_err(|e| format!("{e} (the threat model at {base})"))?
        .map(|bytes| Model::parse_bytes(&bytes))
        .transpose()
        .map_err(|e| format!("at {base}: {e}"))?;
    let changed = git::changed_files(root, &commit).map_err(|e| e.to_string())?;

    let mut changes = diff::Changes::default();
    for (change, path) in &changed {
        if !scan::reads_markers_from(path, &model.scan.exclude, Some(&rel)) {
            continue;
        }
        if *change == git::Change::Added {
            changes.added_files.push(path.clone());
        } else if let Some(bytes) =
            // A base file over the limit is skipped, as the scanner would skip it.
            git::file_at(root, &commit, path, scan::MAX_FILE_BYTES as usize).or_else(
                    |e| match e {
                        git::GitError::TooLarge(_) => Ok(None),
                        other => Err(other.to_string()),
                    },
                )?
            && !bytes.iter().take(8192).any(|b| *b == 0)
        {
            let mut old = scan::ScanResult::default();
            scan::scan_text(&String::from_utf8_lossy(&bytes), path, &mut old);
            changes.base_markers.extend(old.markers);
        }
        changes
            .head_markers
            .extend(scanned.markers.iter().filter(|m| &m.file == path).cloned());
    }
    let findings = diff::compare(base_model.as_ref(), &model, &changes);
    let report = diff::DiffReport {
        base: base.to_string(),
        base_commit: commit,
        changed_files: changed.into_iter().map(|(_, p)| p).collect(),
        findings,
    };
    Ok((model, scanned, rel, report))
}

fn run_diff(args: &Args) -> ExitCode {
    let (_, _, rel, report) = match compare_with_base(args) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("ammit: {msg}");
            return ExitCode::from(2);
        }
    };
    let text = match args.format.as_str() {
        "text" => output::diff_text(&report),
        "json" => output::diff_json(&report),
        "sarif" => output::sarif(&report.findings, &rel),
        other => {
            eprintln!("ammit: unknown format {other}");
            return ExitCode::from(2);
        }
    };
    println!("{}", text.trim_end());
    if report.failed() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn run_context(args: &Args) -> ExitCode {
    if args.paths.is_empty() {
        eprintln!("ammit: context needs at least one path\n\n{USAGE}");
        return ExitCode::from(2);
    }
    let (model, scanned, _) = match load(args) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("ammit: {msg}");
            return ExitCode::from(2);
        }
    };
    let report = check::check(&model, &scanned, date::today());
    let ctx = context::context(&model, &args.paths, &report.evidence);
    match args.format.as_str() {
        "json" => println!("{}", serde_json::to_string_pretty(&ctx).unwrap_or_default()),
        _ => print!("{}", context::text(&ctx)),
    }
    ExitCode::SUCCESS
}

fn run_init(args: &Args) -> ExitCode {
    let path = args.root.join(DEFAULT_MODEL_PATH);
    if path.exists() {
        eprintln!("ammit: {} already exists; nothing written", path.display());
        return ExitCode::from(2);
    }
    if let Some(dir) = path.parent()
        && let Err(e) = std::fs::create_dir_all(dir)
    {
        eprintln!("ammit: cannot create {}: {e}", dir.display());
        return ExitCode::from(2);
    }
    match std::fs::write(&path, ammit::STARTER_MODEL) {
        Ok(()) => {
            println!(
                "Wrote {}. Describe your system and its threats there, then run `ammit check`.",
                path.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("ammit: cannot write {}: {e}", path.display());
            ExitCode::from(2)
        }
    }
}
