use ammit::model::{DEFAULT_MODEL_PATH, MAX_MODEL_BYTES, Model};
use ammit::{check, context, date, diff, draft, git, openai_api, output, review, scan};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
Ammit weighs every change against your threat model.

Usage:
  ammit check   [--root DIR] [--model FILE] [--format text|json|sarif]
  ammit diff    --base REF [--root DIR] [--model FILE] [--format text|json|sarif]
                [--approved ID,...]
  ammit review  --base REF [--root DIR] [--model FILE] [--format text|json]
                [--via claude-cli|openai-api | --prompt-only]
  ammit draft   [--root DIR] [--model FILE] [--via claude-cli|openai-api [--yes] | --prompt-only]
                [PATH...]
  ammit report  [--root DIR] [--model FILE]
  ammit context [--root DIR] [--model FILE] [--format text|json] PATH...
  ammit init    [--root DIR]
  ammit --version

`diff` compares with the threat model at a git commit and reports what the change
weakens. A weaker model stops the change; `--approved T-001,policy` lets the named
threats (or the policy) through, for someone who may decide that. `review` writes a prompt for an AI reviewer and sends nothing by itself.
`--via claude-cli` asks through your installed Claude Code. `--via openai-api` asks
an OpenAI-compatible server (for example with Qwen) through `curl`; it needs
AMMIT_REVIEW_URL and AMMIT_REVIEW_MODEL, and AMMIT_REVIEW_API_KEY if there is a key.
`report` writes the threat model as a Markdown page.
`draft` shows which files an AI model would read and, with `--via`, asks it for a first
threat model. Every threat starts as open; a person decides. Existing files stay as they are.
The reviewer only suggests; it never changes an exit code.

Exit codes: 0 passed, 1 check or diff found errors, 2 Ammit could not run.";

struct Args {
    command: String,
    root: PathBuf,
    model: Option<PathBuf>,
    format: String,
    base: Option<String>,
    prompt_only: bool,
    yes: bool,
    approved: Vec<String>,
    via: Option<review::Via>,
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
        prompt_only: false,
        yes: false,
        approved: Vec::new(),
        via: None,
        paths: Vec::new(),
    };
    while let Some(a) = it.next() {
        match a.as_str() {
            "--root" => args.root = it.next().ok_or("--root needs a directory")?.into(),
            "--model" => args.model = Some(it.next().ok_or("--model needs a file")?.into()),
            "--format" => args.format = it.next().ok_or("--format needs text, json or sarif")?,
            "--base" => args.base = Some(it.next().ok_or("--base needs a git ref")?),
            "--prompt-only" => args.prompt_only = true,
            "--yes" => args.yes = true,
            "--approved" => {
                args.approved =
                    diff::parse_approved(&it.next().ok_or("--approved needs threat IDs")?)?;
            }
            "--via" => match it.next().as_deref() {
                Some("claude-cli") => args.via = Some(review::Via::ClaudeCli),
                Some("openai-api") => args.via = Some(review::Via::OpenAiApi),
                _ => return Err("--via needs claude-cli or openai-api".into()),
            },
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
            say(concat!("ammit ", env!("CARGO_PKG_VERSION")));
            ExitCode::SUCCESS
        }
        "--help" | "-h" | "help" => {
            say(USAGE);
            ExitCode::SUCCESS
        }
        "check" => run_check(&args),
        "diff" => run_diff(&args),
        "review" => run_review(&args),
        "report" => run_report(&args),
        "draft" => run_draft(&args),
        "context" => run_context(&args),
        "init" => run_init(&args),
        other => {
            eprintln!("unknown command {other}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Prints to standard output. A reader that stops early (`ammit check | head`) is not
/// a problem, and the exit code stays the verdict. Any other failure to write is one.
fn say(text: &str) {
    let mut out = std::io::stdout().lock();
    match writeln!(out, "{text}").and_then(|()| out.flush()) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
            eprintln!("ammit: cannot write the output: {e}");
            std::process::exit(2);
        }
        _ => {}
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
    say(text.trim_end());
    if report.failed() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// Everything `diff` and `review` need: the current model and scan, and the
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
    let findings = diff::compare(base_model.as_ref(), &model, &changes, &args.approved);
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
    say(text.trim_end());
    if report.failed() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// Suggestions from an AI reviewer. Whatever it answers, the exit code is 0: the
/// gate is `check` and `diff`, never the reviewer.
fn run_review(args: &Args) -> ExitCode {
    let json = match args.format.as_str() {
        "text" => false,
        "json" => true,
        other => {
            eprintln!("ammit: unknown format {other}");
            return ExitCode::from(2);
        }
    };
    let prepared = compare_with_base(args).and_then(|(model, scanned, _, report)| {
        let commit = report.base_commit.clone();
        let (patch, patch_cut) =
            git::patch(&args.root, &commit, review::MAX_PATCH_BYTES).map_err(|e| e.to_string())?;
        let checked = check::check(&model, &scanned, date::today());
        let name = wanted_model(args)?;
        let input = review::ReviewInput {
            system_name: model.system.name.clone(),
            base: report.base.clone(),
            context: context::context(&model, &report.changed_files, &checked.evidence),
            drift: report.findings,
            patch,
            patch_cut,
        };
        Ok((input, name))
    });
    let (input, name) = match prepared {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("ammit: {msg}");
            return ExitCode::from(2);
        }
    };
    let prompt = review::build_prompt(&input);
    match review::plan(args.prompt_only, args.via) {
        review::Plan::PromptOnly(reason) => {
            let out = if json {
                review::prompt_json(&prompt, reason, &name, input.patch_cut)
            } else {
                review::prompt_text(&prompt, reason)
            };
            say(out.trim_end());
            ExitCode::SUCCESS
        }
        review::Plan::Send(via) => {
            let answer = ask_model(
                via,
                &prompt,
                &name,
                "the diff and the threats of the touched components",
            );
            show_review(answer, &name, input.patch_cut, json)
        }
    }
}

/// The name of the model to ask, from the environment or the default.
fn wanted_model(args: &Args) -> Result<String, String> {
    let wanted = env_text("AMMIT_REVIEW_MODEL");
    if args.via == Some(review::Via::OpenAiApi) && wanted.is_none() {
        return Err(
            "--via openai-api needs AMMIT_REVIEW_MODEL, the server's name for the model".into(),
        );
    }
    review::model_name(wanted.as_deref())
}

/// Says on stderr what leaves the machine, then sends it.
fn ask_model(
    via: review::Via,
    prompt: &review::Prompt,
    name: &str,
    what: &str,
) -> Result<String, String> {
    let announce = |target: &str| {
        eprintln!(
            "ammit: sending {what} ({} bytes) to {target}, model {name}",
            prompt.system.len() + prompt.user.len()
        );
    };
    match via {
        review::Via::ClaudeCli => {
            announce("Claude through the `claude` command");
            ammit::claude_cli::ask(prompt, name)
        }
        review::Via::OpenAiApi => {
            let (url, key) = (
                env_text("AMMIT_REVIEW_URL"),
                env_text("AMMIT_REVIEW_API_KEY"),
            );
            let server = openai_api::Server::from_values(url.as_deref(), key.as_deref())?;
            announce(&server.describe());
            openai_api::ask(prompt, name, &server)
        }
    }
}

/// An environment variable, if it is set and not empty.
fn env_text(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn show_review(
    answer: Result<String, String>,
    name: &str,
    patch_cut: bool,
    json: bool,
) -> ExitCode {
    match answer.and_then(|a| review::parse_suggestions(&a)) {
        Ok(list) => {
            let out = if json {
                review::suggestions_json(&list, name, patch_cut)
            } else {
                review::suggestions_text(&list, name, patch_cut)
            };
            say(out.trim_end());
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("ammit: the review did not work: {msg}");
            ExitCode::from(2)
        }
    }
}

/// The threat model as a page to read. The exit code says only whether that worked.
fn run_report(args: &Args) -> ExitCode {
    if args.format != "text" {
        eprintln!("ammit: report always writes Markdown");
        return ExitCode::from(2);
    }
    match load(args) {
        Ok((model, scanned, _)) => {
            let report = check::check(&model, &scanned, date::today());
            say(ammit::report::markdown(&model, &report).trim_end());
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("ammit: {msg}");
            ExitCode::from(2)
        }
    }
}

/// A first threat model, proposed by an AI model. Writes one new file, never an old one.
fn run_draft(args: &Args) -> ExitCode {
    match draft_model(args) {
        Ok(text) => {
            say(text.trim_end());
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("ammit: {msg}");
            ExitCode::from(2)
        }
    }
}

fn draft_model(args: &Args) -> Result<String, String> {
    if args.format != "text" {
        return Err("draft has only text output".into());
    }
    let path = model_path(args);
    let known = if path.exists() {
        Some(Model::load(&path).map_err(|e| format!("{e} (fix it before drafting more)"))?)
    } else {
        None
    };
    // With a model in place, the proposals go next to it.
    let target = match known {
        Some(_) => path.with_file_name("draft.toml"),
        None => path,
    };
    if target.exists() {
        return Err(format!(
            "{} already exists; finish or delete it first. Nothing was sent",
            target.display()
        ));
    }
    let tracked = git::tracked_files(&args.root).map_err(|e| e.to_string())?;
    let exclude = known.as_ref().map_or(&[][..], |m| &m.scan.exclude);
    let selection = draft::select(&args.root, &tracked, exclude, &args.paths);
    if selection.files.is_empty() {
        return Err("found no source files that git tracks here".into());
    }
    let shown = draft::selection_text(&selection);
    let prompt = draft::build_prompt(&selection, known.as_ref());
    if args.prompt_only {
        return Ok(review::prompt_text(&prompt, "--prompt-only was given"));
    }
    let Some(via) = args.via else {
        return Ok(format!(
            "{shown}\nNothing was sent. To ask a model, add --via claude-cli or --via openai-api."
        ));
    };
    let name = wanted_model(args)?;
    // ammit: mitigates T-021 (the list is shown and confirmed before anything is sent)
    eprint!("{shown}");
    if !args.yes && !confirmed() {
        return Err("not confirmed; nothing was sent. Outside a terminal, add --yes".into());
    }
    let answer = ask_model(via, &prompt, &name, "these files")
        .map_err(|e| format!("the draft did not work: {e}"))?;
    let marked: Vec<String> = scan::scan(&args.root, exclude, None)
        .map_err(|e| format!("cannot scan {}: {e}", args.root.display()))?
        .markers
        .into_iter()
        .map(|m| m.threat)
        .collect();
    let proposal = draft::parse_answer(&answer, &selection, known.as_ref(), &marked)?;
    let summary = draft::summary(&proposal, &selection, known.as_ref());
    if proposal.threats.is_empty() {
        return Ok(format!(
            "No threat could be kept, no file written.\n{summary}"
        ));
    }
    let system = args
        .root
        .canonicalize()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        .unwrap_or_else(|| "My system".into());
    let toml = draft::to_toml(&proposal, &system, known.is_some())?;
    if let Some(dir) = target.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    // `create_new` fails if the file appeared in the meantime.
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&target)
        .and_then(|mut f| f.write_all(toml.as_bytes()))
        .map_err(|e| format!("cannot write {}: {e}", target.display()))?;
    Ok(format!(
        "Wrote {}, proposed by {name}.\n{summary}",
        target.display()
    ))
}

/// Asks on the terminal. Without one there is nobody to ask.
fn confirmed() -> bool {
    if !std::io::stdin().is_terminal() {
        return false;
    }
    eprint!("Send these files? [y/N] ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer).is_ok()
        && matches!(
            answer.trim().to_lowercase().as_str(),
            "y" | "yes" | "j" | "ja"
        )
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
        "json" => say(&serde_json::to_string_pretty(&ctx).unwrap_or_default()),
        _ => say(context::text(&ctx).trim_end()),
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
            say(&format!(
                "Wrote {}. Describe your system and its threats there, then run `ammit check`.",
                path.display()
            ));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("ammit: cannot write {}: {e}", path.display());
            ExitCode::from(2)
        }
    }
}
