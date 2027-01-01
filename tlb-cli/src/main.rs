use std::env;
use std::io::Read;
use std::path::Path;
use std::process;
use tlb_core::Verdict;

/// Maximum size (bytes) accepted for a WASM/WAT file passed via `--wasm`.
const WASM_FILE_LIMIT_BYTES: u64 = 64 * 1024 * 1024;

/// Reads a binary file up to `max_bytes`, rejecting oversized or unreadable files.
fn read_bytes_limited(path: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    let file =
        std::fs::File::open(path).map_err(|e| format!("failed to read '{}': {}", path, e))?;
    let metadata = file
        .metadata()
        .map_err(|e| format!("failed to read '{}': {}", path, e))?;
    if metadata.len() > max_bytes {
        return Err(format!(
            "file '{}' exceeds limit of {} bytes",
            path, max_bytes
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read '{}': {}", path, e))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "file '{}' exceeds limit of {} bytes",
            path, max_bytes
        ));
    }
    Ok(buf)
}

fn main() {
    let args: Vec<String> = match env::args_os()
        .map(|arg| arg.into_string())
        .collect::<Result<Vec<String>, _>>()
    {
        Ok(args) => args,
        Err(_) => {
            eprintln!("Error: invalid UTF-8 in command-line argument");
            process::exit(1);
        }
    };
    let args_len = args.len();

    if args_len >= 2 {
        match args[1].as_str() {
            "--help" | "-h" => {
                println!("{}", tlb_cli::usage_line());
                process::exit(0);
            }
            "--version" => {
                println!("{}", tlb_cli::version_line());
                process::exit(0);
            }
            _ => {}
        }
    }

    if args_len >= 2 && args[1] == "benchmark" {
        let mut out_file: Option<String> = None;
        let mut i = 2;
        let mut into_out = false;
        while i < args_len {
            match args[i].as_str() {
                "--out" => {
                    if into_out {
                        eprintln!("Error: duplicate argument '--out'");
                        process::exit(1);
                    }
                    into_out = true;
                    if i + 1 >= args_len {
                        eprintln!("Error: '--out' requires a file argument");
                        process::exit(1);
                    }
                    if args[i + 1].is_empty() {
                        eprintln!("Error: '--out' requires a non-empty argument");
                        process::exit(1);
                    }
                    out_file = Some(args[i + 1].clone());
                    i += 2;
                }
                other => {
                    eprintln!("Error: unknown argument '{}'", other);
                    process::exit(1);
                }
            }
        }
        match tlb_bench::emit_benchmark_summary() {
            Ok(summary_json) => {
                match &out_file {
                    Some(path) => {
                        if let Err(e) = std::fs::write(path, &summary_json) {
                            eprintln!("Failed to save benchmark summary to '{}': {}", path, e);
                            process::exit(1);
                        }
                        println!("Benchmark summary saved to {}", path);
                    }
                    None => {
                        println!("{}", summary_json);
                    }
                }
                process::exit(0);
            }
            Err(e) => {
                eprintln!("Benchmark failed: {}", e);
                process::exit(1);
            }
        }
    }

    if args_len >= 2 && args[1] == "verify-evidence" {
        if args_len != 3 || args[2].is_empty() {
            eprintln!("{}", tlb_cli::usage_line());
            process::exit(1);
        }
        match tlb_dataset::evidence::verify_bundle(Path::new(&args[2])) {
            Ok(bundle) => {
                println!("Evidence OK: {}", bundle.address);
                process::exit(0);
            }
            Err(e) => {
                eprintln!("Evidence verification failed: {}", e);
                process::exit(1);
            }
        }
    }

    if args_len < 3 || args[1] != "audit" {
        eprintln!("{}", tlb_cli::usage_line());
        process::exit(1);
    }

    let manifest_path = &args[2];
    let mut out_dir = ".".to_string();
    let mut into_out = false;
    let mut vintages_dir: Option<String> = None;
    let mut into_vintages = false;
    let mut evidence_dir: Option<String> = None;
    let mut into_evidence = false;
    let mut protocol_log_path: Option<String> = None;
    let mut into_protocol_log = false;
    let mut gateway_path: Option<String> = None;
    let mut into_gateway = false;
    let mut wasm_path: Option<String> = None;
    let mut into_wasm = false;
    let mut wasm_function: Option<String> = None;
    let mut into_wasm_function = false;

    let mut require_protocol = false;
    let mut i = 3;
    while i < args_len {
        match args[i].as_str() {
            "--require-protocol" => {
                if require_protocol {
                    eprintln!("Error: duplicate argument '--require-protocol'");
                    process::exit(1);
                }
                require_protocol = true;
                i += 1;
            }
            "--out" => {
                if into_out {
                    eprintln!("Error: duplicate argument '--out'");
                    process::exit(1);
                }
                into_out = true;
                if i + 1 >= args_len {
                    eprintln!("Error: '--out' requires a directory argument");
                    process::exit(1);
                }
                if args[i + 1].is_empty() {
                    eprintln!("Error: '--out' requires a non-empty argument");
                    process::exit(1);
                }
                out_dir = args[i + 1].clone();
                i += 2;
            }
            "--vintages" => {
                if into_vintages {
                    eprintln!("Error: duplicate argument '--vintages'");
                    process::exit(1);
                }
                into_vintages = true;
                if i + 1 >= args_len {
                    eprintln!("Error: '--vintages' requires a directory argument");
                    process::exit(1);
                }
                if args[i + 1].is_empty() {
                    eprintln!("Error: '--vintages' requires a non-empty argument");
                    process::exit(1);
                }
                vintages_dir = Some(args[i + 1].clone());
                i += 2;
            }
            "--evidence" => {
                if into_evidence {
                    eprintln!("Error: duplicate argument '--evidence'");
                    process::exit(1);
                }
                into_evidence = true;
                if i + 1 >= args_len {
                    eprintln!("Error: '--evidence' requires a directory argument");
                    process::exit(1);
                }
                if args[i + 1].is_empty() {
                    eprintln!("Error: '--evidence' requires a non-empty argument");
                    process::exit(1);
                }
                evidence_dir = Some(args[i + 1].clone());
                i += 2;
            }
            "--protocol-log" => {
                if into_protocol_log {
                    eprintln!("Error: duplicate argument '--protocol-log'");
                    process::exit(1);
                }
                into_protocol_log = true;
                if i + 1 >= args_len {
                    eprintln!("Error: '--protocol-log' requires a file argument");
                    process::exit(1);
                }
                if args[i + 1].is_empty() {
                    eprintln!("Error: '--protocol-log' requires a non-empty argument");
                    process::exit(1);
                }
                protocol_log_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--gateway" => {
                if into_gateway {
                    eprintln!("Error: duplicate argument '--gateway'");
                    process::exit(1);
                }
                into_gateway = true;
                if i + 1 >= args_len {
                    eprintln!("Error: '--gateway' requires a path argument");
                    process::exit(1);
                }
                if args[i + 1].is_empty() {
                    eprintln!("Error: '--gateway' requires a non-empty argument");
                    process::exit(1);
                }
                gateway_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--wasm" => {
                if into_wasm {
                    eprintln!("Error: duplicate argument '--wasm'");
                    process::exit(1);
                }
                into_wasm = true;
                if i + 1 >= args_len {
                    eprintln!("Error: '--wasm' requires a file argument");
                    process::exit(1);
                }
                if args[i + 1].is_empty() {
                    eprintln!("Error: '--wasm' requires a non-empty argument");
                    process::exit(1);
                }
                wasm_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--wasm-function" => {
                if into_wasm_function {
                    eprintln!("Error: duplicate argument '--wasm-function'");
                    process::exit(1);
                }
                into_wasm_function = true;
                if i + 1 >= args_len {
                    eprintln!("Error: '--wasm-function' requires a function name argument");
                    process::exit(1);
                }
                if args[i + 1].is_empty() {
                    eprintln!("Error: '--wasm-function' requires a non-empty argument");
                    process::exit(1);
                }
                wasm_function = Some(args[i + 1].clone());
                i += 2;
            }
            other => {
                eprintln!("Error: unknown argument '{}'", other);
                process::exit(1);
            }
        }
    }

    if wasm_function.is_some() && wasm_path.is_none() {
        eprintln!("Error: '--wasm-function' requires '--wasm'");
        process::exit(1);
    }

    let manifest = match tlb_report::load_manifest(manifest_path) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("Failed to load manifest: {}", e);
            process::exit(1);
        }
    };

    if let Err(e) = tlb_lineage::Lineage::validate(&manifest) {
        eprintln!("Manifest validation failed: {}", e);
        process::exit(1);
    }

    if manifest.decisions.is_empty() {
        eprintln!("Error: manifest has no decisions");
        process::exit(1);
    }

    // Verify the evidence bundle (if any) before running any detector.
    let verified_evidence = match &evidence_dir {
        Some(dir) => match tlb_dataset::evidence::verify_bundle(Path::new(dir)) {
            Ok(bundle) => Some(bundle),
            Err(e) => {
                eprintln!("Evidence verification failed: {}", e);
                process::exit(1);
            }
        },
        None => None,
    };

    // Load vintage chains when --vintages DIR is provided.
    let mut dataset_store = match &vintages_dir {
        Some(dir) => match tlb_dataset::DatasetStore::load_from_dir(dir) {
            Ok(store) => Some(store),
            Err(e) => {
                eprintln!("Failed to load vintages from '{}': {}", dir, e);
                process::exit(1);
            }
        },
        None => None,
    };

    if let Some(bundle) = verified_evidence {
        dataset_store
            .get_or_insert_with(tlb_dataset::DatasetStore::new)
            .set_evidence(bundle.evidence);
    }

    let mut findings =
        tlb_detect::StructuralDetector::run_checks(&manifest, dataset_store.as_ref());

    // Protocol log: CLI flag overrides the path declared in the manifest.
    // Gateway: when --gateway is given and no explicit protocol log is set,
    // generate the ProtocolLog from the manifest and save it to the path.
    let log_path = protocol_log_path
        .clone()
        .or_else(|| manifest.protocol_log.as_ref().map(|c| c.path.clone()));

    let effective_log: Option<tlb_protocol::ProtocolLog> = if let Some(path) = &log_path {
        match tlb_protocol::ProtocolLog::load(path) {
            Ok(log) => Some(log),
            Err(e) => {
                eprintln!("Failed to load protocol log '{}': {}", path, e);
                process::exit(1);
            }
        }
    } else if let Some(path) = &gateway_path {
        // Gateway: the log generated from the manifest is saved for reference
        // only. It cannot satisfy L9; L9 evidence must come from an observed
        // protocol log (--protocol-log / manifest.protocol_log).
        let log = tlb_protocol::generate_gateway_log(&manifest);
        if let Err(e) = log.save(path) {
            eprintln!("Failed to save gateway protocol log '{}': {}", path, e);
            process::exit(1);
        }
        None
    } else {
        None
    };

    // Track whether L9 was audited (via observed log or --require-protocol flag).
    let l9_audited = effective_log.is_some() || require_protocol;

    if l9_audited {
        let policy = tlb_protocol::ProtocolPolicy::default();
        let log = effective_log.unwrap_or_else(tlb_protocol::ProtocolLog::new);
        findings.extend(tlb_protocol::ProtocolAuditor::audit(
            &manifest, &log, &policy,
        ));
    }

    // Optional WASM sandbox audit (F3): runs the module once per decision against
    // the manifest and records a `WASM` violation for every decision with a leak.
    let sandbox_report = if let Some(path) = wasm_path.as_deref() {
        let bytes = match read_bytes_limited(path, WASM_FILE_LIMIT_BYTES) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("Failed to read wasm file: {}", e);
                process::exit(1);
            }
        };
        let function = wasm_function
            .as_deref()
            .unwrap_or(tlb_sandbox::DEFAULT_FUNCTION);
        match tlb_sandbox::Sandbox::new().audit_manifest_with_function(&manifest, &bytes, function)
        {
            Ok(report) => Some(report),
            Err(e) => {
                eprintln!("Sandbox error: {}", e);
                process::exit(e.exit_code());
            }
        }
    } else {
        None
    };

    if let Some(sandbox_report) = sandbox_report {
        for outcome in &sandbox_report.decisions {
            let leaked = outcome
                .accesses
                .iter()
                .any(|a| a.status != tlb_sandbox::AccessStatus::Allowed);
            if leaked {
                findings.push(tlb_core::Finding {
                    class: "WASM".to_string(),
                    verdict: Verdict::Violation,
                    decision_id: Some(outcome.decision_id.clone()),
                });
            }
        }
    }

    let has_breach = findings
        .iter()
        .any(|f| f.verdict == Verdict::Violation || f.verdict == Verdict::StructuralProof);
    let has_indeterminate = findings.iter().any(|f| f.verdict == Verdict::Indeterminate);

    // Generate and save report
    let report = tlb_report::generate_report(manifest, findings, l9_audited);
    let report_path = Path::new(&out_dir).join("report.json");
    let report_path_str = report_path.to_string_lossy();
    if let Err(e) = tlb_report::save_report(&report, &report_path_str) {
        eprintln!(
            "Failed to save report to '{}': {}",
            report_path.display(),
            e
        );
        process::exit(1);
    }

    let markdown_path = Path::new(&out_dir).join("report.md");
    let markdown_path_str = markdown_path.to_string_lossy();
    if let Err(e) = tlb_report::save_markdown(&report, &markdown_path_str) {
        eprintln!("Failed to save report: {}", e);
        process::exit(1);
    }

    for finding in &report.findings {
        match &finding.decision_id {
            Some(decision_id) => println!(
                "Finding {}: {} ({})",
                finding.class, finding.verdict, decision_id
            ),
            None => println!("Finding {}: {}", finding.class, finding.verdict),
        }
    }

    if !l9_audited {
        println!("L9: não analisada");
    }

    if has_breach {
        println!(
            "Audit complete. Leak detected (exit code 2). Report saved to {}",
            report_path.display()
        );
        process::exit(2);
    } else if has_indeterminate {
        println!(
            "Audit complete. Not verified (exit code 2). Report saved to {}",
            report_path.display()
        );
        process::exit(2);
    } else {
        println!(
            "Audit complete. PASS (exit code 0). Report saved to {}",
            report_path.display()
        );
        process::exit(0);
    }
}
