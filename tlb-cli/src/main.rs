use std::env;
use std::path::Path;
use std::process;
use tlb_core::Verdict;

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

    if args_len < 3 || args[1] != "audit" {
        eprintln!("{}", tlb_cli::usage_line());
        process::exit(1);
    }

    let manifest_path = &args[2];
    let mut out_dir = ".".to_string();
    let mut into_out = false;
    let mut vintages_dir: Option<String> = None;
    let mut into_vintages = false;
    let mut protocol_log_path: Option<String> = None;
    let mut into_protocol_log = false;

    let mut i = 3;
    while i < args_len {
        match args[i].as_str() {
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
            other => {
                eprintln!("Error: unknown argument '{}'", other);
                process::exit(1);
            }
        }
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

    // Load vintage chains when --vintages DIR is provided.
    let dataset_store = match &vintages_dir {
        Some(dir) => match tlb_dataset::DatasetStore::load_from_dir(dir) {
            Ok(store) => Some(store),
            Err(e) => {
                eprintln!("Failed to load vintages from '{}': {}", dir, e);
                process::exit(1);
            }
        },
        None => None,
    };

    let mut findings =
        tlb_detect::StructuralDetector::run_checks(&manifest, dataset_store.as_ref());

    // Protocol log: CLI flag overrides the path declared in the manifest.
    let log_path = protocol_log_path
        .clone()
        .or_else(|| manifest.protocol_log.as_ref().map(|c| c.path.clone()));

    if let Some(path) = log_path {
        match tlb_protocol::ProtocolLog::load(&path) {
            Ok(log) => {
                let policy = tlb_protocol::ProtocolPolicy::default();
                findings.extend(tlb_protocol::ProtocolAuditor::audit(
                    &manifest, &log, &policy,
                ));
            }
            Err(e) => {
                eprintln!("Failed to load protocol log '{}': {}", path, e);
                process::exit(1);
            }
        }
    }

    let has_breach = findings
        .iter()
        .any(|f| f.verdict == Verdict::Violation || f.verdict == Verdict::StructuralProof);
    let has_indeterminate = findings.iter().any(|f| f.verdict == Verdict::Indeterminate);

    // Generate and save report
    let report = tlb_report::generate_report(manifest, findings);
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
