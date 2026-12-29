use std::env;
use std::process;
use tlb_core::Verdict;

fn main() {
    let args: Vec<String> = env::args().collect();
    let args_len = args.len();

    if args_len < 3 || args[1] != "audit" {
        eprintln!("Usage: tlb-cli audit <manifest.json> [--out DIR]");
        process::exit(1);
    }

    let manifest_path = &args[2];
    let mut out_dir = ".".to_string();
    if args_len >= 4 && args[3] == "--out" {
        if args_len >= 5 {
            out_dir = args[4].clone();
        } else {
            eprintln!("Error: '--out' requires a directory argument");
            process::exit(1);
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

    let findings = tlb_detect::StructuralDetector::run_checks(&manifest);
    let has_breach = findings.iter().any(|f| f.verdict == Verdict::Violation);

    // Generate and save report
    let report = tlb_report::generate_report(manifest, findings);
    let report_path = format!("{}/report.json", out_dir);
    if let Err(e) = tlb_report::save_report(&report, &report_path) {
        eprintln!("Failed to save report: {}", e);
        process::exit(1);
    }

    if has_breach {
        println!("Audit complete. Leak detected (exit code 2). Report saved to {}", report_path);
        process::exit(2);
    } else {
        println!("Audit complete. PASS (exit code 0). Report saved to {}", report_path);
        process::exit(0);
    }
}
