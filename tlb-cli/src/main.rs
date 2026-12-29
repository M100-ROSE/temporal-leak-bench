use std::env;
use std::process;

fn main() {
    let args: Vec<String> = env::args().collect();
    let args_len = args.len();

    if args_len < 2 {
        eprintln!("Usage: tlb-cli audit <manifest.json> [--out DIR]");
        process::exit(1);
    }

    let manifest_path = &args[1];
    let mut out_dir = ".";
    if args_len >= 3 && args[2] == "--out" {
        if args_len >= 4 {
            out_dir = &args[3];
        } else {
            eprintln!("Error: '--out' requires a directory argument");
            process::exit(1);
        }
    }

    match tlb_report::load_manifest(manifest_path) {
        Ok(manifest) => {
            let findings = tlb_detect::StructuralDetector::run_checks(&manifest);
            let report = tlb_report::generate_report(manifest, findings);
            let report_path = format!("{}/report.json", out_dir);
            if let Err(e) = tlb_report::save_report(&report, &report_path) {
                eprintln!("Failed to save report: {}", e);
                process::exit(1);
            }
            println!("Audit complete. Report saved to {}", report_path);
            process::exit(0);
        }
        Err(e) => {
            eprintln!("Failed to load manifest: {}", e);
            process::exit(1);
        }
    }
}