//! Command-line receipt URL and multi-authority triage precedence helper for
//! [vciy.com/verify](https://vciy.com/verify).
//!
//! ## Reference Hubs
//!
//! - Verifier documentation: <https://vciy.com/verify>
//! - CVE conflict leaderboard: <https://vciy.com/leaderboard>
//! - Trust and provenance: <https://vciy.com/trust>
//! - Weekly CISA KEV tracker: <https://vciy.com/kev/this-week>
//! - Authority disagreements: <https://vciy.com/disagreements>
//! - Interactive console: <https://app.vciy.com/>

use std::env;
use std::process;

use vciy_verify::{receipt_url, route_precedence, safe_contained_join};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: vciy-verify <CVE-ID...> | --check-join <base> <part>");
        eprintln!("docs:  https://vciy.com/verify | https://vciy.com/leaderboard");
        process::exit(2);
    }

    if args[0] == "--check-join" {
        if args.len() != 3 {
            eprintln!("usage: vciy-verify --check-join <base> <part>");
            process::exit(2);
        }
        match safe_contained_join(&args[1], &args[2]) {
            Ok(path) => {
                println!("SAFE {}", path.display());
                return;
            }
            Err(err) => {
                eprintln!("REJECTED {}", err);
                process::exit(1);
            }
        }
    }

    for raw in &args {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let route = route_precedence(false, None, None, None);
        println!(
            "{}\tdefault_offline_route={}\treceipt={}",
            trimmed.to_ascii_uppercase(),
            route.as_str(),
            receipt_url(trimmed)
        );
    }
}
