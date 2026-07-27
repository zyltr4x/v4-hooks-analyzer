use crate::analyzer::bytecode::{find_dispatcher_jumpdests, Instruction};
use crate::analyzer::callbacks::{HookCallback, build_selector_map};
use crate::analyzer::risks::{
    analyze_callback_segment, risk_score, scan_contract_wide, RiskFlag, Severity,
};
use colored::*;
use comfy_table::{Cell, CellAlignment, Color, Table};

pub fn print_report(
    address: &str,
    bytecode_len: usize,
    insns: &[Instruction],
    _detected_callbacks: &[(&HookCallback, Vec<RiskFlag>)],
) {
    let sel_map = build_selector_map();

    println!(
        "\n{}",
        "╔══════════════════════════════════════════════════╗".cyan()
    );
    println!(
        "{}",
        "║      Uniswap V4 Hook Security Analyzer v0.1      ║".cyan()
    );
    println!(
        "{}",
        "╚══════════════════════════════════════════════════╝".cyan()
    );

    println!("\n{}", "📄 Contract Overview".bold().white().underline());
    println!("  Address:         {}", address.blue());
    println!(
        "  Code size:       {} bytes ({:.1} KB)",
        bytecode_len,
        bytecode_len as f64 / 1024.0
    );
    println!("  Instructions:    {}", insns.len());

    let dispatcher_matches = find_dispatcher_jumpdests(insns);
    println!("  Dispatcher paths: {} found", dispatcher_matches.len());

    let mut detected: Vec<(&HookCallback, Vec<RiskFlag>)> = Vec::new();

    for window in insns.windows(3) {
        if window.len() < 3 {
            continue;
        }
        if let crate::analyzer::bytecode::Opcode::Push(n) = &window[0].opcode {
            if *n == 4 && window[0].push_data.len() == 4 {
                let sel: [u8; 4] = window[0].push_data[..4].try_into().unwrap_or([0; 4]);
                if let Some(hook) = sel_map.get(&sel) {
                    if !detected.iter().any(|(h, _)| h.name == hook.name) {
                        let flags = analyze_callback_segment(insns, hook.name, &sel);
                        detected.push((*hook, flags));
                    }
                }
            }
        }
    }

    for (sel, _jumpdest) in &dispatcher_matches {
        if let Some(hook) = sel_map.get(sel) {
            if !detected.iter().any(|(h, _)| h.name == hook.name) {
                let flags = analyze_callback_segment(insns, hook.name, sel);
                detected.push((*hook, flags));
            }
        }
    }

    println!("\n{}", "🔍 Detected Hook Callbacks".bold().white().underline());

    if detected.is_empty() {
        println!("  No V4 hook callbacks detected in bytecode.");
        println!("  This contract may not be a Uniswap V4 hook, or uses dynamic dispatch.");
    } else {
        let mut table = Table::new();
        table.set_header(vec![
            Cell::new("Callback").set_alignment(CellAlignment::Left),
            Cell::new("Selector").set_alignment(CellAlignment::Center),
            Cell::new("Risk").set_alignment(CellAlignment::Center),
            Cell::new("Flags").set_alignment(CellAlignment::Left),
        ]);

        for (hook, flags) in &detected {
            let score = risk_score(hook.name, flags);
            let risk_cell = match score {
                0..=15 => Cell::new(format!("{}/100 ✅", score)).fg(Color::Green),
                16..=35 => Cell::new(format!("{}/100 ⚠️", score)).fg(Color::Yellow),
                36..=60 => Cell::new(format!("{}/100 🔶", score)).fg(Color::Yellow),
                _ => Cell::new(format!("{}/100 🔴", score)).fg(Color::Red),
            };

            let sel_hex = hex::encode(hook.selector);
            let flag_summary = match flags.first() {
                Some(f) if flags.len() == 1 && f.severity == Severity::Low => {
                    "No issues".green().to_string()
                }
                Some(_) => format!(
                    "{} flags ({} critical, {} high)",
                    flags.len(),
                    flags.iter().filter(|f| f.severity == Severity::Critical).count(),
                    flags.iter().filter(|f| f.severity == Severity::High).count(),
                ).yellow().to_string(),
                None => "Unknown".dimmed().to_string(),
            };

            table.add_row(vec![
                Cell::new(hook.name).fg(Color::Cyan),
                Cell::new(format!("0x{sel_hex}")),
                risk_cell,
                Cell::new(flag_summary),
            ]);
        }

        println!("  {table}");
    }

    let contract_flags = scan_contract_wide(insns);
    if !contract_flags.is_empty() {
        println!("\n{}", "⚠️  Contract-Wide Risks".bold().white().underline());
        for flag in &contract_flags {
            let sev_color = match flag.severity {
                Severity::Critical => "CRITICAL".red(),
                Severity::High => "HIGH".yellow(),
                Severity::Medium => "MEDIUM".yellow(),
                Severity::Low => "LOW".normal(),
                Severity::Info => "INFO".cyan(),
            };
            println!("  [{}] {}", sev_color, flag.message);
        }
    }

    if !detected.is_empty() {
        println!("\n{}", "📋 Detailed Callback Analysis".bold().white().underline());

        for (hook, flags) in &detected {
            println!("\n  {}", format!("▶ {}", hook.name).bold().cyan());
            println!("    Selector: 0x{}", hex::encode(hook.selector));
            println!("    Signature: {}", hook.signature.dimmed());
            println!("    Score: {}/100", risk_score(hook.name, flags));

            for flag in flags {
                let icon = match flag.severity {
                    Severity::Critical => "🔴",
                    Severity::High => "🟠",
                    Severity::Medium => "🟡",
                    Severity::Low => "🟢",
                    Severity::Info => "🔵",
                };
                let pc_info = match flag.pc {
                    Some(pc) => format!(" @ PC={}", pc),
                    None => String::new(),
                };
                println!("    {icon} [{}] {}{}", flag.severity, flag.message, pc_info);
            }
        }
    }

    println!("\n{}", "📊 Summary".bold().white().underline());

    let total_critical: usize = detected
        .iter()
        .flat_map(|(_, f)| f.iter())
        .filter(|f| f.severity == Severity::Critical)
        .count()
        + contract_flags
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .count();

    let total_high: usize = detected
        .iter()
        .flat_map(|(_, f)| f.iter())
        .filter(|f| f.severity == Severity::High)
        .count()
        + contract_flags
            .iter()
            .filter(|f| f.severity == Severity::High)
            .count();

    println!("  Callbacks detected: {}", detected.len());
    println!(
        "  {} {} critical severity",
        if total_critical > 0 { "🔴" } else { "✅" },
        total_critical
    );
    println!(
        "  {} {} high severity",
        if total_high > 0 { "🟠" } else { "✅" },
        total_high
    );

    let final_verdict = if total_critical > 0 {
        "❌ HIGH RISK — Review and audit before interacting"
    } else if total_high > 0 {
        "⚠️  ELEVATED RISK — Proceed with caution"
    } else {
        "✅ LOW RISK — No critical or high-severity findings"
    };

    println!("\n  {}", final_verdict.bold().white().on_black());
    println!("\n{:=^65}", "");
}
