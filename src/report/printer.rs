use crate::analyzer::bytecode::{self, find_dispatcher_jumpdests, Instruction, Opcode};
use crate::analyzer::callbacks::{build_selector_map, HookCallback};
use crate::analyzer::risks::{
    analyze_callback_segment, risk_score, scan_contract_wide, scan_eip1967_proxy, RiskFlag,
    Severity,
};
use colored::*;
use comfy_table::{Cell, CellAlignment, Color, Table};

pub fn print_report(
    address: &str,
    bytecode_len: usize,
    insns: &[Instruction],
    flag_callbacks: &[&HookCallback],
) {
    let sel_map = build_selector_map();

    // ── Header ──────────────────────────────────────────────
    println!(
        "\n{}",
        "╔══════════════════════════════════════════════════════════════════╗".cyan()
    );
    println!(
        "{}",
        "║         Uniswap V4 Hook Security Analyzer v0.3                   ║".cyan()
    );
    println!(
        "{}",
        "╚══════════════════════════════════════════════════════════════════╝".cyan()
    );

    // ── Contract Overview ───────────────────────────────────
    println!("\n{}", "📄 Contract Overview".bold().white().underline());
    println!("  Address:         {}", address.blue());
    println!(
        "  Code size:       {} bytes ({:.1} KB)",
        bytecode_len,
        bytecode_len as f64 / 1024.0
    );
    println!("  Instructions:    {}", insns.len());

    let dispatcher_matches = find_dispatcher_jumpdests(insns);
    println!("  Dispatcher paths: {}", dispatcher_matches.len());

    // ── ⚠️  Address vs Code Disclaimer ──────────────────────
    println!(
        "\n{}",
        "⚠️  Important: Address Flags vs Code Behavior"
            .bold()
            .yellow()
    );
    println!(
        "  {}",
        "The address bits tell you which callbacks this hook is *permitted*".dimmed()
    );
    println!(
        "  {}",
        "to execute (checked by PoolManager at initialization). They do NOT".dimmed()
    );
    println!(
        "  {}",
        "tell you what the callback code actually does. A hook with only".dimmed()
    );
    println!(
        "  {}",
        "beforeSwap/afterSwap flags can still be fully malicious within that".dimmed()
    );
    println!(
        "  {}",
        "scope — always pair flag detection with bytecode analysis.".dimmed()
    );

    // ── Address Flag Detection ──────────────────────────────
    println!(
        "\n{}",
        "🔍 Hook Callbacks (detected via address flags)"
            .bold()
            .white()
            .underline()
    );

    if flag_callbacks.is_empty() {
        println!("  No V4 hook callbacks flagged in address bits.");
        println!("  This address may not be a Uniswap V4 hook contract.");
    } else {
        let flag_bits: u16 = flag_callbacks.iter().fold(0, |acc, h| acc | h.flag);
        println!(
            "  Address flags:  0x{:04x}  ({})\n",
            flag_bits,
            flag_callbacks
                .iter()
                .map(|h| h.name)
                .collect::<Vec<_>>()
                .join(", ")
        );

        let mut table = Table::new();
        table.set_header(vec![
            Cell::new("Callback").set_alignment(CellAlignment::Left),
            Cell::new("Delta?").set_alignment(CellAlignment::Center),
            Cell::new("Risk Wt").set_alignment(CellAlignment::Center),
        ]);

        for hook in flag_callbacks {
            let delta = if hook.delta_capable {
                "⚠️ YES"
            } else {
                "—"
            };
            let wt = match hook.risk_weight {
                0..=3 => Cell::new(format!("{}", hook.risk_weight)).fg(Color::Green),
                4..=6 => Cell::new(format!("{}", hook.risk_weight)).fg(Color::Yellow),
                _ => Cell::new(format!("{}", hook.risk_weight)).fg(Color::Red),
            };
            table.add_row(vec![
                Cell::new(hook.name).fg(Color::Cyan),
                Cell::new(delta).fg(if hook.delta_capable {
                    Color::Yellow
                } else {
                    Color::White
                }),
                wt,
            ]);
        }
        println!("  {table}");
    }

    // ── Bytecode-based Callback Detection ───────────────────
    let mut detected: Vec<(&HookCallback, Vec<RiskFlag>)> = Vec::new();

    for window in insns.windows(3) {
        if window.len() < 3 {
            continue;
        }
        if let Opcode::Push(n) = &window[0].opcode {
            if *n == 4 && window[0].push_data.len() == 4 {
                let sel: [u8; 4] = window[0].push_data[..4].try_into().unwrap_or([0; 4]);
                if let Some(hook) = sel_map.get(&sel) {
                    if !detected.iter().any(|(h, _)| h.name == hook.name) {
                        if let Some((_, jumpdest)) =
                            dispatcher_matches.iter().find(|(s, _)| *s == sel)
                        {
                            let segment = bytecode::extract_callback_segment(
                                insns,
                                *jumpdest,
                                sel,
                                &dispatcher_matches,
                            );
                            let flags = analyze_callback_segment(segment, hook.name, &sel);
                            detected.push((*hook, flags));
                        }
                    }
                }
            }
        }
    }

    // Also check dispatcher matches
    for (sel, jumpdest) in &dispatcher_matches {
        if let Some(hook) = sel_map.get(sel) {
            if !detected.iter().any(|(h, _)| h.name == hook.name) {
                let segment =
                    bytecode::extract_callback_segment(insns, *jumpdest, *sel, &dispatcher_matches);
                let flags = analyze_callback_segment(segment, hook.name, sel);
                detected.push((*hook, flags));
            }
        }
    }

    if !detected.is_empty() {
        println!(
            "\n{}",
            "🔬 Bytecode Analysis (disassembly)"
                .bold()
                .white()
                .underline()
        );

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
                    flags
                        .iter()
                        .filter(|f| f.severity == Severity::Critical)
                        .count(),
                    flags
                        .iter()
                        .filter(|f| f.severity == Severity::High)
                        .count(),
                )
                .yellow()
                .to_string(),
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

    // ── ⚠️  EIP-1967 Proxy Detection ───────────────────────
    let proxy_flags = scan_eip1967_proxy(insns);
    if !proxy_flags.is_empty() {
        println!(
            "\n{}",
            "🔄 Proxy / Upgradeability Analysis"
                .bold()
                .white()
                .underline()
        );
        println!(
            "  {}",
            "The verdict below is only valid for the code deployed at scan time.".dimmed()
        );
        println!(
            "  {}",
            "An upgradeable hook's implementation can change between scan and interaction."
                .dimmed()
        );

        for flag in &proxy_flags {
            let sev_color = match flag.severity {
                Severity::Critical => "CRITICAL".red(),
                Severity::High => "HIGH".yellow(),
                Severity::Medium => "MEDIUM".yellow(),
                Severity::Low => "LOW".normal(),
                Severity::Info => "INFO".cyan(),
            };
            let pc_info = match flag.pc {
                Some(pc) => format!(" @ PC={pc}"),
                None => String::new(),
            };
            println!("  [{}] {}{}", sev_color, flag.message, pc_info);
        }
    }

    // ── Contract-Wide Risks ─────────────────────────────────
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

    // ── Detailed Callback Analysis ──────────────────────────
    if !detected.is_empty() {
        println!(
            "\n{}",
            "📋 Detailed Callback Analysis".bold().white().underline()
        );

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

    // ── Runtime Behaviour Caveat ────────────────────────────
    println!("\n{}", "⚠️  Static Analysis Limitations".bold().yellow());
    println!(
        "  {}",
        "This analysis is purely static — it scans the deployed bytecode at".dimmed()
    );
    println!(
        "  {}",
        "a single point in time. A hook that limits malicious behaviour based".dimmed()
    );
    println!(
        "  {}",
        "on runtime state (e.g. only acts maliciously after block N, or above".dimmed()
    );
    println!(
        "  {}",
        "a balance threshold) may appear clean. For upgradeable hooks (EIP-1967".dimmed()
    );
    println!(
        "  {}",
        "or similar), the implementation can change between scan and interaction.".dimmed()
    );
    println!(
        "  {}",
        "Treat a clean scan as a starting point, not a guarantee.".dimmed()
    );

    // ── Summary ─────────────────────────────────────────────
    println!("\n{}", "📊 Summary".bold().white().underline());

    let total_critical: usize = detected
        .iter()
        .flat_map(|(_, f)| f.iter())
        .filter(|f| f.severity == Severity::Critical)
        .count()
        + contract_flags
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .count()
        + proxy_flags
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
            .count()
        + proxy_flags
            .iter()
            .filter(|f| f.severity == Severity::High)
            .count();

    println!("  Callbacks detected (bytecode): {}", detected.len());
    println!("  Callbacks flagged (address):   {}", flag_callbacks.len());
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

    // Additional proxy warning in verdict
    if !proxy_flags.is_empty() && total_critical == 0 && total_high == 0 {
        println!(
            "  {}",
            "   Note: upgradeable hook detected — scan result is point-in-time only.".yellow()
        );
    }

    println!("\n  {}", final_verdict.bold().white().on_black());
    println!("\n{:=^75}", "");
}
