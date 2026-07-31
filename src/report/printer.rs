use crate::analyzer::bytecode::{self, find_dispatcher_jumpdests, Instruction, Opcode};
use crate::analyzer::callbacks::{build_selector_map, HookCallback};
use crate::analyzer::risks::{
    analyze_callback_segment, risk_score, scan_contract_wide, scan_eip1967_proxy, RiskFlag,
    Severity,
};
use colored::*;
use comfy_table::{Cell, CellAlignment, Color, Table};
use std::collections::HashMap;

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
    let detected = detect_bytecode_callbacks(insns, &sel_map, &dispatcher_matches);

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

/// Bytecode-based callback detection.
///
/// Pass 1 scans PUSH4 immediates embedded anywhere in the code. A selector with
/// a matching PUSH2 dispatcher entry is analyzed on its isolated handler
/// segment; a selector with NO dispatcher match (different dispatch shapes:
/// GT/binary-search dispatchers, jump tables, PUSH1/PUSH3 dests, ...) falls
/// back to a whole-contract scan labeled with an Info flag instead of being
/// silently dropped (v0.3 regression fix). Pass 2 picks up PUSH2 dispatcher
/// entries whose selector never appeared as a PUSH4 immediate.
fn detect_bytecode_callbacks(
    insns: &[Instruction],
    sel_map: &HashMap<[u8; 4], &'static HookCallback>,
    dispatcher_matches: &[([u8; 4], usize)],
) -> Vec<(&'static HookCallback, Vec<RiskFlag>)> {
    let mut detected: Vec<(&'static HookCallback, Vec<RiskFlag>)> = Vec::new();

    // Pass 1: PUSH4 immediates (selectors embedded anywhere in the code).
    for window in insns.windows(3) {
        let sel: [u8; 4] = match &window[0].opcode {
            Opcode::Push(4) if window[0].push_data.len() == 4 => {
                window[0].push_data[..4].try_into().unwrap_or([0; 4])
            }
            _ => continue,
        };
        let Some(hook) = sel_map.get(&sel) else {
            continue;
        };
        if detected.iter().any(|(h, _)| h.name == hook.name) {
            continue;
        }
        match dispatcher_matches.iter().find(|(s, _)| *s == sel) {
            Some((_, jumpdest)) => {
                let segment =
                    bytecode::extract_callback_segment(insns, *jumpdest, sel, dispatcher_matches);
                let flags = analyze_callback_segment(segment, hook.name, &sel);
                detected.push((*hook, flags));
            }
            None => {
                // Selector present via a non-PUSH2 dispatch shape:
                // whole-contract fallback, labeled, never silently dropped.
                let mut flags = analyze_callback_segment(insns, hook.name, &sel);
                flags.push(RiskFlag {
                    severity: Severity::Info,
                    message: format!(
                        "{}: no PUSH2 dispatcher entry found — \
                         whole-contract scan, isolation unverified",
                        hook.name
                    ),
                    pc: Some(window[0].pc),
                });
                detected.push((*hook, flags));
            }
        }
    }

    // Pass 2: dispatcher entries whose selector never appeared as PUSH4.
    for (sel, jumpdest) in dispatcher_matches {
        if let Some(hook) = sel_map.get(sel) {
            if detected.iter().any(|(h, _)| h.name == hook.name) {
                continue;
            }
            let segment =
                bytecode::extract_callback_segment(insns, *jumpdest, *sel, dispatcher_matches);
            let flags = analyze_callback_segment(segment, hook.name, sel);
            detected.push((*hook, flags));
        }
    }

    detected
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::bytecode::disassemble;

    /// Regression for HIGH 1: a selector embedded via a PUSH1-dest dispatch
    /// shape (no PUSH2 dispatcher entry) must NOT be silently dropped.
    #[test]
    fn push4_selector_without_push2_dispatcher_is_not_dropped() {
        let sel_map = build_selector_map();
        let hook = sel_map.values().find(|h| h.name == "beforeSwap").unwrap();
        let sel = hook.selector;

        // PUSH4 <sel> EQ PUSH1 0x09 JUMPI | JUMPDEST SSTORE CALL RETURN
        let mut code = Vec::new();
        code.push(0x63); // PUSH4
        code.extend_from_slice(&sel);
        code.push(0x14); // EQ
        code.push(0x60); // PUSH1
        code.push(0x09); // dest = 0x09
        code.push(0x57); // JUMPI
        code.extend_from_slice(&[0x5b, 0x55, 0xf0, 0xf3]); // JUMPDEST SSTORE CALL RETURN

        let insns = disassemble(&code);
        let dispatcher_matches = find_dispatcher_jumpdests(&insns);
        assert!(
            dispatcher_matches.is_empty(),
            "PUSH1-dest dispatch must not be captured as a PUSH2 dispatcher"
        );

        let detected = detect_bytecode_callbacks(&insns, &sel_map, &dispatcher_matches);
        let entry = detected.iter().find(|(h, _)| h.name == "beforeSwap");
        assert!(
            entry.is_some(),
            "beforeSwap must not be silently dropped without a PUSH2 dispatcher"
        );
        let (_, flags) = entry.unwrap();
        assert!(
            flags.iter().any(|f| f.severity == Severity::Info),
            "fallback must carry the 'isolation unverified' Info label"
        );
        assert!(
            flags.iter().any(|f| f.severity == Severity::High),
            "whole-contract fallback must surface the SSTORE/CALL risks"
        );
    }

    /// Isolated PUSH2-dispatch path must keep using the handler segment and
    /// must NOT carry the unverified-Info label.
    #[test]
    fn push2_dispatcher_match_uses_isolated_segment_not_fallback() {
        let sel_map = build_selector_map();
        let hook = sel_map.values().find(|h| h.name == "beforeSwap").unwrap();
        let sel = hook.selector;

        // PUSH4 <sel> EQ PUSH2 0x000a JUMPI | JUMPDEST CALL RETURN
        let mut code = Vec::new();
        code.push(0x63); // PUSH4
        code.extend_from_slice(&sel);
        code.push(0x14); // EQ
        code.push(0x61); // PUSH2
        code.extend_from_slice(&[0x00, 0x0a]); // dest = 0x000a
        code.push(0x57); // JUMPI
        code.extend_from_slice(&[0x5b, 0xf0, 0xf3]); // JUMPDEST CALL RETURN

        let insns = disassemble(&code);
        let dispatcher_matches = find_dispatcher_jumpdests(&insns);
        assert_eq!(
            dispatcher_matches.len(),
            1,
            "PUSH2 dispatcher must be captured"
        );

        let detected = detect_bytecode_callbacks(&insns, &sel_map, &dispatcher_matches);
        let (_, flags) = detected
            .iter()
            .find(|(h, _)| h.name == "beforeSwap")
            .expect("beforeSwap must be detected via the PUSH2 dispatcher");
        assert!(
            flags.iter().all(|f| f.severity != Severity::Info),
            "isolated path must not carry the unverified-Info label"
        );
    }
}
