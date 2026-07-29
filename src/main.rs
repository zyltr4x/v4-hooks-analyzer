mod cli;
mod analyzer;
mod rpc;
mod report;

use clap::Parser;
use cli::Cli;
use eyre::Result;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // 1. Fetch bytecode from RPC
    eprintln!("Fetching bytecode from {} ...", cli.rpc_url);
    let bytecode = rpc::client::fetch_bytecode(&cli.rpc_url, &cli.address).await?;

    // 2. Disassemble
    let insns = analyzer::bytecode::disassemble(&bytecode);

    // 3. Detect callbacks from address flags
    let detected_flags = analyzer::callbacks::detect_callbacks_from_address(&cli.address);

    // 4. Analyze and report
    report::printer::print_report(
        &cli.address,
        bytecode.len(),
        &insns,
        &detected_flags,
    );

    Ok(())
}
