mod analyzer;
mod cli;
mod report;
mod rpc;

use clap::Parser;
use cli::Cli;
use eyre::Result;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // 1. Resolve RPC endpoint
    let rpc_url = rpc::client::resolve_rpc_url(cli.rpc_url.as_deref(), cli.chain_id);

    // 2. Fetch bytecode from RPC
    if !cli.json {
        eprintln!(
            "Fetching bytecode for chain {} from {} ...",
            cli.chain_id, rpc_url
        );
    }
    let bytecode = rpc::client::fetch_bytecode(&rpc_url, &cli.address).await?;

    // 3. Disassemble
    let insns = analyzer::bytecode::disassemble(&bytecode);

    // 4. Detect callbacks from address flags
    let detected_flags = analyzer::callbacks::detect_callbacks_from_address(&cli.address);

    // 5. Analyze and report (Console table or JSON)
    if cli.json {
        let json_output = report::json::generate_json_report(
            &cli.address,
            cli.chain_id,
            bytecode.len(),
            &insns,
            &detected_flags,
        );
        println!("{json_output}");
    } else {
        report::printer::print_report(&cli.address, bytecode.len(), &insns, &detected_flags);
    }

    Ok(())
}
