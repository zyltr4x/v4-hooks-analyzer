use clap::Parser;

#[derive(Parser, Debug)]
#[command(name = "v4-hooks-analyzer")]
#[command(about = "Security analyzer for Uniswap V4 hook contracts", long_about = None)]
pub struct Cli {
    /// Address of the hook contract (0x-prefixed hex)
    pub address: String,

    /// Ethereum RPC endpoint
    #[arg(short = 'r', long = "rpc", default_value = "https://eth.merkle.io")]
    pub rpc_url: String,

    /// Chain ID (for known deployment registries)
    #[arg(short = 'c', long = "chain", default_value = "1")]
    pub chain_id: u64,
}
