use clap::Parser;

#[derive(Parser, Debug)]
#[command(name = "v4-hooks-analyzer")]
#[command(about = "Security analyzer for Uniswap V4 hook contracts", long_about = None)]
pub struct Cli {
    /// Address of the hook contract (0x-prefixed hex)
    pub address: String,

    /// RPC endpoint URL (optional; defaults based on --chain)
    #[arg(short = 'r', long = "rpc")]
    pub rpc_url: Option<String>,

    /// Chain ID (1=Mainnet, 10=Optimism, 137=Polygon, 8453=Base, 42161=Arbitrum, 130=Unichain)
    #[arg(short = 'c', long = "chain", default_value = "1")]
    pub chain_id: u64,

    /// Output report formatted as JSON
    #[arg(long = "json")]
    pub json: bool,
}
