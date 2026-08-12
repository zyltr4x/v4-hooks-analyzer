use eyre::{eyre, Result};
use serde_json::{json, Value};

/// Resolve the RPC URL based on explicit CLI input or chain ID fallback.
pub fn resolve_rpc_url(custom_rpc: Option<&str>, chain_id: u64) -> String {
    if let Some(url) = custom_rpc {
        if !url.trim().is_empty() {
            return url.to_string();
        }
    }

    match chain_id {
        1 => "https://ethereum-rpc.publicnode.com".to_string(),
        10 => "https://mainnet.optimism.io".to_string(),
        137 => "https://polygon-bor-rpc.publicnode.com".to_string(),
        8453 => "https://mainnet.base.org".to_string(),
        42161 => "https://arb1.arbitrum.io/rpc".to_string(),
        130 => "https://mainnet.unichain.org".to_string(),
        _ => "https://ethereum-rpc.publicnode.com".to_string(),
    }
}

/// Fetch contract bytecode from an Ethereum RPC endpoint via eth_getCode.
pub async fn fetch_bytecode(rpc_url: &str, address: &str) -> Result<Vec<u8>> {
    let ua = format!("v4-hooks-analyzer/{}", env!("CARGO_PKG_VERSION"));
    let client = reqwest::Client::builder().user_agent(ua).build()?;

    let body = json!({
        "jsonrpc": "2.0",
        "method": "eth_getCode",
        "params": [address, "latest"],
        "id": 1,
    });

    let resp = client.post(rpc_url).json(&body).send().await?;

    let val: Value = resp.json().await?;

    if let Some(err) = val.get("error") {
        return Err(eyre!(
            "RPC error: {} ({:?})",
            err["message"].as_str().unwrap_or("unknown"),
            err.get("code")
        ));
    }

    let hex_str = val["result"]
        .as_str()
        .ok_or_else(|| eyre!("RPC returned no result"))?;

    if hex_str == "0x" || hex_str.is_empty() {
        return Err(eyre!(
            "No bytecode at address {address} — contract may not exist"
        ));
    }

    let hex = hex_str.trim_start_matches("0x");
    Ok(hex::decode(hex)?)
}

/// Fetch contract ABI from Etherscan.
#[allow(dead_code)] // reserved for ABI-aware analysis; not wired in yet
pub async fn fetch_abi(api_key: &str, address: &str, chain_id: u64) -> Result<String> {
    let base = match chain_id {
        1 => "https://api.etherscan.io",
        10 => "https://api-optimistic.etherscan.io",
        137 => "https://api.polygonscan.com",
        8453 => "https://api.basescan.org",
        42161 => "https://api.arbiscan.io",
        130 => "https://api.uniscan.xyz",
        _ => "https://api.etherscan.io",
    };

    let url =
        format!("{base}/api?module=contract&action=getabi&address={address}&apikey={api_key}");

    let ua = format!("v4-hooks-analyzer/{}", env!("CARGO_PKG_VERSION"));
    let client = reqwest::Client::builder().user_agent(ua).build()?;

    let resp = client.get(&url).send().await?;
    let body: Value = resp.json().await?;

    if body["status"] == "1" {
        Ok(body["result"].as_str().unwrap_or("").to_string())
    } else {
        Ok(String::new())
    }
}
