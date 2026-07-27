use eyre::Result;
use serde_json::Value;

/// Fetch contract ABI from Etherscan.
pub async fn fetch_abi(api_key: &str, address: &str, chain_id: u64) -> Result<String> {
    let base = match chain_id {
        1 => "https://api.etherscan.io",
        10 => "https://api-optimistic.etherscan.io",
        137 => "https://api.polygonscan.com",
        42161 => "https://api.arbiscan.io",
        _ => "https://api.etherscan.io",
    };

    let url = format!(
        "{base}/api?module=contract&action=getabi&address={address}&apikey={api_key}"
    );

    let client = reqwest::Client::builder()
        .user_agent("v4-hooks-analyzer/0.1")
        .build()?;

    let resp = client.get(&url).send().await?;
    let body: Value = resp.json().await?;

    if body["status"] == "1" {
        Ok(body["result"].as_str().unwrap_or("").to_string())
    } else {
        // Fallback to bytecode-only mode
        Ok(String::new())
    }
}
