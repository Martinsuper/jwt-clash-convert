mod jms;

use anyhow::{Context, Result};
use clap::Parser;
use serde_yaml::Value;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::time::Instant;
use tokio::net::TcpStream;
use tokio::time::{timeout, Duration};

#[derive(Parser, Debug)]
#[command(author, version, about = "A simple Clash subscription converter")]
struct Args {
    #[arg(short, long)]
    url: Option<String>,

    #[arg(short, long, default_value = "config.yaml")]
    output: String,

    #[arg(long)]
    ping: bool,

    #[arg(long, default_value_t = 1500)]
    ping_timeout_ms: u64,
}

#[derive(Debug, Clone)]
struct ProxyTarget {
    name: String,
    server: String,
    port: u16,
}

fn cache_path() -> Result<PathBuf> {
    let base = dirs::config_dir().context("unable to locate a config directory")?;
    Ok(base.join("jwt-clash-convert").join("last_url.txt"))
}

fn load_last_url() -> Result<String> {
    let path = cache_path()?;
    let url = fs::read_to_string(&path)
        .with_context(|| format!("failed to read cached URL from {}", path.display()))?;
    let url = url.trim().to_string();

    if url.is_empty() {
        anyhow::bail!("cached subscription URL is empty");
    }

    Ok(url)
}

fn save_last_url(url: &str) -> Result<()> {
    let path = cache_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    fs::write(&path, url.trim())
        .with_context(|| format!("failed to store URL to {}", path.display()))?;
    Ok(())
}

fn value_key<'a>(map: &'a serde_yaml::Mapping, key: &str) -> Option<&'a Value> {
    map.get(Value::String(key.to_string()))
}

fn extract_proxy_targets(yaml: &str) -> Result<Vec<ProxyTarget>> {
    let config: Value = serde_yaml::from_str(yaml)?;
    let proxies = config
        .as_mapping()
        .and_then(|m| value_key(m, "proxies"))
        .and_then(Value::as_sequence)
        .ok_or_else(|| anyhow::anyhow!("generated YAML does not contain a valid proxies list"))?;

    let mut targets = Vec::new();

    for proxy in proxies {
        let Some(proxy_map) = proxy.as_mapping() else {
            continue;
        };

        let name = value_key(proxy_map, "name")
            .and_then(Value::as_str)
            .unwrap_or("unnamed")
            .to_string();
        let server = value_key(proxy_map, "server")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let Some(port_value) = value_key(proxy_map, "port") else {
            continue;
        };

        let port = match port_value {
            Value::Number(number) => number.as_u64().map(|n| n as u16),
            Value::String(text) => text.parse::<u16>().ok(),
            _ => None,
        };

        if server.is_empty() {
            continue;
        }

        if let Some(port) = port {
            targets.push(ProxyTarget { name, server, port });
        }
    }

    Ok(targets)
}

async fn ping_target(target: ProxyTarget, timeout_ms: u64) -> (ProxyTarget, Option<u128>) {
    let addr = format!("{}:{}", target.server, target.port);
    let started = Instant::now();
    let result = timeout(Duration::from_millis(timeout_ms), TcpStream::connect(addr)).await;

    match result {
        Ok(Ok(_stream)) => (target, Some(started.elapsed().as_millis())),
        _ => (target, None),
    }
}

async fn ping_targets(targets: Vec<ProxyTarget>, timeout_ms: u64) {
    if targets.is_empty() {
        println!("No proxy servers found for ping test.");
        return;
    }

    println!("Ping testing {} servers...", targets.len());

    let mut join_set = tokio::task::JoinSet::new();
    for target in targets {
        join_set.spawn(ping_target(target, timeout_ms));
    }

    let mut results = Vec::new();
    while let Some(join_result) = join_set.join_next().await {
        match join_result {
            Ok((target, latency)) => results.push((target, latency)),
            Err(err) => eprintln!("Ping worker failed: {err}"),
        }
    }

    results.sort_by(|a, b| match (a.1, b.1) {
        (Some(left), Some(right)) => left.cmp(&right),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.0.name.cmp(&b.0.name),
    });

    for (target, latency) in &results {
        match latency {
            Some(ms) => println!(
                "{} [{}:{}] - {} ms",
                target.name, target.server, target.port, ms
            ),
            None => println!(
                "{} [{}:{}] - timeout",
                target.name, target.server, target.port
            ),
        }
    }

    if let Some((best_target, Some(best_ms))) =
        results.iter().find(|(_, latency)| latency.is_some())
    {
        println!(
            "Fastest: {} [{}:{}] - {} ms",
            best_target.name, best_target.server, best_target.port, best_ms
        );
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let Args {
        url,
        output,
        ping,
        ping_timeout_ms,
    } = Args::parse();
    let url = match url {
        Some(url) if !url.trim().is_empty() => {
            save_last_url(&url)?;
            url
        }
        _ => load_last_url()?,
    };

    println!("Fetching subscription from: {}", url);
    let body = reqwest::get(&url).await?.text().await?;

    let yaml = jms::convert_jms_to_clash(&body)?;
    let mut file = File::create(&output)?;
    file.write_all(yaml.as_bytes())?;

    println!("Successfully converted subscription to {}", output);

    if ping {
        let targets = extract_proxy_targets(&yaml)?;
        ping_targets(targets, ping_timeout_ms).await;
    }

    Ok(())
}
