use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use clap::Parser;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Write;
use url::Url;

#[derive(Parser, Debug)]
#[command(author, version, about = "A simple Clash subscription converter")]
struct Args {
    #[arg(short, long)]
    url: String,

    #[arg(short, long, default_value = "config.yaml")]
    output: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct ClashConfig {
    port: u32,
    #[serde(rename = "socks-port")]
    socks_port: u32,
    #[serde(rename = "allow-lan")]
    allow_lan: bool,
    mode: String,
    #[serde(rename = "log-level")]
    log_level: String,
    #[serde(rename = "external-controller")]
    external_controller: String,
    proxies: Vec<serde_yaml::Value>,
    #[serde(rename = "proxy-groups")]
    proxy_groups: Vec<ProxyGroup>,
    rules: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug)]
struct ProxyGroup {
    name: String,
    #[serde(rename = "type")]
    group_type: String,
    proxies: Vec<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    println!("Fetching subscription from: {}", args.url);
    let body = reqwest::get(&args.url).await?.text().await?;

    // Subscriptions are usually base64 encoded
    let decoded = match BASE64.decode(body.trim()) {
        Ok(data) => String::from_utf8_lossy(&data).to_string(),
        Err(_) => body, // Not base64 encoded
    };

    let mut proxies = Vec::new();
    let mut proxy_names = Vec::new();

    for line in decoded.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        if let Some(proxy) = parse_proxy(line) {
            if let Some(name) = proxy.get("name").and_then(|v| v.as_str()) {
                proxy_names.push(name.to_string());
                proxies.push(proxy);
            }
        }
    }

    if proxies.is_empty() {
        anyhow::bail!("No valid proxies found in subscription");
    }

    let config = ClashConfig {
        port: 7890,
        socks_port: 7891,
        allow_lan: true,
        mode: "rule".to_string(),
        log_level: "info".to_string(),
        external_controller: "0.0.0.0:9090".to_string(),
        proxies,
        proxy_groups: vec![
            ProxyGroup {
                name: "Proxy".to_string(),
                group_type: "select".to_string(),
                proxies: proxy_names.clone(),
            },
            ProxyGroup {
                name: "Final".to_string(),
                group_type: "select".to_string(),
                proxies: vec!["Proxy".to_string(), "DIRECT".to_string()],
            },
        ],
        rules: vec![
            "MATCH,Final".to_string(),
        ],
    };

    let yaml = serde_yaml::to_string(&config)?;
    let mut file = File::create(&args.output)?;
    file.write_all(yaml.as_bytes())?;

    println!("Successfully converted {} proxies to {}", proxy_names.len(), args.output);
    Ok(())
}

fn parse_proxy(line: &str) -> Option<serde_yaml::Value> {
    if line.starts_with("ss://") {
        parse_ss(line)
    } else if line.starts_with("vmess://") {
        parse_vmess(line)
    } else if line.starts_with("trojan://") {
        parse_trojan(line)
    } else {
        None
    }
}

fn parse_ss(line: &str) -> Option<serde_yaml::Value> {
    // ss://base64(method:password)@host:port#name
    let line = line.strip_prefix("ss://")?;
    let (main, name) = if let Some(pos) = line.find('#') {
        (&line[..pos], &line[pos+1..])
    } else {
        (line, "SS Proxy")
    };
    
    let parts: Vec<&str> = main.splitn(2, '@').collect();
    if parts.len() != 2 { return None; }
    
    let decoded_user = match BASE64.decode(parts[0]) {
        Ok(data) => data,
        Err(_) => parts[0].as_bytes().to_vec(),
    };
    
    let user_str = String::from_utf8_lossy(&decoded_user);
    let user_parts: Vec<&str> = user_str.splitn(2, ':').collect();
    if user_parts.len() != 2 { return None; }
    
    let server_parts: Vec<&str> = parts[1].splitn(2, ':').collect();
    if server_parts.len() != 2 { return None; }
    
    let mut map = serde_yaml::Mapping::new();
    map.insert("name".into(), name.into());
    map.insert("type".into(), "ss".into());
    map.insert("server".into(), server_parts[0].into());
    map.insert("port".into(), server_parts[1].parse::<u32>().ok()?.into());
    map.insert("cipher".into(), user_parts[0].into());
    map.insert("password".into(), user_parts[1].into());
    
    Some(serde_yaml::Value::Mapping(map))
}


fn parse_trojan(line: &str) -> Option<serde_yaml::Value> {
    // trojan://password@host:port#name
    let url = Url::parse(line).ok()?;
    let host = url.host_str()?.to_string();
    let port = url.port().unwrap_or(443);
    let password = url.username().to_string();
    let name = url.fragment().unwrap_or("Trojan Proxy").to_string();

    let mut map = serde_yaml::Mapping::new();
    map.insert("name".into(), name.into());
    map.insert("type".into(), "trojan".into());
    map.insert("server".into(), host.clone().into());
    map.insert("port".into(), port.into());
    map.insert("password".into(), password.into());
    map.insert("sni".into(), host.into());

    Some(serde_yaml::Value::Mapping(map))
}

#[derive(Deserialize, Debug)]
struct VmessJson {
    #[serde(default)]
    v: String,
    #[serde(default)]
    ps: String,
    #[serde(default)]
    add: String,
    port: serde_json::Value,
    #[serde(default)]
    id: String,
    #[serde(default)]
    aid: serde_json::Value,
    #[serde(default)]
    scy: String,
    #[serde(default)]
    net: String,
    #[serde(rename = "type", default)]
    _type: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    tls: String,
}

fn parse_vmess(line: &str) -> Option<serde_yaml::Value> {
    let data = line.strip_prefix("vmess://")?.trim();
    // Base64 padding if needed
    let mut data_str = data.to_string();
    while data_str.len() % 4 != 0 {
        data_str.push('=');
    }
    let decoded = BASE64.decode(&data_str).ok()?;
    let vmess_json: VmessJson = serde_json::from_slice(&decoded).ok()?;

    let mut map = serde_yaml::Mapping::new();
    map.insert("name".into(), vmess_json.ps.into());
    map.insert("type".into(), "vmess".into());
    map.insert("server".into(), vmess_json.add.into());
    
    let port = match vmess_json.port {
        serde_json::Value::Number(n) => n.as_u64()? as u32,
        serde_json::Value::String(s) => s.parse().ok()?,
        _ => return None,
    };
    map.insert("port".into(), port.into());
    map.insert("uuid".into(), vmess_json.id.into());
    
    let alter_id = match vmess_json.aid {
        serde_json::Value::Number(n) => n.as_u64()? as u32,
        serde_json::Value::String(s) => s.parse().ok()?,
        _ => 0,
    };
    map.insert("alterId".into(), alter_id.into());
    map.insert("cipher".into(), "auto".into());
    
    if !vmess_json.net.is_empty() && vmess_json.net != "tcp" {
        if vmess_json.net == "ws" {
            let mut ws_opts = serde_yaml::Mapping::new();
            if !vmess_json.path.is_empty() {
                ws_opts.insert("path".into(), vmess_json.path.into());
            }
            if !vmess_json.host.is_empty() {
                let mut headers = serde_yaml::Mapping::new();
                headers.insert("Host".into(), vmess_json.host.into());
                ws_opts.insert("headers".into(), serde_yaml::Value::Mapping(headers));
            }
            map.insert("ws-opts".into(), serde_yaml::Value::Mapping(ws_opts));
        }
        map.insert("network".into(), vmess_json.net.into());
    }

    if vmess_json.tls == "tls" {
        map.insert("tls".into(), true.into());
    }

    Some(serde_yaml::Value::Mapping(map))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ss() {
        let line = "ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@1.2.3.4:443#TestSS";
        let res = parse_ss(line).unwrap();
        assert_eq!(res["name"], "TestSS");
        assert_eq!(res["type"], "ss");
        assert_eq!(res["server"], "1.2.3.4");
        assert_eq!(res["cipher"], "aes-128-gcm");
        assert_eq!(res["password"], "password");
    }

    #[test]
    fn test_parse_trojan() {
        let line = "trojan://password@1.2.3.4:443#TestTrojan";
        let res = parse_trojan(line).unwrap();
        assert_eq!(res["name"], "TestTrojan");
        assert_eq!(res["type"], "trojan");
        assert_eq!(res["password"], "password");
    }

    #[test]
    fn test_parse_vmess() {
        // {"add":"1.2.3.4","aid":0,"host":"","id":"uuid","net":"tcp","path":"","ps":"TestVMess","port":443,"scy":"auto","tls":"","v":"2"}
        let line = "vmess://eyJhZGQiOiIxLjIuMy40IiwiYWlkIjowLCJob3N0IjoiIiwiaWQiOiJ1dWlkIiwibmV0IjoidGNwIiwicGF0aCI6IiIsInBzIjoiVGVzdFZNZXNzIiwicG9ydCI6NDQzLCJzY3kiOiJhdXRvIiwidGxzIjoiIiwidiI6IjIifQ==";
        let res = parse_vmess(line).unwrap();
        assert_eq!(res["name"], "TestVMess");
        assert_eq!(res["type"], "vmess");
        assert_eq!(res["uuid"], "uuid");
    }
}

