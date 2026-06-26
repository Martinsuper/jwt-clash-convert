use anyhow::{bail, Result};
use base64::{
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE as URL_SAFE_BASE64},
    Engine as _,
};
use serde::Deserialize;
use serde_yaml::{Mapping, Sequence, Value};
use std::borrow::Cow;
use url::Url;

fn ystr(value: &str) -> Value {
    Value::String(value.to_string())
}

fn get<'a>(map: &'a Mapping, key: &str) -> Option<&'a Value> {
    map.get(&ystr(key))
}

fn contains_key(map: &Mapping, key: &str) -> bool {
    map.contains_key(&ystr(key))
}

fn set_str(map: &mut Mapping, key: &str, value: impl AsRef<str>) {
    map.insert(ystr(key), ystr(value.as_ref()));
}

fn set_u32(map: &mut Mapping, key: &str, value: u32) {
    map.insert(ystr(key), Value::from(value));
}

fn set_bool(map: &mut Mapping, key: &str, value: bool) {
    map.insert(ystr(key), Value::Bool(value));
}

fn decode_base64(data: &str) -> Result<Vec<u8>> {
    let compact: String = data.chars().filter(|c| !c.is_whitespace()).collect();
    let padding = (4 - compact.len() % 4) % 4;
    let normalized = if padding == 0 {
        compact
    } else {
        format!("{}{}", compact, "=".repeat(padding))
    };

    BASE64
        .decode(&normalized)
        .or_else(|_| URL_SAFE_BASE64.decode(&normalized))
        .map_err(Into::into)
}

fn decode_base64_if_needed(data: &str) -> Cow<'_, str> {
    let trimmed = data.trim();

    if trimmed.starts_with("ss://")
        || trimmed.starts_with("vmess://")
        || trimmed.starts_with("trojan://")
        || trimmed.starts_with("vless://")
        || trimmed.starts_with("hysteria://")
        || trimmed.starts_with("hysteria2://")
        || trimmed.starts_with("hy2://")
        || trimmed.starts_with("ssr://")
    {
        return Cow::Borrowed(trimmed);
    }

    match decode_base64(trimmed).and_then(|bytes| String::from_utf8(bytes).map_err(Into::into)) {
        Ok(decoded) => Cow::Owned(decoded),
        Err(_) => Cow::Borrowed(trimmed),
    }
}

fn url_decode(input: &str) -> String {
    let mut result = String::new();
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '%' {
            let hex: String = chars.by_ref().take(2).collect();
            if hex.len() == 2 {
                if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                    result.push(byte as char);
                    continue;
                }
            }
            result.push('%');
            result.push_str(&hex);
        } else if ch == '+' {
            result.push(' ');
        } else {
            result.push(ch);
        }
    }

    result
}

fn parse_host_port(host_port: &str) -> Result<(String, u32)> {
    let pos = host_port
        .rfind(':')
        .ok_or_else(|| anyhow::anyhow!("missing port"))?;
    let port: u32 = host_port[pos + 1..].parse()?;
    Ok((host_port[..pos].to_string(), port))
}

fn push_mapping(map: &mut Mapping, key: &str, value: Mapping) {
    map.insert(ystr(key), Value::Mapping(value));
}

fn push_sequence(map: &mut Mapping, key: &str, value: Sequence) {
    map.insert(ystr(key), Value::Sequence(value));
}

fn parse_ss(line: &str) -> Result<Mapping> {
    let mut map = Mapping::new();
    set_str(&mut map, "type", "ss");

    let rest = line
        .strip_prefix("ss://")
        .ok_or_else(|| anyhow::anyhow!("invalid ss scheme"))?;
    let (without_fragment, name) = match rest.split_once('#') {
        Some((left, right)) => (left, Some(url_decode(right))),
        None => (rest, None),
    };

    let (without_query, query) = match without_fragment.split_once("/?") {
        Some((left, right)) => (left, Some(right)),
        None => match without_fragment.split_once('?') {
            Some((left, right)) => (left, Some(right)),
            None => (without_fragment, None),
        },
    };

    if let Some((_, host_port)) = without_query.rsplit_once('@') {
        let userinfo = without_query
            .split_once('@')
            .map(|(left, _)| left)
            .ok_or_else(|| anyhow::anyhow!("missing userinfo"))?;
        let decoded = decode_base64(userinfo)?;
        let decoded = String::from_utf8(decoded)?;
        let mut parts = decoded.splitn(2, ':');
        let cipher = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing cipher"))?;
        let password = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing password"))?;
        let (host, port) = parse_host_port(host_port)?;

        set_str(
            &mut map,
            "name",
            name.unwrap_or_else(|| "SS Proxy".to_string()),
        );
        set_str(&mut map, "server", host);
        set_u32(&mut map, "port", port);
        set_str(&mut map, "cipher", cipher);
        set_str(&mut map, "password", password);

        if let Some(query) = query {
            for part in query.split('&') {
                if let Some((key, value)) = part.split_once('=') {
                    if key == "plugin" {
                        set_str(&mut map, "plugin", url_decode(value));
                    }
                }
            }
        }

        return Ok(map);
    }

    let decoded = decode_base64(without_query)?;
    let decoded = String::from_utf8(decoded)?;
    let (cred, host_port) = decoded
        .split_once('@')
        .ok_or_else(|| anyhow::anyhow!("invalid legacy ss url"))?;
    let (cipher, password) = cred
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("invalid legacy ss credentials"))?;
    let (host, port) = parse_host_port(host_port)?;

    set_str(
        &mut map,
        "name",
        name.unwrap_or_else(|| "SS Proxy".to_string()),
    );
    set_str(&mut map, "server", host);
    set_u32(&mut map, "port", port);
    set_str(&mut map, "cipher", cipher);
    set_str(&mut map, "password", password);

    Ok(map)
}

#[derive(Deserialize, Debug)]
struct VmessJson {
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
    net: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    tls: String,
}

fn parse_vmess(line: &str) -> Result<Mapping> {
    let mut map = Mapping::new();
    set_str(&mut map, "type", "vmess");

    let data = line
        .strip_prefix("vmess://")
        .ok_or_else(|| anyhow::anyhow!("invalid vmess scheme"))?;
    let mut padded = data.trim().to_string();
    while padded.len() % 4 != 0 {
        padded.push('=');
    }
    let decoded = decode_base64(&padded)?;
    let vmess: VmessJson = serde_json::from_slice(&decoded)?;

    set_str(
        &mut map,
        "name",
        if vmess.ps.is_empty() {
            "VMess Proxy"
        } else {
            &vmess.ps
        },
    );
    set_str(&mut map, "server", &vmess.add);
    match vmess.port {
        serde_json::Value::Number(n) => set_u32(
            &mut map,
            "port",
            n.as_u64().ok_or_else(|| anyhow::anyhow!("invalid port"))? as u32,
        ),
        serde_json::Value::String(s) => set_u32(&mut map, "port", s.parse()?),
        _ => bail!("invalid vmess port"),
    }
    set_str(&mut map, "uuid", &vmess.id);
    match vmess.aid {
        serde_json::Value::Number(n) => {
            set_u32(&mut map, "alterId", n.as_u64().unwrap_or(0) as u32)
        }
        serde_json::Value::String(s) => set_u32(&mut map, "alterId", s.parse().unwrap_or(0)),
        _ => set_u32(&mut map, "alterId", 0),
    }
    set_str(&mut map, "cipher", "auto");

    if !vmess.net.is_empty() && vmess.net != "tcp" {
        set_str(&mut map, "network", &vmess.net);
        match vmess.net.as_str() {
            "ws" => {
                let mut ws = Mapping::new();
                if !vmess.path.is_empty() {
                    set_str(&mut ws, "path", &vmess.path);
                }
                if !vmess.host.is_empty() {
                    let mut headers = Mapping::new();
                    set_str(&mut headers, "Host", &vmess.host);
                    ws.insert(ystr("headers"), Value::Mapping(headers));
                }
                if !ws.is_empty() {
                    push_mapping(&mut map, "ws-opts", ws);
                }
            }
            "grpc" => {
                let mut grpc = Mapping::new();
                if !vmess.path.is_empty() {
                    set_str(&mut grpc, "grpc-service-name", &vmess.path);
                }
                if !grpc.is_empty() {
                    push_mapping(&mut map, "grpc-opts", grpc);
                }
            }
            "h2" => {
                let mut h2 = Mapping::new();
                if !vmess.host.is_empty() {
                    set_str(&mut h2, "Host", &vmess.host);
                }
                if !vmess.path.is_empty() {
                    set_str(&mut h2, "Path", &vmess.path);
                }
                if !h2.is_empty() {
                    push_mapping(&mut map, "h2-opts", h2);
                }
            }
            _ => {}
        }
    }

    if vmess.tls == "tls" {
        set_bool(&mut map, "tls", true);
        if !vmess.host.is_empty() {
            set_str(&mut map, "sni", &vmess.host);
        }
    }

    Ok(map)
}

fn parse_trojan(line: &str) -> Result<Mapping> {
    let mut map = Mapping::new();
    set_str(&mut map, "type", "trojan");

    let url = Url::parse(line)?;
    let password = url.username();
    if password.is_empty() {
        bail!("trojan url missing password");
    }
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("trojan url missing host"))?;
    let port = url.port().unwrap_or(443);
    set_str(
        &mut map,
        "name",
        url.fragment()
            .map(url_decode)
            .unwrap_or_else(|| "Trojan Proxy".to_string()),
    );
    set_str(&mut map, "server", host);
    set_u32(&mut map, "port", port as u32);
    set_str(&mut map, "password", url_decode(password));
    set_str(&mut map, "sni", host);

    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "sni" => set_str(&mut map, "sni", value.as_ref()),
            "type" if value == "ws" => set_str(&mut map, "network", "ws"),
            "type" if value == "grpc" => set_str(&mut map, "network", "grpc"),
            "type" if value == "h2" || value == "http" => set_str(&mut map, "network", "h2"),
            "host" => {
                if get(&map, "network").and_then(Value::as_str) == Some("ws") {
                    let mut ws = Mapping::new();
                    set_str(&mut ws, "Host", value.as_ref());
                    if let Some(path) = url.query_pairs().find(|(k, _)| k == "path") {
                        set_str(&mut ws, "Path", path.1.as_ref());
                    }
                    push_mapping(&mut map, "ws-opts", ws);
                } else {
                    set_str(&mut map, "sni", value.as_ref());
                }
            }
            "path" => {
                if get(&map, "network").and_then(Value::as_str) == Some("ws") {
                    let mut ws = Mapping::new();
                    set_str(&mut ws, "Path", value.as_ref());
                    push_mapping(&mut map, "ws-opts", ws);
                } else if get(&map, "network").and_then(Value::as_str) == Some("h2") {
                    let mut h2 = Mapping::new();
                    set_str(&mut h2, "Path", value.as_ref());
                    push_mapping(&mut map, "h2-opts", h2);
                }
            }
            _ => {}
        }
    }

    Ok(map)
}

fn parse_vless(line: &str) -> Result<Mapping> {
    let mut map = Mapping::new();
    set_str(&mut map, "type", "vless");

    let url = Url::parse(line)?;
    let uuid = url.username();
    if uuid.is_empty() {
        bail!("vless url missing uuid");
    }
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("vless url missing host"))?;
    let port = url.port().unwrap_or(443);
    set_str(
        &mut map,
        "name",
        url.fragment()
            .map(url_decode)
            .unwrap_or_else(|| "VLESS Proxy".to_string()),
    );
    set_str(&mut map, "server", host);
    set_u32(&mut map, "port", port as u32);
    set_str(&mut map, "uuid", url_decode(uuid));

    let mut has_tls = false;
    let mut has_reality = false;

    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "flow" => set_str(&mut map, "flow", value.as_ref()),
            "security" if value == "tls" => {
                has_tls = true;
                set_bool(&mut map, "tls", true);
            }
            "security" if value == "reality" => {
                has_reality = true;
                set_bool(&mut map, "tls", true);
            }
            "sni" => set_str(&mut map, "sni", value.as_ref()),
            "fp" | "fingerprint" => set_str(&mut map, "fingerprint", value.as_ref()),
            "type" if value == "ws" => set_str(&mut map, "network", "ws"),
            "type" if value == "grpc" => set_str(&mut map, "network", "grpc"),
            "type" if value == "h2" || value == "http" => set_str(&mut map, "network", "h2"),
            "host" => {
                if get(&map, "network").and_then(Value::as_str) == Some("ws") {
                    let mut ws = Mapping::new();
                    set_str(&mut ws, "Host", value.as_ref());
                    if let Some(path) = url.query_pairs().find(|(k, _)| k == "path") {
                        set_str(&mut ws, "Path", path.1.as_ref());
                    }
                    push_mapping(&mut map, "ws-opts", ws);
                } else if !has_tls && !has_reality {
                    set_str(&mut map, "sni", value.as_ref());
                }
            }
            "path" => match get(&map, "network").and_then(Value::as_str) {
                Some("ws") => {
                    let mut ws = Mapping::new();
                    set_str(&mut ws, "Path", value.as_ref());
                    push_mapping(&mut map, "ws-opts", ws);
                }
                Some("h2") => {
                    let mut h2 = Mapping::new();
                    set_str(&mut h2, "Path", value.as_ref());
                    push_mapping(&mut map, "h2-opts", h2);
                }
                Some("grpc") => {
                    let mut grpc = Mapping::new();
                    set_str(&mut grpc, "grpc-service-name", value.as_ref());
                    push_mapping(&mut map, "grpc-opts", grpc);
                }
                _ => {}
            },
            "pbk" if has_reality => {
                let mut reality = Mapping::new();
                set_str(&mut reality, "PublicKey", value.as_ref());
                if let Some(sid) = url.query_pairs().find(|(k, _)| k == "sid") {
                    set_str(&mut reality, "ShortID", sid.1.as_ref());
                }
                push_mapping(&mut map, "reality-opts", reality);
            }
            _ => {}
        }
    }

    if (has_tls || has_reality) && !contains_key(&map, "sni") {
        set_str(&mut map, "sni", host);
    }

    Ok(map)
}

fn parse_hysteria(line: &str) -> Result<Mapping> {
    let mut map = Mapping::new();
    set_str(&mut map, "type", "hysteria");

    let url = Url::parse(line)?;
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("hysteria url missing host"))?;
    set_str(&mut map, "server", host);
    set_u32(&mut map, "port", url.port().unwrap_or(443) as u32);
    set_str(
        &mut map,
        "name",
        url.fragment()
            .map(url_decode)
            .unwrap_or_else(|| "Hysteria Proxy".to_string()),
    );

    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "auth" => set_str(&mut map, "auth_str", value.as_ref()),
            "obfs" => set_str(&mut map, "obfs", value.as_ref()),
            "up" => set_str(&mut map, "up", value.as_ref()),
            "down" => set_str(&mut map, "down", value.as_ref()),
            "upmbps" => set_str(&mut map, "up_mbps", value.as_ref()),
            "downmbps" => set_str(&mut map, "down_mbps", value.as_ref()),
            "alpn" => {
                let seq: Sequence = value.split(',').map(|item| ystr(item.trim())).collect();
                push_sequence(&mut map, "alpn", seq);
            }
            "sni" => set_str(&mut map, "sni", value.as_ref()),
            _ => {}
        }
    }

    Ok(map)
}

fn parse_hysteria2(line: &str) -> Result<Mapping> {
    let mut map = Mapping::new();
    set_str(&mut map, "type", "hysteria2");

    let url = Url::parse(line)?;
    let password = url.username();
    if password.is_empty() {
        bail!("hysteria2 url missing password");
    }
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("hysteria2 url missing host"))?;
    set_str(&mut map, "password", url_decode(password));
    set_str(&mut map, "server", host);
    set_u32(&mut map, "port", url.port().unwrap_or(443) as u32);
    set_str(
        &mut map,
        "name",
        url.fragment()
            .map(url_decode)
            .unwrap_or_else(|| "Hysteria2 Proxy".to_string()),
    );

    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "sni" => set_str(&mut map, "sni", value.as_ref()),
            "obfs" => set_str(&mut map, "obfs", value.as_ref()),
            "obfs-password" => set_str(&mut map, "obfs-password", value.as_ref()),
            "insecure" if value == "1" || value == "true" => {
                set_bool(&mut map, "skip-cert-verify", true)
            }
            _ => {}
        }
    }

    if !contains_key(&map, "sni") {
        set_str(&mut map, "sni", host);
    }

    Ok(map)
}

fn parse_ssr(line: &str) -> Result<Mapping> {
    let mut map = Mapping::new();
    set_str(&mut map, "type", "ssr");

    let encoded = line
        .strip_prefix("ssr://")
        .ok_or_else(|| anyhow::anyhow!("invalid ssr scheme"))?;
    let decoded = String::from_utf8(decode_base64(encoded)?)?;
    let (main_part, query_part) = if let Some(pos) = decoded.find("/?") {
        (&decoded[..pos], Some(&decoded[pos + 2..]))
    } else if let Some(pos) = decoded.find('/') {
        (&decoded[..pos], Some(&decoded[pos + 1..]))
    } else {
        (decoded.as_str(), None)
    };

    let parts: Vec<&str> = main_part.split(':').collect();
    if parts.len() < 6 {
        bail!("invalid ssr url");
    }

    let server = parts[0];
    let port: u32 = parts[1].parse()?;
    let protocol = parts[2];
    let cipher = parts[3];
    let obfs = parts[4];
    let password = String::from_utf8(decode_base64(parts[5])?)?;

    set_str(&mut map, "server", server);
    set_u32(&mut map, "port", port);
    set_str(&mut map, "protocol", protocol);
    set_str(&mut map, "cipher", cipher);
    set_str(&mut map, "password", password);
    set_str(&mut map, "obfs", obfs);

    if let Some(query_part) = query_part {
        for item in query_part.split('&') {
            if let Some((key, value)) = item.split_once('=') {
                match key {
                    "remarks" => set_str(
                        &mut map,
                        "name",
                        url_decode(&String::from_utf8(decode_base64(value)?)?),
                    ),
                    "obfsparam" => set_str(&mut map, "obfs-param", url_decode(value)),
                    "protoparam" => set_str(&mut map, "protocol-param", url_decode(value)),
                    "group" => set_str(&mut map, "group", url_decode(value)),
                    _ => {}
                }
            }
        }
    }

    if !contains_key(&map, "name") {
        set_str(&mut map, "name", "SSR Proxy");
    }

    Ok(map)
}

fn parse_proxy_line(line: &str) -> Result<Mapping> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        bail!("empty line");
    }

    if trimmed.starts_with("ss://") {
        parse_ss(trimmed)
    } else if trimmed.starts_with("vmess://") {
        parse_vmess(trimmed)
    } else if trimmed.starts_with("trojan://") {
        parse_trojan(trimmed)
    } else if trimmed.starts_with("vless://") {
        parse_vless(trimmed)
    } else if trimmed.starts_with("hysteria://") {
        parse_hysteria(trimmed)
    } else if trimmed.starts_with("hy2://") || trimmed.starts_with("hysteria2://") {
        parse_hysteria2(trimmed)
    } else if trimmed.starts_with("ssr://") {
        parse_ssr(trimmed)
    } else {
        bail!("unknown proxy scheme: {trimmed}");
    }
}

fn build_config(proxies: Sequence, proxy_names: Vec<String>) -> Value {
    let mut root = Mapping::new();
    set_u32(&mut root, "port", 7890);
    set_u32(&mut root, "socks-port", 7891);
    set_bool(&mut root, "allow-lan", true);
    set_str(&mut root, "mode", "rule");
    set_str(&mut root, "log-level", "info");
    set_str(&mut root, "external-controller", "0.0.0.0:9090");
    push_sequence(&mut root, "proxies", proxies);

    let mut groups = Sequence::new();

    let mut proxy_group = Mapping::new();
    set_str(&mut proxy_group, "name", "Proxy");
    set_str(&mut proxy_group, "type", "select");
    let mut group_choices: Sequence = proxy_names.into_iter().map(|name| ystr(&name)).collect();
    group_choices.push(ystr("DIRECT"));
    proxy_group.insert(ystr("proxies"), Value::Sequence(group_choices));
    groups.push(Value::Mapping(proxy_group));

    let mut final_group = Mapping::new();
    set_str(&mut final_group, "name", "Final");
    set_str(&mut final_group, "type", "select");
    final_group.insert(
        ystr("proxies"),
        Value::Sequence(vec![ystr("Proxy"), ystr("DIRECT")]),
    );
    groups.push(Value::Mapping(final_group));

    push_sequence(&mut root, "proxy-groups", groups);
    root.insert(ystr("rules"), Value::Sequence(vec![ystr("MATCH,Final")]));

    Value::Mapping(root)
}

pub fn convert_jms_to_clash(data: &str) -> Result<String> {
    let decoded = decode_base64_if_needed(data);
    let mut proxies = Sequence::new();
    let mut proxy_names = Vec::new();

    for line in decoded.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        match parse_proxy_line(line) {
            Ok(proxy) => {
                let name = proxy
                    .get(&ystr("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("unnamed")
                    .to_string();
                proxy_names.push(name);
                proxies.push(Value::Mapping(proxy));
            }
            Err(err) => {
                eprintln!("warn: failed to parse proxy line `{line}`: {err}");
            }
        }
    }

    if proxies.is_empty() {
        bail!("subscription contains no valid proxies");
    }

    Ok(serde_yaml::to_string(&build_config(proxies, proxy_names))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as BASE64;

    #[test]
    fn converts_plain_subscriptions() {
        let data = "ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@1.2.3.4:443#TestSS\nvmess://eyJhZGQiOiIxLjIuMy40IiwiYWlkIjowLCJpZCI6InV1aWQiLCJuZXQiOiJ0Y3AiLCJwcyI6IlRlc3RWTWVzcyIsInBvcnQiOjQ0Mywic2N5IjoiYXV0byIsInRscyI6IiIsInYiOiIyIn0=\n";
        let yaml = convert_jms_to_clash(data).unwrap();
        assert!(yaml.contains("TestSS"));
        assert!(yaml.contains("TestVMess"));
    }

    #[test]
    fn converts_base64_encoded_subscription() {
        let raw = "ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@1.2.3.4:443#TestSS\n";
        let encoded = BASE64.encode(raw);
        let yaml = convert_jms_to_clash(&encoded).unwrap();
        assert!(yaml.contains("TestSS"));
    }
}
