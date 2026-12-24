use std::env;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

const USAGE: &str = "Usage: hermes-guard [--host <HOST>] [--port <PORT>] [--env-file <PATH>] [--healthcheck] [--version]";

fn health_response_is_ok(response: &[u8]) -> bool {
    let status_ok =
        response.starts_with(b"HTTP/1.1 200 ") || response.starts_with(b"HTTP/1.0 200 ");
    if !status_ok {
        return false;
    }
    let body = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| &response[pos + 4..])
        .unwrap_or(&[]);
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    text.contains("\"agent-hookd-policy\"")
}

fn healthcheck_target(host: &str, port: u16) -> Result<(SocketAddr, String), String> {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unbracketed.is_empty() || unbracketed == "0.0.0.0" {
        return Ok((
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            "127.0.0.1".to_string(),
        ));
    }
    if unbracketed == "::" {
        return Ok((
            SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
            "[::1]".to_string(),
        ));
    }
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        let host_header = match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        return Ok((SocketAddr::from((ip, port)), host_header));
    }
    let resolved = (unbracketed, port)
        .to_socket_addrs()
        .map_err(|error| format!("invalid healthcheck host '{host}': {error}"))?
        .next()
        .ok_or_else(|| format!("could not resolve healthcheck host '{host}'"))?;
    Ok((resolved, unbracketed.to_string()))
}

fn run_healthcheck(host: &str, port: u16) -> Result<(), String> {
    let (address, host_header) = healthcheck_target(host, port)?;
    let timeout = Duration::from_secs(2);
    let mut stream = TcpStream::connect_timeout(&address, timeout)
        .map_err(|error| format!("connect failed: {error}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| format!("read timeout failed: {error}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|error| format!("write timeout failed: {error}"))?;
    let request = format!(
        "GET /healthz HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("request failed: {error}"))?;

    let mut response = Vec::with_capacity(512);
    let mut chunk = [0u8; 256];
    while response.len() < 1024 {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => response.extend_from_slice(&chunk[..n]),
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("response failed: {err}")),
        }
    }
    if health_response_is_ok(&response) {
        Ok(())
    } else {
        Err("health endpoint did not return HTTP 200 for agent-hookd-policy".to_string())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct CliArgs {
    show_help: bool,
    show_version: bool,
    healthcheck: bool,
    host: Option<String>,
    port: Option<u16>,
    env_file: Option<String>,
}

fn parse_port_value(raw: &str) -> Result<u16, String> {
    raw.parse::<u16>()
        .map_err(|_| format!("invalid --port value: {raw}"))
}

fn parse_non_empty_flag_value(flag: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{flag} requires a non-empty value"));
    }
    Ok(trimmed.to_string())
}

fn parse_args<I, S>(args: I) -> Result<CliArgs, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut parsed = CliArgs {
        show_help: false,
        show_version: false,
        healthcheck: false,
        host: None,
        port: None,
        env_file: None,
    };
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let token = arg.as_ref();
        if let Some(value) = token.strip_prefix("--host=") {
            parsed.host = Some(parse_non_empty_flag_value("--host", value)?);
            continue;
        }
        if let Some(value) = token.strip_prefix("--port=") {
            parsed.port = Some(parse_port_value(value)?);
            continue;
        }
        if let Some(value) = token.strip_prefix("--env-file=") {
            parsed.env_file = Some(parse_non_empty_flag_value("--env-file", value)?);
            continue;
        }
        match token {
            "--help" | "-h" => parsed.show_help = true,
            "--version" | "-V" => parsed.show_version = true,
            "--healthcheck" | "healthcheck" => parsed.healthcheck = true,
            "--host" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--host requires a value".to_string())?;
                parsed.host = Some(parse_non_empty_flag_value("--host", value.as_ref())?);
            }
            "--port" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--port requires a value".to_string())?;
                parsed.port = Some(parse_port_value(value.as_ref())?);
            }
            "--env-file" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--env-file requires a path".to_string())?;
                parsed.env_file = Some(parse_non_empty_flag_value("--env-file", value.as_ref())?);
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }
    Ok(parsed)
}

fn main() {
    let args = match parse_args(env::args().skip(1)) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
    };

    if args.show_help {
        println!("{USAGE}");
        return;
    }

    if args.show_version {
        println!("hermes-guard {}", hermes_guard::build_id());
        return;
    }

    // Load explicit trusted env file while process is still strictly single-threaded.
    if let Some(ref env_path) = args.env_file {
        let path = Path::new(env_path);
        if !path.is_absolute() {
            eprintln!("--env-file must be an absolute trusted path");
            std::process::exit(2);
        }
        if let Err(err) = policy_core::runtime_config::load_dotenv_strict(path) {
            eprintln!("--env-file failed: {err}");
            std::process::exit(2);
        }
    }

    let host = args
        .host
        .or_else(|| env::var("AGENT_HOOKD_HOST").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let port = args
        .port
        .or_else(|| {
            env::var("AGENT_HOOKD_PORT")
                .ok()
                .and_then(|raw| raw.parse::<u16>().ok())
        })
        .unwrap_or(37242);

    if args.healthcheck {
        if let Err(message) = run_healthcheck(&host, port) {
            eprintln!("hermes-guard healthcheck failed: {message}");
            std::process::exit(1);
        }
        return;
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("hermes-guard failed to create async runtime: {err}");
            std::process::exit(1);
        }
    };

    if let Err(err) = runtime.block_on(hermes_guard::policy_server::run_server(&host, port)) {
        eprintln!("hermes-guard failed: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_flags_and_equals_syntax_and_rejects_invalid_values() {
        let parsed = parse_args(["--host", "127.0.0.1", "--port", "37242"]).unwrap();
        assert_eq!(parsed.host.as_deref(), Some("127.0.0.1"));
        assert_eq!(parsed.port, Some(37242));
        assert!(!parsed.healthcheck);
        assert!(!parsed.show_version);
        assert!(!parsed.show_help);

        let eq = parse_args([
            "--host=::1",
            "--port=37249",
            "--env-file=/etc/agent-hook-policy/hermes.env",
        ])
        .unwrap();
        assert_eq!(eq.host.as_deref(), Some("::1"));
        assert_eq!(eq.port, Some(37249));
        assert_eq!(
            eq.env_file.as_deref(),
            Some("/etc/agent-hook-policy/hermes.env")
        );

        assert!(parse_args(["--help"]).unwrap().show_help);
        assert!(parse_args(["-h"]).unwrap().show_help);
        assert!(parse_args(["--version"]).unwrap().show_version);
        assert!(parse_args(["--healthcheck"]).unwrap().healthcheck);
        assert!(parse_args(["--port", "not-a-port"]).is_err());
        assert!(parse_args(["--port=70000"]).is_err());
        assert!(parse_args(["--host="]).is_err());
        assert!(parse_args(["--env-file="]).is_err());
        assert!(parse_args(["--unknown"]).is_err());
    }

    #[test]
    fn health_response_check_requires_http_200_and_service_identity() {
        assert!(health_response_is_ok(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"service\":\"agent-hookd-policy\",\"status\":\"ok\"}"
        ));
        assert!(health_response_is_ok(
            b"HTTP/1.0 200 OK\r\n\r\n{\"service\":\"agent-hookd-policy\"}"
        ));
        assert!(!health_response_is_ok(
            b"HTTP/1.1 200 OK\r\n\r\n{\"status\":\"ok\"}"
        ));
        assert!(!health_response_is_ok(
            b"HTTP/1.1 503 Service Unavailable\r\n\r\n{\"service\":\"agent-hookd-policy\"}"
        ));
        assert!(!health_response_is_ok(b""));
    }

    #[test]
    fn healthcheck_target_handles_ipv4_ipv6_and_wildcard_binds() {
        let (addr_any, hdr_any) = healthcheck_target("0.0.0.0", 37242).unwrap();
        assert_eq!(addr_any, SocketAddr::from(([127, 0, 0, 1], 37242)));
        assert_eq!(hdr_any, "127.0.0.1");

        let (addr_v6_any, hdr_v6_any) = healthcheck_target("::", 37242).unwrap();
        assert_eq!(addr_v6_any, SocketAddr::from((Ipv6Addr::LOCALHOST, 37242)));
        assert_eq!(hdr_v6_any, "[::1]");

        let (addr_v6, hdr_v6) = healthcheck_target("::1", 37242).unwrap();
        assert_eq!(addr_v6, SocketAddr::from((Ipv6Addr::LOCALHOST, 37242)));
        assert_eq!(hdr_v6, "[::1]");

        let (addr_custom, hdr_custom) = healthcheck_target("127.0.0.2", 37242).unwrap();
        assert_eq!(addr_custom, SocketAddr::from(([127, 0, 0, 2], 37242)));
        assert_eq!(hdr_custom, "127.0.0.2");
    }
}
