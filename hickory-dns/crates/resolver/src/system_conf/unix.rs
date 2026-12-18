// Copyright 2015-2017 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! System configuration loading
//!
//! This module is responsible for parsing and returning the configuration from
//!  the host system. It will read from the default location on each operating
//!  system, e.g. most Unixes have this written to `/etc/resolv.conf`

use std::fs::File;
use std::io;
use std::io::Read;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use crate::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use crate::proto::ProtoError;
use crate::proto::rr::Name;

pub fn read_system_conf() -> Result<(ResolverConfig, ResolverOpts), ProtoError> {
    read_resolv_conf("/etc/resolv.conf")
}

fn read_resolv_conf<P: AsRef<Path>>(path: P) -> Result<(ResolverConfig, ResolverOpts), ProtoError> {
    let mut data = String::new();
    let mut file = File::open(path)?;
    file.read_to_string(&mut data)?;
    parse_resolv_conf(&data)
}

pub fn parse_resolv_conf<T: AsRef<[u8]>>(
    data: T,
) -> Result<(ResolverConfig, ResolverOpts), ProtoError> {
    // 在交给 resolv-conf 0.7.5 前先过滤：它遇到不认识的顶层指令或 options 子项时
    // 会让整份 resolv.conf 解析失败（InvalidDirective / InvalidOption），进而丢掉全部系统 DNS。
    let filtered = filter_unknown_resolv_conf_entries(data.as_ref());
    let parsed_conf = resolv_conf::Config::parse(&filtered)
        .map_err(|e| io::Error::other(format!("Error parsing resolv.conf: {e}")))?;
    into_resolver_config(parsed_conf)
}

/// 过滤掉 `resolv-conf 0.7.5` 不认识的顶层指令与 `options` 子项。
///
/// 该库遇到未知指令会返回 `InvalidDirective`，遇到未知 options 键会返回 `InvalidOption`，
/// 二者都会导致整份 `/etc/resolv.conf` 解析失败，使上层完全读不到系统 DNS。
/// 这里只按指令关键字与 options 键名过滤，不校验具体值：例如非法 nameserver IP
/// 仍原样交给库报错，避免把值错误静默跳过。
fn filter_unknown_resolv_conf_entries(data: &[u8]) -> Vec<u8> {
    const KNOWN_DIRECTIVES: [&str; 7] = [
        "nameserver",
        "domain",
        "search",
        "sortlist",
        "options",
        "lookup",
        "family",
    ];
    const KNOWN_OPTIONS: [&str; 18] = [
        "debug",
        "ndots",
        "timeout",
        "attempts",
        "rotate",
        "no-check-names",
        "inet6",
        "ip6-bytestring",
        "ip6-dotint",
        "no-ip6-dotint",
        "edns0",
        "single-request",
        "single-request-reopen",
        "no-reload",
        "trust-ad",
        "no-tld-query",
        "use-vc",
        "no-aaaa",
    ];

    let mut filtered = Vec::with_capacity(data.len());

    for (line_index, line) in data.split(|&byte| byte == b'\n').enumerate() {
        if line_index > 0 {
            filtered.push(b'\n');
        }

        // 与原库一致：行首（允许前导空格/Tab）为 '#' 或 ';' 的注释行原样保留，不做判定。
        let first_non_blank = line
            .iter()
            .copied()
            .find(|&byte| byte != b' ' && byte != b'\t');
        if matches!(first_non_blank, Some(b'#' | b';')) {
            filtered.extend_from_slice(line);
            continue;
        }

        // 非 UTF-8 行不在这里处理，原样交给 resolv-conf，由它报 InvalidUtf8。
        let Ok(line_str) = std::str::from_utf8(line) else {
            filtered.extend_from_slice(line);
            continue;
        };

        // 沿用原库口径：先按 ';' / '#' 截掉注释，再按空白拆词，避免误切值或行尾注释。
        let content = line_str.split([';', '#']).next().unwrap_or_default();
        let mut words = content.split_whitespace();
        let Some(keyword) = words.next() else {
            filtered.extend_from_slice(line);
            continue;
        };

        if !KNOWN_DIRECTIVES.contains(&keyword) {
            // 行号取原始文件行号（从 1 开始），不受前面跳过行影响。
            tracing::warn!(
                "ignoring unknown resolv.conf directive at line {}: {}",
                line_index + 1,
                keyword
            );
            continue;
        }

        if keyword != "options" {
            filtered.extend_from_slice(line);
            continue;
        }

        let mut kept_options = Vec::new();
        let mut skipped_any = false;
        for option in words {
            let key = option.split_once(':').map_or(option, |(key, _)| key);
            if KNOWN_OPTIONS.contains(&key) {
                kept_options.push(option);
            } else {
                skipped_any = true;
                tracing::warn!(
                    "ignoring unknown resolv.conf option at line {}: {}",
                    line_index + 1,
                    option
                );
            }
        }

        if !skipped_any {
            filtered.extend_from_slice(line);
        } else if !kept_options.is_empty() {
            filtered.extend_from_slice(b"options");
            for option in kept_options {
                filtered.push(b' ');
                filtered.extend_from_slice(option.as_bytes());
            }
        }
        // 若 options 行的所有子项都被剔除，则只保留该行位置（空行），不写入 options。
    }

    filtered
}

// TODO: use a custom parsing error type maybe?
fn into_resolver_config(
    parsed_config: resolv_conf::Config,
) -> Result<(ResolverConfig, ResolverOpts), ProtoError> {
    let domain = if let Some(domain) = parsed_config.get_system_domain() {
        // The system domain name maybe appear to be valid to the resolv_conf
        // crate but actually be invalid. For example, if the hostname is "matt.schulte's computer"
        // In order to prevent a hostname which macOS or Windows would consider
        // valid from returning an error here we turn parse errors to options
        Name::from_str(domain.as_str()).ok()
    } else {
        None
    };

    // nameservers
    let nameservers = parsed_config
        .nameservers
        .iter()
        .map(|ip| NameServerConfig::udp_and_tcp(ip.into()))
        .collect::<Vec<_>>();
    if nameservers.is_empty() {
        Err(io::Error::other("no nameservers found in config"))?;
    }

    // search
    let mut search = vec![];
    for search_domain in parsed_config.get_last_search_or_domain() {
        // Ignore invalid search domains
        if search_domain == "--" {
            continue;
        }

        search.push(
            Name::from_str_relaxed(search_domain)
                .map_err(|e| io::Error::other(format!("Error parsing resolv.conf: {e}")))?,
        );
    }

    let config = ResolverConfig::from_parts(domain, search, nameservers);

    let options = ResolverOpts {
        ndots: parsed_config.ndots as usize,
        timeout: Duration::from_secs(u64::from(parsed_config.timeout)),
        attempts: parsed_config.attempts as usize,
        edns0: parsed_config.edns0,
        ..ResolverOpts::default()
    };

    Ok((config, options))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::rr::Name;
    use std::env;
    use std::net::*;
    use std::str::FromStr;

    fn empty_config(name_servers: NameServerConfig) -> ResolverConfig {
        ResolverConfig::from_parts(None, vec![], vec![name_servers])
    }

    fn nameserver_config(ip: &str) -> NameServerConfig {
        let mut server = NameServerConfig::udp_and_tcp(IpAddr::from_str(ip).unwrap());
        server.trust_negative_responses = false;
        server
    }

    fn tests_dir() -> String {
        let server_path = env::var("TDNS_WORKSPACE_ROOT").unwrap_or_else(|_| "../..".to_owned());
        format!("{server_path}/crates/resolver/tests")
    }

    #[test]
    fn test_name_server() {
        let parsed = parse_resolv_conf("nameserver 127.0.0.1").expect("failed");
        let cfg = empty_config(nameserver_config("127.0.0.1"));
        assert_eq!(cfg.name_servers()[0].ip, parsed.0.name_servers()[0].ip);
        is_default_opts(parsed.1);
    }

    #[test]
    fn test_search() {
        let parsed = parse_resolv_conf("search localnet.\nnameserver 127.0.0.1").expect("failed");
        let mut cfg = empty_config(nameserver_config("127.0.0.1"));
        cfg.add_search(Name::from_str("localnet.").unwrap());
        assert_eq!(cfg.search(), parsed.0.search());
        is_default_opts(parsed.1);
    }

    #[test]
    fn test_skips_invalid_search() {
        let parsed =
            parse_resolv_conf("\n\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch -- lan\n")
                .expect("failed");
        let mut cfg = empty_config(nameserver_config("127.0.0.53"));

        {
            assert_eq!(cfg.name_servers()[0].ip, parsed.0.name_servers()[0].ip);
            is_default_opts(parsed.1);
        }

        // This is the important part, that the invalid `--` is skipped during parsing
        {
            cfg.add_search(Name::from_str("lan").unwrap());
            assert_eq!(cfg.search(), parsed.0.search());
        }
    }

    #[test]
    fn test_underscore_in_search() {
        let parsed =
            parse_resolv_conf("search Speedport_000\nnameserver 127.0.0.1").expect("failed");
        let mut cfg = empty_config(nameserver_config("127.0.0.1"));
        cfg.add_search(Name::from_str_relaxed("Speedport_000").unwrap());
        assert_eq!(cfg.search(), parsed.0.search());
        is_default_opts(parsed.1);
    }

    #[test]
    fn test_domain() {
        let parsed = parse_resolv_conf("domain example.com\nnameserver 127.0.0.1").expect("failed");
        let mut cfg = empty_config(nameserver_config("127.0.0.1"));
        cfg.set_domain(Name::from_str("example.com").unwrap());
        assert_eq!(cfg.name_servers()[0].ip, parsed.0.name_servers()[0].ip);
        assert_eq!(cfg.domain(), parsed.0.domain());
        is_default_opts(parsed.1);
    }

    #[test]
    fn test_skips_unknown_directive() {
        let parsed = parse_resolv_conf("nameserver 10.255.255.254 # keep\nlookup-policy foo\n")
            .expect("unknown directive should be skipped");
        assert_eq!(
            parsed.0.name_servers()[0].ip,
            IpAddr::from_str("10.255.255.254").unwrap()
        );
    }

    #[test]
    fn test_skips_unknown_option() {
        let parsed = parse_resolv_conf("nameserver 10.255.255.254\noptions edns0 unknown-opt\n")
            .expect("unknown option should be skipped");
        assert_eq!(
            parsed.0.name_servers()[0].ip,
            IpAddr::from_str("10.255.255.254").unwrap()
        );
        assert!(parsed.1.edns0);
    }

    #[test]
    fn test_skips_unknown_option_in_mixed_line() {
        let parsed = parse_resolv_conf(
            "nameserver 10.255.255.254\noptions ndots:1 bogus edns0 trust-ad # trailing comment\n",
        )
        .expect("unknown option in mixed line should be skipped");
        assert_eq!(parsed.1.ndots, 1);
        assert!(parsed.1.edns0);
    }

    #[test]
    fn test_unknown_directive_only_returns_no_nameservers() {
        let error = parse_resolv_conf("lookup-policy foo\n")
            .expect_err("config without nameservers should still fail");
        assert!(
            error.to_string().contains("no nameservers found in config"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_read_resolv_conf() {
        read_resolv_conf(format!("{}/resolv.conf-simple", tests_dir())).expect("simple failed");
        read_resolv_conf(format!("{}/resolv.conf-macos", tests_dir())).expect("macos failed");
        read_resolv_conf(format!("{}/resolv.conf-linux", tests_dir())).expect("linux failed");
    }

    /// Validate that all options set in `into_resolver_config()` are at default values
    fn is_default_opts(opts: ResolverOpts) {
        assert_eq!(opts.ndots, 1);
        assert_eq!(opts.timeout, Duration::from_secs(5));
        assert_eq!(opts.attempts, 2);
    }
}
