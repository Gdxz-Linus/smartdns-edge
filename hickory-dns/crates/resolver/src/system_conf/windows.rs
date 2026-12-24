// Copyright 2015-2017 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! System configuration loading for windows

use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;

use ipconfig::computer::{get_domain, get_search_list};
use ipconfig::get_adapters;

use crate::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use crate::proto::ProtoError;
use crate::proto::rr::Name;

pub fn read_system_conf() -> Result<(ResolverConfig, ResolverOpts), ProtoError> {
    let adapters = get_adapters().map_err(|e| format!("ipconfig::get_adapters() failed: {e}"))?;

    let servers = adapters
        .iter()
        // Only take interfaces whose OperStatus is Up
        .filter(|adapter| adapter.oper_status() == ipconfig::OperStatus::IfOperStatusUp)
        .flat_map(|adapter| adapter.dns_servers());

    let mut name_servers = vec![];
    for &ip in servers {
        if let IpAddr::V6(ip) = ip {
            if FORBIDDEN_ADDRS.contains(&ip) {
                continue;
            }
        }

        name_servers.push(NameServerConfig::udp_and_tcp(ip));
    }

    let search_list = parse_search_list(
        &get_search_list().map_err(|e| format!("ipconfig::get_search_list() failed: {e}"))?,
    );

    let domain = get_domain().map_err(|e| format!("ipconfig::get_domain() failed: {e}"))?;
    let domain = parse_domain(domain.as_deref());

    Ok((
        ResolverConfig::from_parts(Some(domain), search_list, name_servers),
        ResolverOpts::default(),
    ))
}

// 编号 177：单个搜索后缀/主域无效时只跳过该项，不能让一项坏数据导致整份系统 DNS 配置读取失败。
fn parse_search_list(items: &[String]) -> Vec<Name> {
    items
        .iter()
        .filter_map(|item| match Name::from_str(item) {
            Ok(name) => Some(name),
            Err(err) => {
                tracing::warn!("skipping invalid Windows search suffix {item:?}: {err}");
                None
            }
        })
        .collect()
}

fn parse_domain(domain: Option<&str>) -> Name {
    match domain {
        Some(domain) => match Name::from_str(domain) {
            Ok(name) => name,
            Err(err) => {
                tracing::warn!("skipping invalid Windows domain {domain:?}: {err}");
                Name::root()
            }
        },
        None => Name::root(),
    }
}

// https://datatracker.ietf.org/doc/html/draft-ietf-ipv6-dns-discovery-07
// [RFC 3879](https://datatracker.ietf.org/doc/html/rfc3879)
const FORBIDDEN_ADDRS: [Ipv6Addr; 3] = [
    Ipv6Addr::new(0xfec0, 0, 0, 0xffff, 0, 0, 0, 1), // fec0:0:0:ffff::1
    Ipv6Addr::new(0xfec0, 0, 0, 0xffff, 0, 0, 0, 2), // fec0:0:0:ffff::2
    Ipv6Addr::new(0xfec0, 0, 0, 0xffff, 0, 0, 0, 3), // fec0:0:0:ffff::3
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_search_list_skips_invalid_item() {
        let items = vec![
            "corp.example".to_string(),
            "invalid suffix".to_string(),
            "dev.example.".to_string(),
        ];
        let parsed = parse_search_list(&items);
        assert_eq!(
            parsed,
            vec![
                Name::from_ascii("corp.example").unwrap(),
                Name::from_ascii("dev.example.").unwrap(),
            ]
        );
    }

    #[test]
    fn test_parse_domain_falls_back_to_root_on_invalid_item() {
        assert_eq!(
            parse_domain(Some("corp.example")),
            Name::from_ascii("corp.example").unwrap()
        );
        assert_eq!(parse_domain(Some("invalid domain")), Name::root());
        assert_eq!(parse_domain(None), Name::root());
    }
}
