use super::*;
use crate::libdns::proto::rr::rdata::svcb::{
    Alpn, EchConfigList, IpHint, SVCB, SvcParamKey, SvcParamValue,
};
use crate::libdns::proto::rr::rdata::{A, AAAA};

impl NomParser for SVCB {
    fn parse(input: &str) -> IResult<&str, Self> {
        let param_key = |name: &'static str| {
            terminated(tag_no_case(name), delimited(space0, char('='), space0))
        };

        let mut target_name = Name::root();
        let mut svc_priority = 0;

        let alpn = map(
            preceded(
                param_key("alpn"),
                delimited(
                    char('"'),
                    separated_list1(
                        char(','),
                        delimited(
                            space0,
                            take_while1(|c: char| c != ',' && c != '"' && !c.is_whitespace()),
                            space0,
                        ),
                    ),
                    char('"'),
                ),
            ),
            |alpn| {
                (
                    SvcParamKey::Alpn,
                    SvcParamValue::Alpn(Alpn(
                        alpn.into_iter().map(|s: &str| s.to_string()).collect(),
                    )),
                )
            },
        );

        let port = map(preceded(param_key("port"), u16), |port| {
            (SvcParamKey::Port, SvcParamValue::Port(port))
        });

        let ipv4hint = map(
            preceded(
                param_key("ipv4hint"),
                alt((
                    delimited(
                        char('"'),
                        separated_list1(
                            char(','),
                            delimited(space0, map(nom_recipes::ipv4, A::from), space0),
                        ),
                        char('"'),
                    ),
                    separated_list1(
                        char(','),
                        delimited(space0, map(nom_recipes::ipv4, A::from), space0),
                    ),
                )),
            ),
            |ip_addrs| {
                (
                    SvcParamKey::Ipv4Hint,
                    SvcParamValue::Ipv4Hint(IpHint(ip_addrs)),
                )
            },
        );
        let ipv6hint = map(
            preceded(
                param_key("ipv6hint"),
                alt((
                    delimited(
                        char('"'),
                        separated_list1(
                            char(','),
                            delimited(space0, map(nom_recipes::ipv6, AAAA::from), space0),
                        ),
                        char('"'),
                    ),
                    separated_list1(
                        char(','),
                        delimited(space0, map(nom_recipes::ipv6, AAAA::from), space0),
                    ),
                )),
            ),
            |ip_addrs| {
                (
                    SvcParamKey::Ipv6Hint,
                    SvcParamValue::Ipv6Hint(IpHint(ip_addrs)),
                )
            },
        );
        // RFC 9460 的 `ech` 配置值是标准 Base64 文本，写入记录前要解码成二进制。
        // 只在 `param_key("ech")` 命中后 `cut`：解码失败直接返回解析错误，
        // 不让下方零宽 `space0` 分支把它吞成一条不完整的 HTTPS 记录。
        let ech = map(
            preceded(
                param_key("ech"),
                cut(delimited(
                    char('"'),
                    map_res(is_not("\""), base64::decode),
                    char('"'),
                )),
            ),
            |ech| {
                (
                    SvcParamKey::EchConfigList,
                    SvcParamValue::EchConfigList(EchConfigList(ech)),
                )
            },
        );

        let mut svc_params = vec![];

        let (input, _) = separated_list0(
            char(','),
            delimited(
                space0,
                alt((
                    map(alt((alpn, port, ipv4hint, ipv6hint, ech)), |v| {
                        svc_params.push(v);
                    }),
                    map(preceded(param_key("target"), NomParser::parse), |v| {
                        target_name = v;
                    }),
                    map(preceded(param_key("priority"), u16), |v| {
                        svc_priority = v;
                    }),
                    map(space0, |_| {}),
                )),
                space0,
            ),
        )
        .parse(input)?;

        Ok((input, SVCB::new(svc_priority, target_name, svc_params)))
    }
}

impl NomParser for HTTPS {
    fn parse(input: &str) -> IResult<&str, Self> {
        map(SVCB::parse, HTTPS).parse(input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_svcb_rejects_invalid_ech_base64() {
        assert!(
            SVCB::parse(r#"ech="aaa""#).is_err(),
            "ech 不是合法 Base64 时必须返回解析错误，不能把原文当成二进制"
        );

        // 经由 https-record 入口解析时，非法 Base64 要拒绝整行，而不是留下一条空记录。
        assert!(
            parse_config(r#"https-record /example.com/ ech="aaa""#).is_err(),
            "非法 ech 必须让整条 https-record 配置解析失败"
        );
    }

    #[test]
    fn test_parse_svcb() {
        assert_eq!(
            SVCB::parse(r#"ech="AQID""#),
            Ok((
                "",
                SVCB::new(
                    0,
                    ".".parse().unwrap(),
                    vec![(
                        SvcParamKey::EchConfigList,
                        SvcParamValue::EchConfigList(EchConfigList(vec![1, 2, 3]))
                    ),]
                )
            ))
        );

        assert_eq!(
            SVCB::parse(r#"ipv4hint=127.0.0.1"#),
            Ok((
                "",
                SVCB::new(
                    0,
                    ".".parse().unwrap(),
                    vec![(
                        SvcParamKey::Ipv4Hint,
                        SvcParamValue::Ipv4Hint(IpHint(vec!["127.0.0.1".parse().unwrap()]))
                    ),]
                )
            ))
        );

        assert_eq!(
            SVCB::parse(r#"ipv4hint=127.0.0.1,192.168.1.1"#),
            Ok((
                "",
                SVCB::new(
                    0,
                    ".".parse().unwrap(),
                    vec![(
                        SvcParamKey::Ipv4Hint,
                        SvcParamValue::Ipv4Hint(IpHint(vec![
                            "127.0.0.1".parse().unwrap(),
                            "192.168.1.1".parse().unwrap()
                        ]))
                    ),]
                )
            ))
        );

        assert_eq!(
            SVCB::parse(r#"ipv4hint=127.0.0.1, 192.168.1.1"#),
            Ok((
                "",
                SVCB::new(
                    0,
                    ".".parse().unwrap(),
                    vec![(
                        SvcParamKey::Ipv4Hint,
                        SvcParamValue::Ipv4Hint(IpHint(vec![
                            "127.0.0.1".parse().unwrap(),
                            "192.168.1.1".parse().unwrap()
                        ]))
                    ),]
                )
            ))
        );

        assert_eq!(
            SVCB::parse(r#"ipv4hint=" 127.0.0.1, 192.168.1.1""#),
            Ok((
                "",
                SVCB::new(
                    0,
                    ".".parse().unwrap(),
                    vec![(
                        SvcParamKey::Ipv4Hint,
                        SvcParamValue::Ipv4Hint(IpHint(vec![
                            "127.0.0.1".parse().unwrap(),
                            "192.168.1.1".parse().unwrap()
                        ]))
                    ),]
                )
            ))
        );

        assert_eq!(
            SVCB::parse(r#"ipv4hint=127.0.0.1,,ipv6hint=::1"#),
            Ok((
                "",
                SVCB::new(
                    0,
                    ".".parse().unwrap(),
                    vec![
                        (
                            SvcParamKey::Ipv4Hint,
                            SvcParamValue::Ipv4Hint(IpHint(vec!["127.0.0.1".parse().unwrap()]))
                        ),
                        (
                            SvcParamKey::Ipv6Hint,
                            SvcParamValue::Ipv6Hint(IpHint(vec!["::1".parse().unwrap()]))
                        )
                    ]
                )
            ))
        );

        assert_eq!(
            SVCB::parse(r#"ipv4hint=127.0.0.1, ,ipv6hint=::1"#),
            Ok((
                "",
                SVCB::new(
                    0,
                    ".".parse().unwrap(),
                    vec![
                        (
                            SvcParamKey::Ipv4Hint,
                            SvcParamValue::Ipv4Hint(IpHint(vec!["127.0.0.1".parse().unwrap()]))
                        ),
                        (
                            SvcParamKey::Ipv6Hint,
                            SvcParamValue::Ipv6Hint(IpHint(vec!["::1".parse().unwrap()]))
                        )
                    ]
                )
            ))
        );

        assert_eq!(
            SVCB::parse(r#"ipv4hint=127.0.0.1,ipv6hint="::1""#),
            Ok((
                "",
                SVCB::new(
                    0,
                    ".".parse().unwrap(),
                    vec![
                        (
                            SvcParamKey::Ipv4Hint,
                            SvcParamValue::Ipv4Hint(IpHint(vec!["127.0.0.1".parse().unwrap()]))
                        ),
                        (
                            SvcParamKey::Ipv6Hint,
                            SvcParamValue::Ipv6Hint(IpHint(vec!["::1".parse().unwrap()]))
                        )
                    ]
                )
            ))
        );

        assert_eq!(
            SVCB::parse(r#"ipv4hint=127.0.0.1,ipv6hint="::1, 2001:db8::1""#),
            Ok((
                "",
                SVCB::new(
                    0,
                    ".".parse().unwrap(),
                    vec![
                        (
                            SvcParamKey::Ipv4Hint,
                            SvcParamValue::Ipv4Hint(IpHint(vec!["127.0.0.1".parse().unwrap()]))
                        ),
                        (
                            SvcParamKey::Ipv6Hint,
                            SvcParamValue::Ipv6Hint(IpHint(vec![
                                "::1".parse().unwrap(),
                                "2001:db8::1".parse().unwrap()
                            ]))
                        )
                    ]
                )
            ))
        );

        assert_eq!(
            SVCB::parse(r#"alpn="h2,http/1.1""#),
            Ok((
                "",
                SVCB::new(
                    0,
                    ".".parse().unwrap(),
                    vec![(
                        SvcParamKey::Alpn,
                        SvcParamValue::Alpn(Alpn(vec!["h2".to_string(), "http/1.1".to_string()]))
                    ),]
                )
            ))
        );

        assert_eq!(
            SVCB::parse(r#"alpn="h2,http/1.1"  , priority=3"#),
            Ok((
                "",
                SVCB::new(
                    3,
                    ".".parse().unwrap(),
                    vec![(
                        SvcParamKey::Alpn,
                        SvcParamValue::Alpn(Alpn(vec!["h2".to_string(), "http/1.1".to_string()]))
                    ),]
                )
            ))
        );
    }
}
