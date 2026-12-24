use super::ip_rules::ip_alias_target;
use super::*;

impl NomParser for IpAlias {
    fn parse(input: &str) -> IResult<&str, Self> {
        map(
            separated_pair(IpOrSet::parse, space1, ip_alias_target),
            |(ip, to)| IpAlias { ip, to },
        )
        .parse(input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse() {
        assert_eq!(
            IpAlias::parse("0.1.2.3 4.5.6.7,::89AB:CDEF"),
            Ok((
                "",
                IpAlias {
                    ip: IpOrSet::Net("0.1.2.3/32".parse().unwrap()),
                    to: IpAliasTarget::List(
                        ["4.5.6.7", "::89AB:CDEF"]
                            .map(|x| x.parse().unwrap())
                            .into()
                    ),
                }
            ))
        );

        assert_eq!(
            IpAlias::parse("ip-set:name  ::  ,  1.2.3.4"),
            Ok((
                "",
                IpAlias {
                    ip: IpOrSet::Set("name".to_string()),
                    to: IpAliasTarget::List(["::", "1.2.3.4"].map(|x| x.parse().unwrap()).into()),
                }
            ))
        );
    }

    #[test]
    fn test_parse_ip_set_target() {
        assert_eq!(
            IpAlias::parse("ip-set:src ip-set:dst"),
            Ok((
                "",
                IpAlias {
                    ip: IpOrSet::Set("src".to_string()),
                    to: IpAliasTarget::Set("dst".to_string()),
                }
            ))
        );

        assert_eq!(
            parse_config("ip-alias 1.2.3.4 ip-set:alias-targets").unwrap(),
            (
                "",
                Some(ConfigItem::IpAlias(IpAlias {
                    ip: IpOrSet::Net("1.2.3.4/32".parse().unwrap()),
                    to: IpAliasTarget::Set("alias-targets".to_string()),
                }))
            )
        );
    }
}
