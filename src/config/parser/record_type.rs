use super::*;

/// `force-qtype-SOA` 的解析结果。
///
/// 首位写 `-` 时 `clear` 为真，应用时先清空已配置的类型；`qtypes` 保存同一行后续的
/// 单个类型号与闭区间展开结果，因此 `- 65` 可以表达“先清空再设置 65”。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ForceQtypeSoaConfig {
    pub clear: bool,
    pub qtypes: Vec<RecordType>,
}

impl NomParser for RecordType {
    fn parse(input: &str) -> IResult<&str, Self> {
        map(u16, RecordType::from).parse(input)
    }
}

fn qtype_item(input: &str) -> IResult<&str, (u64, Option<u64>)> {
    alt((
        map(pair(u64, preceded(char('-'), u64)), |(start, end)| {
            (start, Some(end))
        }),
        map(u64, |start| (start, None)),
    ))
    .parse(input)
}

impl NomParser for ForceQtypeSoaConfig {
    fn parse(input: &str) -> IResult<&str, Self> {
        // 只有独立的 `-` 才是清空标记（后面必须是空白或行尾）；`-65` 不是合法类型号。
        let (after_marker, clear) =
            opt(value(true, terminated(char('-'), peek(alt((space1, eof)))))).parse(input)?;
        let clear = clear.unwrap_or(false);
        let (args, _) = space0.parse(after_marker)?;

        if args.is_empty() || args.starts_with('#') {
            if clear {
                // 保留空白与注释给外层 parse_line，沿用现有行尾注释处理方式。
                return Ok((
                    after_marker,
                    ForceQtypeSoaConfig {
                        clear: true,
                        qtypes: Vec::new(),
                    },
                ));
            }
            return Err(nom::Err::Error(nom::error::Error::new(
                input,
                nom::error::ErrorKind::Verify,
            )));
        }

        let separator = alt((
            value((), delimited(space0, char(','), space0)),
            value((), space1),
        ));
        let (rest, items) = separated_list1(separator, qtype_item).parse(args)?;

        let trailing = rest.trim_start();
        let trailing_is_comment =
            trailing.starts_with('#') && rest.chars().next().is_some_and(char::is_whitespace);
        if !trailing.is_empty() && !trailing_is_comment {
            return Err(nom::Err::Error(nom::error::Error::new(
                input,
                nom::error::ErrorKind::Verify,
            )));
        }

        let mut qtypes = Vec::new();
        for (start, end) in items {
            if let Some(end) = end {
                if start > end {
                    return Err(nom::Err::Error(nom::error::Error::new(
                        input,
                        nom::error::ErrorKind::Verify,
                    )));
                }
                let start = sanitize_qtype(start);
                let end = sanitize_qtype(end);
                qtypes.extend((start..=end).map(RecordType::from));
            } else {
                qtypes.push(RecordType::from(sanitize_qtype(start)));
            }
        }

        Ok((rest, ForceQtypeSoaConfig { clear, qtypes }))
    }
}

/// 单个类型号超出 `u16` 时夹到 DNS 类型号上限并告警，与 `sanitize_ttl` 的处理一致。
fn sanitize_qtype(value: u64) -> u16 {
    match u16::try_from(value) {
        Ok(value) => value,
        Err(_) => {
            crate::log::warn!(
                "the value {value} of force-qtype-SOA exceeds the maximum DNS record type {}; the maximum is applied",
                u16::MAX
            );
            u16::MAX
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_record_type_parse_numeric_code() {
        assert_eq!(RecordType::parse("65"), Ok(("", RecordType::HTTPS)));
        assert_eq!(RecordType::parse("28"), Ok(("", RecordType::AAAA)));
    }

    #[test]
    fn test_force_qtype_soa_parse_multiple_items() {
        let (rest, space) = ForceQtypeSoaConfig::parse("65 28").unwrap();
        assert_eq!(rest, "");
        assert!(!space.clear);
        assert_eq!(
            space.qtypes,
            vec![RecordType::from(65), RecordType::from(28)]
        );

        let (rest, comma) = ForceQtypeSoaConfig::parse("65, 28").unwrap();
        assert_eq!(rest, "");
        assert_eq!(
            comma.qtypes,
            vec![RecordType::from(65), RecordType::from(28)]
        );
    }

    #[test]
    fn test_force_qtype_soa_parse_range_and_clear() {
        let (rest, range) = ForceQtypeSoaConfig::parse("65-70").unwrap();
        assert_eq!(rest, "");
        assert_eq!(
            range.qtypes,
            (65u16..=70).map(RecordType::from).collect::<Vec<_>>()
        );

        let (rest, clear) = ForceQtypeSoaConfig::parse("-").unwrap();
        assert_eq!(rest, "");
        assert!(clear.clear);
        assert!(clear.qtypes.is_empty());

        let (rest, clear_then_add) = ForceQtypeSoaConfig::parse("- 65").unwrap();
        assert_eq!(rest, "");
        assert!(clear_then_add.clear);
        assert_eq!(clear_then_add.qtypes, vec![RecordType::from(65)]);
    }

    #[test]
    fn test_force_qtype_soa_parse_rejects_reversed_range_and_trailing_junk() {
        assert!(ForceQtypeSoaConfig::parse("70-65").is_err());
        assert!(ForceQtypeSoaConfig::parse("65 70-65").is_err());
        assert!(ForceQtypeSoaConfig::parse("65 abc").is_err());
    }

    #[test]
    fn test_force_qtype_soa_parse_clamps_out_of_range_type() {
        let (rest, cfg) = ForceQtypeSoaConfig::parse("70000").unwrap();
        assert_eq!(rest, "");
        assert_eq!(cfg.qtypes, vec![RecordType::from(u16::MAX)]);
    }

    #[test]
    fn test_force_qtype_soa_parse_keeps_trailing_comment() {
        let (rest, cfg) = ForceQtypeSoaConfig::parse("65 # comment").unwrap();
        assert_eq!(rest, " # comment");
        assert_eq!(cfg.qtypes, vec![RecordType::from(65)]);
    }
}
