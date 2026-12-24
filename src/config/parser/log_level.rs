use super::*;

impl NomParser for LevelFilter {
    fn parse(input: &str) -> IResult<&str, Self> {
        let off = value(LevelFilter::OFF, tag_no_case("off"));
        let trace = value(LevelFilter::TRACE, tag_no_case("trace"));
        let debug = value(LevelFilter::DEBUG, tag_no_case("debug"));
        let info = value(
            LevelFilter::INFO,
            alt((tag_no_case("info"), tag_no_case("notice"))),
        );
        let warn = value(LevelFilter::WARN, tag_no_case("warn"));
        let error = value(
            LevelFilter::ERROR,
            alt((tag_no_case("error"), tag_no_case("fatal"))),
        );
        alt((off, trace, debug, info, warn, error)).parse(input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse() {
        assert_eq!(LevelFilter::parse("off"), Ok(("", LevelFilter::OFF)));
        assert_eq!(LevelFilter::parse("OFF"), Ok(("", LevelFilter::OFF)));
        assert_eq!(LevelFilter::parse("trace"), Ok(("", LevelFilter::TRACE)));
        assert_eq!(LevelFilter::parse("Debug"), Ok(("", LevelFilter::DEBUG)));
        assert_eq!(LevelFilter::parse("info"), Ok(("", LevelFilter::INFO)));
        assert_eq!(LevelFilter::parse("notice"), Ok(("", LevelFilter::INFO)));
        assert_eq!(LevelFilter::parse("warn"), Ok(("", LevelFilter::WARN)));
        assert_eq!(LevelFilter::parse("error"), Ok(("", LevelFilter::ERROR)));
        assert_eq!(LevelFilter::parse("Fatal"), Ok(("", LevelFilter::ERROR)));
    }

    #[test]
    fn test_parse_log_level_off_config() {
        assert_eq!(
            parse_config("log-level off").unwrap(),
            ("", Some(ConfigItem::LogLevel(LevelFilter::OFF)))
        );
    }
}
