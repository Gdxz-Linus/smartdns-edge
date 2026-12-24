use glob::Pattern;

use super::*;

impl NomParser for Pattern {
    fn parse(input: &str) -> IResult<&str, Self> {
        let delimited_path = delimited(char('"'), is_not("\""), char('"'));
        let unix_path = recognize((
            opt(char('/')),
            separated_list1(char('/'), escaped(is_not("\n \t\\"), '\\', one_of(r#" \"#))),
            opt(char('/')),
        ));
        // 与 `path.rs` 的 windows_path 同口径：路径段不许含空白（避免行尾选项/注释被吞进路径）。
        let windows_path = recognize((
            opt(pair(alpha1, tag(":\\"))),
            separated_list1(char('\\'), is_not(" \t\\")),
            opt(char('\\')),
        ));
        map_res(
            alt((delimited_path, unix_path, windows_path)),
            FromStr::from_str,
        )
        .parse(input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse() {
        assert_eq!(Pattern::parse("a*"), Ok(("", "a*".parse().unwrap())));
        assert_eq!(Pattern::parse("/"), Ok(("", "/".parse().unwrap())));
        assert_eq!(
            Pattern::parse("a/b😁/c"),
            Ok(("", "a/b😁/c".parse().unwrap()))
        );
        assert_eq!(
            Pattern::parse("a/ b/c"),
            Ok((" b/c", "a/".parse().unwrap()))
        );
        assert_eq!(
            Pattern::parse("/a/b/c"),
            Ok(("", "/a/b/c".parse().unwrap()))
        );
        assert_eq!(
            Pattern::parse("/a/b/c/"),
            Ok(("", "/a/b/c/".parse().unwrap()))
        );
        assert_eq!(
            Pattern::parse("a/b/c*/"),
            Ok(("", "a/b/c*/".parse().unwrap()))
        );
        assert_eq!(
            Pattern::parse("**/*.rs"),
            Ok(("", "**/*.rs".parse().unwrap()))
        );
    }

    /// 编号 29：Windows 反斜杠路径必须在空白处结束，行尾注释/选项不能被吞进路径。
    #[test]
    fn test_windows_path_stops_at_whitespace() {
        assert_eq!(
            Pattern::parse(r#"C:\temp\hosts # c"#),
            Ok((" # c", r#"C:\temp\hosts"#.parse().unwrap()))
        );
        // 含空格的路径仍可用引号完整解析（由 `delimited_path` 优先处理）。
        assert_eq!(
            Pattern::parse(r#""C:\Program Files\h""#),
            Ok(("", r#"C:\Program Files\h"#.parse().unwrap()))
        );
        // 未加引号时在第一个空白处结束，剩余内容留给上层判定/告警（与 path.rs 一致）。
        assert_eq!(
            Pattern::parse(r"C:\Program Files\h"),
            Ok((r" Files\h", r"C:\Program".parse().unwrap()))
        );
    }
}
