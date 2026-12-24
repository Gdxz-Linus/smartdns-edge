use clap::Parser;
use clap::Subcommand;
use clap_verbosity_flag::{InfoLevel, Verbosity};
use std::ffi::OsString;
use std::str::FromStr;

use crate::log;
#[cfg(feature = "resolve-cli")]
use crate::resolver::ResolveCommand;

type LogLevelDefault = InfoLevel;

/// SmartDNS.
///
#[derive(Parser, Debug)]
// 🌟 终极视觉净化：加上 disable_help_subcommand = true。
// 直接砍掉 clap 自动生成的冗余 help 命令，彻底抹除 subcommands 的刺眼文案！
// 用户只需使用底部的 -h 或 --help 即可，让核心命令列表保持极致纯净！
#[command(author, version=build_version(), about, long_about = None, disable_help_subcommand = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,

    #[command(flatten)]
    verbose: Verbosity<LogLevelDefault>,

    /// 编号 11：用 C 版兼容写法（不带 `-f`）启动时记下「未指定前台」，等日志系统装好后由
    /// `Cli::run` 补打告警。原来在 `CompatibleCli::from` 里直接 `warn!`，那时 tracing 还没初始化，
    /// 告警被丢弃。
    #[arg(skip)]
    pub compat_no_foreground: bool,
}

/// 编号 14：判断 argv 是否是一条 `resolve` 调用（允许全局选项写在 `resolve` 之前）。
/// 返回 `Some(去掉全局选项后的 argv)` 表示应走 resolve 路径。
#[cfg(feature = "resolve-cli")]
fn split_resolve_args(args: &[String]) -> Option<Vec<String>> {
    // 需要跳过的「带值全局选项」与「无值全局选项」。
    // 兼容模式 `CompatibleCli` 认的是 -c/--conf、-p/--pid、-f/--foreground、
    // -x/--verbose、-S；主 `Cli` 的全局参数是 Verbosity（-v/-q，无值），
    // `run` 子命令还有 -d/--directory。这里按并集跳过。
    const VALUE_OPTS: &[&str] = &["-c", "--conf", "-p", "--pid", "-d", "--directory"];
    const FLAG_OPTS: &[&str] = &["-f", "--foreground", "-v", "-q", "-x", "--verbose", "-S"];

    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        // 带值选项：分离形式（-c x）或 `=` 形式（--conf=x）
        if VALUE_OPTS.contains(&arg.as_str()) {
            i += 2; // 跳过选项与其值
            continue;
        }
        if VALUE_OPTS.iter().any(|opt| {
            arg.strip_prefix(*opt)
                .is_some_and(|rest| rest.starts_with('='))
        }) {
            i += 1;
            continue;
        }
        if FLAG_OPTS.contains(&arg.as_str()) {
            i += 1;
            continue;
        }

        // 第一个非选项参数
        if arg == "resolve" {
            // 保留程序名 + resolve 及其后的全部参数：
            // `ResolveCommand::try_parse_from` 会 skip(1) 并跳过 "resolve" 字面量。
            let mut out = Vec::with_capacity(args.len() - i + 1);
            out.push(args[0].clone());
            out.extend_from_slice(&args[i..]);
            return Some(out);
        }
        return None;
    }
    None
}

impl Cli {
    pub fn parse() -> Self {
        #[cfg(feature = "resolve-cli")]
        if ResolveCommand::is_resolve_cli() {
            return ResolveCommand::parse().into();
        }

        #[cfg(feature = "resolve-cli")]
        {
            // 🌟 核心修复 3：强行拦截 smartdns resolve 命令，让它走原作者写的“高级解析器”，
            // 否则 clap 遇到 @8.8.8.8 这种 dig 语法会直接报错崩溃！
            // 编号 14：全局选项可以写在 `resolve` 之前（如 `smartdns -c x.conf resolve ...`），
            // 由 `split_resolve_args` 先剥掉全局选项再识别。
            let args: Vec<String> = std::env::args().collect();
            if !args.iter().any(|arg| arg == "--help" || arg == "-h")
                && let Some(resolve_args) = split_resolve_args(&args)
                && let Ok(resolve_command) = ResolveCommand::try_parse_from(resolve_args)
            {
                return resolve_command.into();
            }
        }

        match Self::try_parse() {
            Ok(cli) => cli,
            Err(e) => {
                // 🌟 核心修复 1：如果是请求帮助 (help) 或版本号 (--version)，立刻打印并退出！
                // 绝不允许这些系统指令流向下方“贪婪”的兼容域名解析器。
                if matches!(
                    e.kind(),
                    clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
                ) {
                    e.exit();
                }

                if let Ok(cli) = CompatibleCli::try_parse() {
                    return cli.into();
                }
                // Since this is more of a development-time error, we aren't doing as fancy of a quit
                // as `get_matches`
                e.exit()
            }
        }
    }

    /// Parse from iterator, exit on error
    pub fn parse_from<I, T>(itr: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let itr = itr.into_iter().collect::<Vec<_>>();
        match Self::try_parse_from(itr.clone()) {
            Ok(cli) => cli,
            Err(e) => {
                // 🌟 核心修复 2：同理，拦截测试/特定入口传来的 Help 信号
                if matches!(
                    e.kind(),
                    clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
                ) {
                    e.exit();
                }

                if let Ok(cli) = CompatibleCli::try_parse_from(itr) {
                    return cli.into();
                }

                e.exit()
            }
        }
    }

    pub fn log_level(&self) -> Option<log::Level> {
        self.verbose
            .log_level()
            .map(|s| s.to_string())
            .and_then(|s| log::Level::from_str(&s).ok())
    }

    /// 命令行是否显式给过 `-v` 或 `-q`。
    ///
    /// 未给参数时 `Verbosity::log_level()` 仍返回默认 `INFO`，因此不能在 `main.rs`
    /// 里用 `log_level()` 是否为空来判断命令行有没有覆盖配置。
    pub fn is_log_level_present(&self) -> bool {
        self.verbose.is_present()
    }
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Run the SmartDNS server.
    Run {
        /// Configuration file
        #[arg(short = 'c', long)]
        conf: Option<std::path::PathBuf>,

        /// Base directory for configuration and managed files
        #[arg(short = 'd', long, value_name = "DIR")]
        directory: Option<std::path::PathBuf>,

        /// Pid file
        #[arg(short = 'p', long)]
        pid: Option<std::path::PathBuf>,
    },

    /// Manage the SmartDNS service (install, uninstall, start, stop, restart).
    Service {
        #[command(subcommand)]
        command: ServiceCommands,
    },

    /// Perform DNS resolution.
    #[cfg(feature = "resolve-cli")]
    Resolve(ResolveCommand),

    /// Create a symbolic link to the SmartDNS binary (drop-in replacement for `dig`, `nslookup`, `resolve` etc.)
    #[cfg(feature = "resolve-cli")]
    Symlink {
        /// The target name or path for the symlink (e.g. dig.exe, nslookup.exe)
        #[arg(value_name = "TARGET_NAME")]
        link: std::path::PathBuf,
    },

    /// Test configuration and exit
    Test {
        /// Config file
        #[arg(short = 'c', long)]
        conf: Option<std::path::PathBuf>,

        /// Base directory for configuration and managed files
        #[arg(short = 'd', long, value_name = "DIR")]
        directory: Option<std::path::PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
pub enum ServiceCommands {
    /// Install the SmartDNS as service.
    Install,

    /// Uninstall the SmartDNS service.
    Uninstall {
        /// Purge both the binary and config files.
        #[arg(short = 'p', long)]
        purge: bool,
    },

    /// Start the SmartDNS service.
    Start,

    /// Stop the SmartDNS service.
    Stop,

    /// Restart the SmartDNS service.
    Restart,

    /// Print the service status of SmartDNS
    Status,
}

/// Cli Compatible with [](https://github.com/pymumu/smartdns)
#[derive(Parser, Debug)]
struct CompatibleCli {
    /// Config file
    #[arg(short = 'c', long)]
    conf: Option<std::path::PathBuf>,

    /// Pid file
    #[arg(short = 'p', long)]
    pid: Option<std::path::PathBuf>,

    /// Run foreground.
    #[arg(short = 'f', long)]
    foreground: bool,

    /// Verbose screen.
    #[arg(short = 'x', long)]
    verbose: bool,

    /// ignore segment fault signal
    #[arg(short = 'S')]
    segment_fault_signal: bool,
}

impl From<CompatibleCli> for Cli {
    fn from(
        CompatibleCli {
            conf,
            pid,
            verbose,
            foreground,
            segment_fault_signal: _,
        }: CompatibleCli,
    ) -> Self {
        let verbose0 = if verbose {
            Verbosity::new(10, 0)
        } else {
            Default::default()
        };
        Self {
            command: Commands::Run {
                conf,
                pid,
                directory: None,
            },
            verbose: verbose0,
            compat_no_foreground: !foreground,
        }
    }
}

#[cfg(feature = "resolve-cli")]
impl From<ResolveCommand> for Cli {
    fn from(value: ResolveCommand) -> Self {
        Self {
            command: Commands::Resolve(value),
            verbose: Default::default(),
            compat_no_foreground: false,
        }
    }
}

fn build_version() -> &'static str {
    static VERSION: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            "{} 🕙 {}",
            env!("CARGO_PKG_VERSION"),
            crate::BUILD_DATE.with_timezone(&chrono::Local)
        )
    });
    &VERSION
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn test_cli_args_parse_run() {
        let cli = Cli::parse_from(["smartdns", "run", "-c", "/etc/smartdns.conf"]);
        assert!(matches!(
            cli.command,
            Commands::Run {
                conf: Some(_),
                pid: None,
                directory: None
            }
        ));

        let cli = Cli::parse_from(["smartdns", "run", "--conf", "/etc/smartdns.conf"]);
        assert!(matches!(
            cli.command,
            Commands::Run {
                conf: Some(_),
                pid: None,
                directory: None
            }
        ));
    }

    #[test]
    fn test_cli_args_parse_run_verbose() {
        let cli = Cli::parse_from(["smartdns", "run", "-c", "/etc/smartdns.conf"]);
        assert_eq!(cli.log_level(), Some(log::Level::INFO));

        let cli = Cli::parse_from(["smartdns", "run", "-c", "/etc/smartdns.conf", "-q"]);
        assert_eq!(cli.log_level(), Some(log::Level::WARN));

        let cli = Cli::parse_from(["smartdns", "run", "-c", "/etc/smartdns.conf", "-v"]);
        assert_eq!(cli.log_level(), Some(log::Level::DEBUG));

        let cli = Cli::parse_from(["smartdns", "run", "-c", "/etc/smartdns.conf", "-qqqqq"]);
        assert_eq!(cli.log_level(), None);
    }

    #[test]
    fn test_cli_verbosity_is_present_only_when_flag_given() {
        let cli = Cli::parse_from(["smartdns", "run", "-c", "/etc/smartdns.conf"]);
        assert!(
            !cli.is_log_level_present(),
            "未给 -v/-q 时不得覆盖配置的 log-level"
        );

        let cli = Cli::parse_from(["smartdns", "run", "-c", "/etc/smartdns.conf", "-v"]);
        assert!(cli.is_log_level_present(), "-v 必须视为显式覆盖");

        let cli = Cli::parse_from(["smartdns", "run", "-c", "/etc/smartdns.conf", "-q"]);
        assert!(cli.is_log_level_present(), "-q 必须视为显式覆盖");
    }

    #[test]
    fn test_cli_args_parse_run_debug_on() {
        let cli = Cli::parse_from(["smartdns", "run", "-c", "/etc/smartdns.conf", "-v"]);
        assert!(matches!(
            cli.command,
            Commands::Run {
                conf: Some(_),
                pid: None,
                directory: None
            }
        ));

        assert_eq!(cli.log_level(), Some(log::Level::DEBUG));
    }

    #[test]
    fn test_cli_args_parse_install() {
        let cli = Cli::parse_from(["smartdns", "service", "install"]);
        assert!(matches!(
            cli.command,
            Commands::Service {
                command: ServiceCommands::Install
            }
        ));
    }

    #[test]
    fn test_cli_args_parse_uninstall() {
        let cli = Cli::parse_from(["smartdns", "service", "uninstall"]);
        assert!(matches!(
            cli.command,
            Commands::Service {
                command: ServiceCommands::Uninstall { purge: false }
            }
        ));
    }

    #[test]
    fn test_cli_args_parse_compatible_run() {
        let cli = Cli::parse_from(["smartdns", "-c", "/etc/smartdns.conf"]);
        assert!(matches!(
            cli.command,
            Commands::Run {
                conf: Some(_),
                pid: None,
                directory: None
            }
        ));

        let cli = Cli::parse_from(["smartdns", "--conf", "/etc/smartdns.conf"]);
        assert!(matches!(
            cli.command,
            Commands::Run {
                conf: Some(_),
                pid: None,
                directory: None
            }
        ));
    }

    #[test]
    fn test_cli_args_parse_compatible_run_2() {
        let cli = Cli::parse_from(["smartdns", "-c", "/etc/smartdns.conf", "-x"]);
        assert!(matches!(
            cli.command,
            Commands::Run {
                conf: Some(_),
                pid: None,
                directory: None
            }
        ));

        assert_eq!(cli.log_level(), Some(log::Level::TRACE));

        let cli = Cli::parse_from(["smartdns", "--conf", "/etc/smartdns.conf"]);
        assert!(matches!(
            cli.command,
            Commands::Run {
                conf: Some(_),
                pid: None,
                directory: None
            }
        ));
    }

    #[test]
    fn test_cli_args_parse_compatible_run_3() {
        let cli = Cli::parse_from(["smartdns", "-f", "-c", "/etc/smartdns.conf"]);
        assert!(matches!(
            cli.command,
            Commands::Run {
                conf: Some(_),
                pid: None,
                directory: None
            }
        ));

        assert_eq!(cli.log_level(), Some(log::Level::INFO));
    }

    #[test]
    fn test_cli_args_parse_compatible_run_4() {
        let cli = Cli::parse_from(["smartdns", "-f", "-c", "/etc/smartdns.conf", "-S"]);
        assert!(matches!(
            cli.command,
            Commands::Run {
                conf: Some(_),
                pid: None,
                directory: None
            }
        ));

        assert_eq!(cli.log_level(), Some(log::Level::INFO));
    }

    /// 编号 11：兼容写法没带 `-f` 时只记标记，等日志系统装好后再告警；带 `-f` 不告警。
    #[test]
    fn compatible_cli_without_foreground_sets_the_warning_flag() {
        let cli = CompatibleCli::try_parse_from(["smartdns", "-c", "x.conf"]).unwrap();
        let cli: Cli = cli.into();
        assert!(cli.compat_no_foreground);

        let cli = CompatibleCli::try_parse_from(["smartdns", "-f", "-c", "x.conf"]).unwrap();
        let cli: Cli = cli.into();
        assert!(!cli.compat_no_foreground);

        // 现代 `smartdns run` 不走兼容模式，不应打这条告警。
        let cli = Cli::parse_from(["smartdns", "run", "-c", "x.conf"]);
        assert!(!cli.compat_no_foreground);
    }

    /// 编号 14：全局选项写在 `resolve` 前也必须识别为 resolve，且不能误判参数值。
    #[cfg(feature = "resolve-cli")]
    #[test]
    fn resolve_is_detected_even_when_global_options_come_first() {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();

        assert_eq!(
            split_resolve_args(&v(&["smartdns", "resolve", "a.test"])),
            Some(v(&["smartdns", "resolve", "a.test"]))
        );
        assert_eq!(
            split_resolve_args(&v(&[
                "smartdns", "-c", "x.conf", "resolve", "@8.8.8.8", "a.test"
            ])),
            Some(v(&["smartdns", "resolve", "@8.8.8.8", "a.test"]))
        );
        assert_eq!(
            split_resolve_args(&v(&["smartdns", "--conf=x.conf", "resolve", "a.test"])),
            Some(v(&["smartdns", "resolve", "a.test"]))
        );
        assert_eq!(
            split_resolve_args(&v(&[
                "smartdns",
                "--foreground",
                "-f",
                "-x",
                "--verbose",
                "-S",
                "-v",
                "-q",
                "resolve",
                "a.test"
            ])),
            Some(v(&["smartdns", "resolve", "a.test"]))
        );
        assert_eq!(
            split_resolve_args(&v(&[
                "smartdns",
                "-p",
                "smartdns.pid",
                "-d",
                "etc",
                "resolve",
                "a.test"
            ])),
            Some(v(&["smartdns", "resolve", "a.test"]))
        );
        assert_eq!(
            split_resolve_args(&v(&[
                "smartdns",
                "--pid=smartdns.pid",
                "--directory=etc",
                "resolve",
                "a.test"
            ])),
            Some(v(&["smartdns", "resolve", "a.test"]))
        );

        // 带值选项的值恰好叫 resolve（含 `=` 形式）时不能被误判。
        assert!(split_resolve_args(&v(&["smartdns", "-c", "resolve", "run"])).is_none());
        assert!(split_resolve_args(&v(&["smartdns", "--conf=resolve", "run"])).is_none());
        assert!(split_resolve_args(&v(&["smartdns", "-p", "resolve", "run"])).is_none());
        assert!(split_resolve_args(&v(&["smartdns", "-d", "resolve", "run"])).is_none());

        // 其它子命令不受影响。
        assert!(split_resolve_args(&v(&["smartdns", "test", "resolve"])).is_none());
        assert!(split_resolve_args(&v(&["smartdns", "run", "-c", "x.conf"])).is_none());

        // 交给 ResolveCommand 后确实能按 dig 语法解析（程序名 + resolve + 后续参数）。
        let out = split_resolve_args(&v(&[
            "smartdns",
            "-c",
            "x.conf",
            "resolve",
            "@8.8.8.8",
            "example.com",
            "a",
        ]))
        .expect("resolve must be detected");
        let cmd = ResolveCommand::try_parse_from(out).expect("resolve args must parse");
        assert_eq!(cmd.global_server(), Some("8.8.8.8"));
        assert_eq!(cmd.domains().len(), 1);
    }
}
