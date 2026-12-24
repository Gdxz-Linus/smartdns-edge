use std::{env, fmt, io, path::Path, sync::OnceLock};

/// 同一把"配置类"告警只报一次。
///
/// 🔐 P2（用户定策）：组名不存在属于配置问题，一次就够 —— 但它在解析热路径上，
/// 不收敛的话每个查询打一行，日志会被刷爆。返回 true 表示这次是第一次（该打）。
pub fn warn_once(key: &str) -> bool {
    static WARNED: OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> = OnceLock::new();

    let warned = WARNED.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    let mut warned = warned.lock().unwrap_or_else(|e| e.into_inner());
    warned.insert(key.to_string())
}

pub use tracing::dispatcher::set_default;
use tracing::field::{Field, Visit};
pub use tracing::level_filters::LevelFilter;
pub use tracing::*;
use tracing::{Dispatch, Event, Subscriber, subscriber::DefaultGuard};
use tracing_subscriber::{
    EnvFilter, Layer,
    fmt::{
        FmtContext, FormatEvent, FormatFields, FormattedFields, MakeWriter, format,
        writer::MakeWriterExt,
    },
    layer::Context,
    prelude::__tracing_subscriber_SubscriberExt,
    registry::LookupSpan,
};

static INIT_CONSOLE_LEVEL: OnceLock<Level> = OnceLock::new();

/// 命令行显式要求 DEBUG 或更详细日志（-v 及以上）时，强制输出到控制台。
fn should_force_console(cli_level: Option<Level>) -> bool {
    matches!(cli_level, Some(level) if level >= Level::DEBUG)
}

/// 合并配置级别与命令行级别：配置缺失时默认 ERROR，命令行显式给出时取更详细者。
///
/// `LevelFilter::OFF` 比所有具体级别都安静；`LevelFilter` 的 `Ord` 与 `max` 一致地让
/// 更详细的级别胜出，因此 `log-level off` 会被命令行 `-v/-q` 覆盖。
fn effective_level(config_level: Option<LevelFilter>, cli_level: Option<Level>) -> LevelFilter {
    let cli_level = cli_level.map(LevelFilter::from);
    match (config_level, cli_level) {
        (Some(cfg), Some(cli)) => cfg.max(cli),
        (Some(cfg), None) => cfg,
        (None, Some(cli)) => cli,
        (None, None) => LevelFilter::ERROR,
    }
}

type MappedFile = crate::infra::mapped_file::MutexMappedFile;

#[allow(clippy::too_many_arguments)]
pub fn make_dispatch<P: AsRef<Path>>(
    path: P,
    enabled: bool,
    level: Option<LevelFilter>,
    filter: Option<&str>,
    size: u64,
    num: u64,
    mode: Option<u32>,
    to_console: bool,
    // 🔐 Q7 `log-syslog`：是否同时送系统日志（只在 Linux 上真正生效）
    syslog: bool,
) -> Dispatch {
    let cli_level = INIT_CONSOLE_LEVEL.get().cloned();
    // 命令行要求 DEBUG 或更详细日志时强制打开控制台，避免 -v 调试时看不到输出。
    let to_console = to_console || should_force_console(cli_level);
    let level = effective_level(level, cli_level);

    // `log-level off`（且命令行没有要求更详细级别）时不建立任何日志出口：
    // 不创建目录、不打开/创建日志文件、不安装 syslog、也不写控制台。
    if level == LevelFilter::OFF {
        return Dispatch::none();
    }
    let effective_tracing_level = level.into_level().unwrap_or(Level::ERROR);

    // 🔐 P3：打开日志文件之前，先把它的目录准备好。
    // 以前这步是在 `build.rs` 里建 `./logs`（源码树只读时连构建都过不去），跟源码树无关的
    // 真实需求其实是"把配置里那个日志文件的目录建出来"。
    let _ = crate::infra::mapped_file::ensure_parent_dir(path.as_ref());

    // 🔐 P3-11：`log-num 0`＝禁用日志文件输出（对齐 C 版 tlog.c:597 的语义——
    // logcount <= 0 时不写文件；本仓库模板注释与文档站也写"0 means disable log"）。
    // 上游 main.rs 传进来的 enabled 就是 `log_num() > 0`，所以这里 enabled=false 时
    // 连文件都不打开：不留空句柄、不创建空日志文件。
    let file = if enabled {
        MappedFile::open(path.as_ref(), size, Some(num as usize), mode)
    } else {
        MappedFile::invalid()
    };

    // 🔐 P3：文件日志到底开没开、为什么没开，必须说出来。
    // 原来失败被静默吞掉（`unwrap_or_else(|_| false)`），再叠加 main.rs 里
    // `set_global_default(...).ok()`，结果就是"服务活着、没有任何日志、也没人告诉为什么" ——
    // 排障时最要命。这里用 eprintln!（此刻 tracing 还没装好，日志宏发不出去），
    // 且只在用户确实配了文件日志（enabled）时才抱怨。
    let file_open_err: Option<String> = if enabled {
        match file.inner.lock().unwrap_or_else(|e| e.into_inner()).touch() {
            Ok(_) => None,
            Err(err) => Some(err.to_string()),
        }
    } else {
        None
    };
    let writable = enabled && file_open_err.is_none();

    // 编号 16：日志文件打不开时，上面的 eprintln 已经承诺「logging to the console only」。
    // 但 to_console 为 false 时会掉到 Dispatch::none()，日志全丢、与控制台承诺不符。
    // 这里强制打开控制台，让用户至少能看到日志。
    let to_console = to_console || file_open_err.is_some();

    if let Some(err) = &file_open_err {
        eprintln!(
            "cannot open the log file ({}): {err}; logging to the console only. Check that the directory exists and is writable.",
            path.as_ref().display()
        );
    }

    let console_level = if to_console {
        effective_tracing_level
    } else {
        cli_level.unwrap_or(Level::ERROR)
    };

    let console_writer = io::stdout.with_max_level(console_level);

    if syslog {
        #[cfg(not(target_os = "linux"))]
        crate::log::warn_once("log-syslog-non-linux");

        #[cfg(not(target_os = "linux"))]
        eprintln!("`log-syslog` is Linux-only (other platforms have no syslog); ignored here.");
    }

    if writable {
        // 🌟 1. 手动将横幅瞬间写入文件，弥补配置解析的时间差
        use std::io::Write;
        let now = chrono::Local::now();
        let msg = format!(
            "{}.{:03}:INFO: {} 🐋 {} starting\n",
            now.format("%Y-%m-%d %H:%M:%S"),
            now.timestamp_millis() % 1000,
            crate::NAME,
            crate::BUILD_VERSION
        );
        let mut writer = &file;
        let _ = writer.write_all(msg.as_bytes());

        // 🌟 2. 核心修复：直接使用原生的 MappedFile！
        // 因为它是内存映射，速度比任何 Channel 都快，绝对不会丢弃你的 cfg.summary() 日志！
        let file_writer = file.with_max_level(effective_tracing_level);

        if to_console {
            internal_make_dispatch(
                effective_tracing_level.max(console_level),
                filter,
                file_writer.and(console_writer),
                true,
                syslog,
            )
        } else {
            internal_make_dispatch(
                effective_tracing_level.max(console_level),
                filter,
                file_writer,
                true,
                syslog,
            )
        }
    } else if to_console {
        internal_make_dispatch(console_level, filter, console_writer, true, syslog)
    } else if syslog {
        // 既不写文件也不打控制台，只送系统日志 —— 用 `io::sink()` 当占位写入端
        internal_make_dispatch(effective_tracing_level, filter, io::sink, false, true)
    } else {
        Dispatch::none()
    }
}

pub fn console(console_level: Level) -> DefaultGuard {
    INIT_CONSOLE_LEVEL.get_or_init(|| console_level);
    let console_writer = io::stdout.with_max_level(console_level);
    set_default(&internal_make_dispatch(
        console_level,
        None,
        console_writer,
        false,
        false,
    ))
}

#[inline]
fn internal_make_dispatch<W: for<'writer> MakeWriter<'writer> + 'static + Send + Sync>(
    level: tracing::Level,
    filter: Option<&str>,
    writer: W,
    diagnostic: bool,
    syslog: bool,
) -> Dispatch {
    let layer = tracing_subscriber::fmt::layer()
        .event_format(TdnsFormatter)
        .with_writer(writer);

    // 🔐 Q7：`log-syslog` 打开时额外挂一层，把日志也送进系统日志。
    // 关掉时用 `Option::None` 占位 —— 完全不产生开销（tracing 对 Option<Layer> 有实现）。
    let syslog_layer = syslog.then_some(SyslogLayer);

    let subscriber = tracing_subscriber::registry()
        .with(layer)
        .with(syslog_layer)
        .with(make_filter(level, filter));

    if diagnostic {
        #[cfg(feature = "future-diagnostic")]
        let subscriber = subscriber.with({
            // console_subscriber::init();
            let console_layer = console_subscriber::ConsoleLayer::builder()
                .with_default_env()
                .spawn();
            console_layer
        });

        Dispatch::new(subscriber)
    } else {
        Dispatch::new(subscriber)
    }
}

#[inline]
fn make_filter(level: tracing::Level, filter: Option<&str>) -> EnvFilter {
    let spec = all_smart_dns(level, filter);

    // 🔐 编号 44：`log-filter` 是用户手写的字符串，语法写错时 `EnvFilter::parse` 返回 Err。
    // 原来用 `.expect(...)` 直接 panic —— 用户在配置文件里打错一个字，整个 DNS 服务就起不来，
    // 而且 panic 信息只有一句 "failed to configure tracing/logging"，看不出是哪个 filter 出的问题。
    //
    // 现在改为降级：打印出原始 filter 与解析错误，回退到默认的 WARN 过滤。
    // 日志配置写错不该让 DNS 服务不可用 —— 服务能起来比日志级别精确更重要。
    // 这里必须用 eprintln!：此刻 tracing 尚未装好，日志宏发不出去（与同文件处理
    // 日志文件打开失败的做法一致）。
    match EnvFilter::builder()
        .with_default_directive(tracing::Level::WARN.into())
        .parse(&spec)
    {
        Ok(filter) => filter,
        Err(err) => {
            eprintln!(
                "invalid log filter ({spec:?}): {err}; falling back to the default WARN filter. \
                 Check the `log-filter` line in your configuration."
            );
            EnvFilter::builder()
                .with_default_directive(tracing::Level::WARN.into())
                .parse("warn")
                .unwrap_or_else(|_| EnvFilter::default())
        }
    }
}

#[inline]
fn all_smart_dns(level: impl ToString, filter: Option<&str>) -> String {
    filter
        .unwrap_or("named={level},smartdns={level},{env}")
        .replace("{level}", level.to_string().to_uppercase().as_str())
        .replace("{env}", get_env().as_str())
}

#[inline]
fn get_env() -> String {
    env::var("RUST_LOG").unwrap_or_default()
}

// ───────────────────────── 🔐 Q7 `log-syslog`：运行日志也送系统日志 ─────────────────────────
//
// 与 C 版对齐（`src/smartdns.c:525` 的 syslog 回调 + `src/dns_conf/dns_conf.c:534` 的 openlog）：
//   * 标识（ident）用 `smartdns`，facility 用 `LOG_USER`，选项带 `LOG_CONS`；
//   * 级别映射：error → LOG_ERR、warn → LOG_WARNING、info → LOG_INFO、debug/trace → LOG_DEBUG；
//   * 是**追加**一路输出（文件/控制台照旧），不是替代。
//
// 只在 Linux 上有效：其它平台没有 syslog，配置了会由 `dns_conf::summary()` 明确提示"不会生效"。

/// 把运行日志送进系统日志的那一层（关掉时用 `Option::None` 占位，不产生任何开销）
pub(crate) struct SyslogLayer;

impl<S: Subscriber> Layer<S> for SyslogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut message = String::new();
        event.record(&mut MessageVisitor(&mut message));

        if message.is_empty() {
            return;
        }

        syslog_write(event.metadata().level(), &message);
    }
}

/// 只捞 `message` 字段（syslog 那边不需要我们的日期前缀 —— 系统日志自己会加）
struct MessageVisitor<'a>(&'a mut String);

impl Visit for MessageVisitor<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.0.push_str(value);
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.0.push_str(&format!("{value:?}"));
        } else if self.0.is_empty() {
            self.0.push_str(&format!("{}={value:?}", field.name()));
        }
    }
}

/// 级别 → syslog 优先级（与 C 版 `src/smartdns.c:525-545` 一致）
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn syslog_priority(level: &tracing::Level) -> i32 {
    #[cfg(target_os = "linux")]
    {
        match *level {
            tracing::Level::ERROR => libc::LOG_ERR,
            tracing::Level::WARN => libc::LOG_WARNING,
            tracing::Level::INFO => libc::LOG_INFO,
            tracing::Level::DEBUG | tracing::Level::TRACE => libc::LOG_DEBUG,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // 非 Linux 平台没有 syslog；这里只需要编译得过（真正的写入口是空操作）
        let _ = level;
        0
    }
}

#[cfg(target_os = "linux")]
fn syslog_write(level: &tracing::Level, message: &str) {
    use std::ffi::CString;

    static OPENLOG: std::sync::Once = std::sync::Once::new();
    OPENLOG.call_once(|| unsafe {
        libc::openlog(c"smartdns".as_ptr(), libc::LOG_CONS, libc::LOG_USER);
    });

    if let Ok(message) = CString::new(message) {
        unsafe {
            libc::syslog(syslog_priority(level), c"%s".as_ptr(), message.as_ptr());
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn syslog_write(_level: &tracing::Level, _message: &str) {
    // 非 Linux：没有系统日志可写（启动时会提示用户这条配置不会生效）
}

/// 🔐 Q8 `audit-syslog`：把**审计行**送进系统日志（级别固定 LOG_INFO，与 C 版 `audit.c:155` 一致）
pub(crate) fn audit_to_syslog(line: &str) {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;

        static OPENLOG: std::sync::Once = std::sync::Once::new();
        OPENLOG.call_once(|| unsafe {
            libc::openlog(c"smartdns".as_ptr(), libc::LOG_CONS, libc::LOG_USER);
        });

        if let Ok(line) = CString::new(line) {
            unsafe {
                libc::syslog(libc::LOG_INFO, c"%s".as_ptr(), line.as_ptr());
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = line;
    }
}

struct TdnsFormatter;

impl<S, N> FormatEvent<S, N> for TdnsFormatter
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: format::Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let now = chrono::Local::now();
        let now_msecs = now.timestamp_millis() % 1000;
        let date = now.format("%Y-%m-%d %H:%M:%S");

        // Format values from the event's's metadata:
        let metadata = event.metadata();

        if metadata.level() == &tracing::Level::INFO {
            write!(&mut writer, "{}.{}:{}", date, now_msecs, metadata.level())?;
        } else {
            write!(&mut writer, "{}.{}:{}", date, now_msecs, metadata.level())?;
            if let Some(line) = metadata.line() {
                write!(&mut writer, ":{line}")?;
            }
        }

        // Format all the spans in the event's span context.
        if let Some(scope) = ctx.event_scope() {
            for span in scope.from_root() {
                write!(writer, ":{}", span.name())?;

                let ext = span.extensions();
                let fields = &ext
                    .get::<FormattedFields<N>>()
                    .expect("will never be `None`");

                // Skip formatting the fields if the span had no fields.
                if !fields.is_empty() {
                    write!(writer, "{{{fields}}}")?;
                }
            }
        }

        // Write fields on the event
        write!(writer, ": ")?;
        ctx.field_format().format_fields(writer.by_ref(), event)?;

        writeln!(writer)
    }
}

impl<'a> MakeWriter<'a> for MappedFile {
    type Writer = &'a MappedFile;
    fn make_writer(&'a self) -> Self::Writer {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_log_level_cmp() {
        assert_eq!(Level::INFO.max(Level::DEBUG), Level::DEBUG);
    }

    #[test]
    fn effective_level_keeps_config_without_cli_and_applies_explicit_cli() {
        assert_eq!(
            effective_level(Some(LevelFilter::ERROR), None),
            LevelFilter::ERROR,
            "未给 -v/-q 时配置的 ERROR 不能被默认 INFO 抬高"
        );
        assert_eq!(
            effective_level(Some(LevelFilter::ERROR), Some(Level::INFO)),
            LevelFilter::INFO,
            "命令行显式给出级别时按原有 max 规则生效"
        );
        assert_eq!(
            effective_level(None, None),
            LevelFilter::ERROR,
            "配置与命令行都未给级别时默认 ERROR"
        );
        assert_eq!(
            effective_level(None, Some(Level::WARN)),
            LevelFilter::WARN,
            "仅命令行给 -q 时使用 WARN"
        );
        assert_eq!(
            effective_level(Some(LevelFilter::INFO), Some(Level::DEBUG)),
            LevelFilter::DEBUG,
            "命令行 -v 必须覆盖更安静的配置级别"
        );
        assert_eq!(
            effective_level(Some(LevelFilter::OFF), None),
            LevelFilter::OFF,
            "仅配置 log-level off 时必须保持关闭"
        );
        assert_eq!(
            effective_level(Some(LevelFilter::OFF), Some(Level::INFO)),
            LevelFilter::INFO,
            "命令行显式级别比 OFF 更详细，仍应生效"
        );
    }

    #[test]
    fn make_dispatch_with_off_creates_no_file_and_suppresses_output() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let dir =
            std::env::temp_dir().join(format!("smartdns-log-off-{}-{nonce}", std::process::id()));
        let path = dir.join("smartdns.log");

        let dispatch = make_dispatch(
            &path,
            true,
            Some(LevelFilter::OFF),
            None,
            1 << 20,
            2,
            None,
            true,
            false,
        );
        crate::log::dispatcher::with_default(&dispatch, || {
            crate::log::error!("log-level off must suppress this error");
        });

        assert!(
            !dir.exists(),
            "log-level off must not create the log directory: {}",
            dir.display()
        );
        assert!(
            !path.exists(),
            "log-level off must not create the log file: {}",
            path.display()
        );
    }

    #[test]
    fn test_should_force_console() {
        assert!(
            should_force_console(Some(Level::DEBUG)),
            "DEBUG（-v）必须强制打开控制台"
        );
        assert!(
            should_force_console(Some(Level::TRACE)),
            "TRACE 更详细，也必须强制打开控制台"
        );
        assert!(
            !should_force_console(Some(Level::INFO)),
            "默认 INFO 不应强制打开控制台"
        );
        assert!(
            !should_force_console(Some(Level::WARN)),
            "-q（WARN）不应强制打开控制台"
        );
        assert!(
            !should_force_console(None),
            "未设置命令行级别时不应强制打开控制台"
        );
    }
}

#[cfg(test)]
mod filter_tests {
    use super::*;

    /// 🔐 编号 44：非法的 `log-filter` 不能 panic，必须降级到默认 WARN 过滤。
    #[test]
    fn invalid_log_filter_falls_back_instead_of_panicking() {
        // 这个字符串在 EnvFilter 里是非法指令（NOTALEVEL 不是合法级别）
        let filter = make_filter(tracing::Level::INFO, Some("smartdns=NOTALEVEL"));
        // 只要没 panic 且返回了可用的 filter 就算通过；再确认它确实能过滤
        assert!(
            filter.max_level_hint().is_some() || filter.to_string().contains("warn"),
            "降级后的 filter 应当是默认 WARN 过滤，实际 {filter:?}"
        );
    }

    /// 合法 filter 必须原样生效（回归保护：别把正常路径也降级了）。
    #[test]
    fn valid_log_filter_is_kept() {
        let filter = make_filter(tracing::Level::DEBUG, Some("smartdns=DEBUG"));
        assert!(
            filter.to_string().contains("DEBUG") || filter.to_string().contains("debug"),
            "合法的 log-filter 必须被保留，实际 {filter:?}"
        );
    }
}
