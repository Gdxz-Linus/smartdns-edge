use serde::{Deserialize, Serialize};
use std::sync::Arc;
// 🌟 修复：引入读写锁，细化并发粒度
use std::sync::LazyLock;
use tokio::sync::RwLock;

use crate::{
    config::{AddressRule, Domain, parser::ConfigItem},
    third_ext::serde_str,
};

use super::openapi::{IntoRouter, ToSchema, routes};
use super::{ApiError, DataListPayload, ServeState, StatefulRouter};
use axum::{Json, extract::State, http::StatusCode};

// 🌟 修复：全局异步读写锁，GET 共享，POST/DELETE 排他，防止大粒度阻塞
static CONFIG_FILE_LOCK: LazyLock<RwLock<()>> = LazyLock::new(|| RwLock::new(()));

/// 🔐 `managed_dir` 未确定时的错误说明 —— **必须可操作**。
///
/// ## 背景（B-① 之后已收窄）
///
/// `managed_dir` 派生自 `conf_dir`（`<配置目录>/managed`）。
/// **B-① 之前**，`conf_dir` 只在"配置目录名恰好等于 `smartdns`"或用户传了 `-d` 时才推导，
/// 于是配置放在 `myconf/`、`/etc/dns/` 这类目录下时 `managed_dir` 是 `None`，
/// `/api/addresses` 三个端点全返回 404。
///
/// **B-① 之后**，推导已放宽为"**配置文件所在目录**"（见 `dns_conf.rs` 的 `load()`），
/// 所以 `conf_dir` 为 `None` 的情形**只可能**出现在"配置路径连父目录都取不到"的极端情况
/// （例如 `-c smartdns.conf` 这种没有目录成分的相对路径）。
///
/// ## 因此这条提示的定位变了
///
/// 它从"**常见**的用户配置问题"变成了"**理论上不该出现**的兜底"。
/// 但**仍然保留**，因为：
///   1. 真有用户用 `-c smartdns.conf`（不带目录）启动时，这里就是唯一的解释；
///   2. 提示里给出 `-d` 这条**可操作**的出路，比一句 `managed_dir not found` 有用得多。
///
/// ⚠️ 措辞已按 B-① 更新：不再推荐"把配置放进名叫 `smartdns` 的目录"
/// （那条自动推导条件**已被放宽取代**，再写会误导用户去做无用功）。
fn managed_dir_unavailable(cfg: &crate::dns_conf::RuntimeConfig) -> ApiError {
    ApiError::NotFound(managed_dir_unavailable_message(cfg.conf_dir()))
}

/// 生成"`managed_dir` 不可用"的提示文本。
///
/// 抽成**只依赖 `Option<&Path>`** 的纯函数，是为了让提示内容**可被单测直接钉住** ——
/// `RuntimeConfig` 构造很重（要真实配置解析），若把生成逻辑写在里面就没法单测，
/// 而这段提示的**全部价值**就在于"用户照着做能不能解决"，必须能验证。
fn managed_dir_unavailable_message(conf_dir: Option<&std::path::Path>) -> String {
    let hint = match conf_dir {
        // 理论上不该出现：`managed_dir` 就是由 `conf_dir` 派生的，
        // 有 `conf_dir` 却拿不到 `managed_dir` 说明推导出了问题，让用户报障。
        Some(dir) => format!(
            "the configuration directory is '{}' but no 'managed' sub-directory is in use; \
             this should not happen — please report it",
            dir.display()
        ),
        // B-① 之后这条只会在"配置路径连父目录都取不到"时出现（如 `-c smartdns.conf`）。
        None => "the configuration directory could not be determined, so the managed rules \
                 directory is unavailable. Start the server with an explicit `-d <config-dir>` \
                 (e.g. `smartdns run -c /path/to/smartdns.conf -d /path/to`), or give the \
                 configuration file a path that includes its directory \
                 (e.g. `-c /path/to/smartdns.conf` instead of a bare `-c smartdns.conf`)"
            .to_string(),
    };

    format!("managed_dir not found: {hint}")
}

pub fn routes() -> StatefulRouter {
    routes![list, create, update, delete].into_router()
}

#[utoipa::path(get, path = "/addresses", tag = "Addresses")]
async fn list(State(state): State<Arc<ServeState>>) -> Json<DataListPayload<SourcedAddressRule>> {
    // 🌟 抢占共享读锁：多个 GET 请求可完全并发，只有写操作时才会被短暂阻塞
    let _guard = CONFIG_FILE_LOCK.read().await;

    // 🔐 P2-11：GET 与写接口（PUT/DELETE）对齐数据源 —— 原来取内存 default 组
    // （含主配置规则），写接口却只认 managed/address.conf，表现为"看得到、改不掉"。
    // 现在分别列出两个来源，每条带 `source` 字段：
    //   * `managed` —— 管理接口写入的规则，可改可删（来自 managed/address.conf，即写接口的数据源）；
    //   * `main`    —— 主配置里的规则，只读；对它调 PUT/DELETE 会得到 409 与说明。
    let cfg = state.app.cfg().await;

    let mut rules: Vec<SourcedAddressRule> = Vec::new();

    // managed 来源：直接读文件（写接口的数据源），与内存无关
    if let Some(managed_dir) = cfg.managed_dir() {
        let file = managed_dir.join("address.conf");
        if let Ok(text) = tokio::fs::read_to_string(&file).await {
            // 🔐 编号 30：逐行解析，遇到无法识别的行**跳过并计数**，
            // 而不是像 `ConfigFile::parse` 那样在那一行停止、把后面全丢掉。
            // 原实现会让列表"看不到"被截断的规则，进一步掩盖写接口的问题。
            let mut skipped = 0usize;
            for line in split_lines_keep_endings(&text) {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                match crate::config::parser::parse_config(trimmed) {
                    Ok((leftover, Some(ConfigItem::Address(rule))))
                        if leftover.trim().is_empty() =>
                    {
                        rules.push(SourcedAddressRule {
                            source: AddressRuleSource::Managed,
                            rule,
                        });
                    }
                    _ => skipped += 1,
                }
            }
            if skipped > 0 {
                crate::log::warn!(
                    "{} contains {skipped} line(s) that are not address rules; \
                     they are skipped in this listing but left untouched on disk",
                    file.display()
                );
            }
        }
    }

    // main 来源：主配置文件里的 address 规则（不能按内存 default 组取 ——
    // 重载后 managed 规则也在里面，会重复出现；P2-11 实测发现的修正）
    if let Some(path) = cfg.conf_file()
        && let Ok(text) = tokio::fs::read_to_string(path).await
    {
        let managed_domains: std::collections::HashSet<_> =
            rules.iter().map(|r| r.rule.domain.clone()).collect();
        // 编号 102：逐行解析，坏行只计数、不截断后面的 address 规则。
        let (main_rules, skipped) = collect_main_address_rules(&text, &managed_domains);
        rules.extend(main_rules.into_iter().map(|rule| SourcedAddressRule {
            source: AddressRuleSource::Main,
            rule,
        }));
        if skipped > 0 {
            crate::log::warn!(
                "{}: {skipped} line(s) could not be parsed and were skipped in the address listing",
                path.display()
            );
        }
    }

    Json(rules.into())
}

/// 🔐 P2-11：地址规则的来源（`managed` = 管理接口写入、可写；`main` = 主配置、只读）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, crate::api::ToSchema)]
#[serde(rename_all = "lowercase")]
enum AddressRuleSource {
    Managed,
    Main,
}

/// 🔐 P2-11：带来源的地址规则（`rule` 字段平铺，兼容原有字段名）
#[derive(Debug, Clone, Serialize, Deserialize, crate::api::ToSchema)]
struct SourcedAddressRule {
    #[serde(flatten)]
    rule: AddressRule,
    source: AddressRuleSource,
}

#[utoipa::path(post, path = "/addresses", tag = "Addresses")]
async fn create(
    State(state): State<Arc<ServeState>>,
    Json(input): Json<CreateAddressRule>,
) -> Result<StatusCode, ApiError> {
    let rule = input.rule;
    let cfg = state.app.cfg().await;
    let Some(managed_dir) = cfg.managed_dir() else {
        return Err(managed_dir_unavailable(&cfg));
    };

    // 🌟 抢占排他写锁：写入期间，其他读写请求全部等待
    let _guard = CONFIG_FILE_LOCK.write().await;

    if !managed_dir.exists() {
        // 🌟 修复 1：全面替换为 tokio::fs 异步 I/O
        tokio::fs::create_dir_all(&managed_dir).await?;
    }
    let file = managed_dir.join("address.conf");

    if file.exists() {
        let text = tokio::fs::read_to_string(&file).await?;

        // 🔐 编号 30：只判断"这个域名是否已存在"，不做整文件解析。
        // 原实现用 `ConfigFile::parse` 后丢弃剩余文本，遇到无法识别的行就会
        // 把该行及其之后的全部内容静默删除。
        for line in split_lines_keep_endings(&text) {
            if line_is_address_for(line, &rule.domain) {
                // 🔐 P2：重复域名是「冲突」，回 409，不能再回 500 —— 后者会误触监控告警。
                return Err(ApiError::Conflict(format!(
                    "domain {} already exists",
                    rule.domain
                )));
            }
        }

        // 追加到文件末尾，保留原有内容一个字节不动。
        // 若原文件末尾没有换行，先补一个，避免新规则和最后一行粘在一起。
        let mut new_text = text.clone();
        if !new_text.is_empty() && !new_text.ends_with('\n') {
            new_text.push('\n');
        }
        new_text.push_str(&format!("address {rule}\n"));

        safe_write_config(&file, new_text).await?;
    } else {
        safe_write_config(&file, format!("address {rule}\n")).await?;
    }

    // 🔐 P2-10：写入成功后立即让规则生效（原来只写文件、不触发加载，"说成功但没生效"）
    apply_written_rules(&state).await?;

    Ok(StatusCode::CREATED)
}

/// 🔐 P2：原实现是**空函数体** —— 返回 200 却什么都不做，调用方以为改成功了（静默丢写）。
/// 现在按 domain 定位并整条替换该 address 规则；找不到就回 404。
/// 注意：域名是这条规则的「键」，要改域名本身请用 DELETE + POST。
#[utoipa::path(put, path = "/addresses", tag = "Addresses")]
async fn update(
    State(state): State<Arc<ServeState>>,
    Json(input): Json<UpdateAddressRule>,
) -> Result<StatusCode, ApiError> {
    let rule = input.rule;

    let cfg = state.app.cfg().await;
    let Some(managed_dir) = cfg.managed_dir() else {
        return Err(managed_dir_unavailable(&cfg));
    };

    // 🌟 抢占排他写锁：写入期间，其他读写请求全部等待
    let _guard = CONFIG_FILE_LOCK.write().await;

    // 🔐 P2-11：域名若只存在于主配置（内存规则），写接口改不了它 —— 返回 409 说明去哪改。
    // （managed 文件不存在时不代表"规则不存在"：可能只写在主配置里。）
    if main_config_has_address(&cfg, &rule.domain).await {
        return Err(ApiError::Conflict(format!(
            "address rule for domain {} is defined in the main configuration file and is read-only here; edit the configuration file instead",
            rule.domain
        )));
    }
    let file = managed_dir.join("address.conf");
    if !file.exists() {
        return Err(ApiError::NotFound(format!(
            "Domain {} not found",
            rule.domain
        )));
    }

    let text = tokio::fs::read_to_string(&file).await?;

    // 🔐 编号 30：逐行替换，其余字节原样保留。
    // 原实现重新序列化整个文件，而 `ConfigItem` 的 Display 对 address 之外的
    // 所有指令都只输出 `[Unformatted Config Item]` —— 一次 PUT 就会把文件里
    // 其它配置全部毁掉。
    let mut replaced = 0usize;
    let mut out = String::with_capacity(text.len() + 64);
    for line in split_lines_keep_endings(&text) {
        if line_is_address_for(line, &rule.domain) {
            // 保留原行的行尾，新内容用同样的行尾
            out.push_str(&format!("address {rule}{}", line_ending_of(line)));
            replaced += 1;
        } else {
            out.push_str(line);
        }
    }

    if replaced == 0 {
        return Err(ApiError::NotFound(format!(
            "Domain {} not found",
            rule.domain
        )));
    }

    safe_write_config(&file, out).await?;

    // 🔐 P2-10：写入成功后立即让规则生效
    apply_written_rules(&state).await?;

    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(delete, path = "/addresses", tag = "Addresses")]
async fn delete(
    State(state): State<Arc<ServeState>>,
    Json(input): Json<DeleteAddressRule>,
) -> Result<StatusCode, ApiError> {
    let domain = input.domain;

    let cfg = state.app.cfg().await;
    let Some(managed_dir) = cfg.managed_dir() else {
        return Err(managed_dir_unavailable(&cfg));
    };

    // 🌟 抢占排他写锁：写入期间，其他读写请求全部等待
    let _guard = CONFIG_FILE_LOCK.write().await;

    // 🔐 P2-11：主配置里的规则只读，返回 409 说明去哪删。
    if main_config_has_address(&cfg, &domain).await {
        return Err(ApiError::Conflict(format!(
            "address rule for domain {domain} is defined in the main configuration file and is read-only here; edit the configuration file instead"
        )));
    }
    if !managed_dir.exists() {
        return Err(ApiError::NotFound(format!("Domain {domain} not found")));
    }
    let file = managed_dir.join("address.conf");
    if !file.exists() {
        return Err(ApiError::NotFound(format!("Domain {domain} not found")));
    }

    // 🌟 替换为异步 I/O
    let text = tokio::fs::read_to_string(&file).await?;

    // 🔐 编号 30：逐行删除命中的规则，其余字节原样保留。
    let mut removed = 0usize;
    let mut out = String::with_capacity(text.len());
    for line in split_lines_keep_endings(&text) {
        if line_is_address_for(line, &domain) {
            removed += 1;
            // 整行丢弃（含行尾）
        } else {
            out.push_str(line);
        }
    }

    if removed == 0 {
        return Err(ApiError::NotFound(format!("Domain {domain} not found")));
    }

    safe_write_config(&file, out).await?;

    // 🔐 P2-10：删除成功后立即让变更生效
    apply_written_rules(&state).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// 🔐 P2-11：该域名的 address 规则是否写在**主配置文件**里（用于写接口的 409 判定）。
///
/// 必须查主配置文件本身，而不是内存 default 组 —— 重载后 managed 规则也会进 default 组，
/// 按内存判断会把 managed 规则也误判成"主配置只读"（实测发现的修正）。
async fn main_config_has_address(
    cfg: &crate::dns_conf::RuntimeConfig,
    domain: &crate::config::Domain,
) -> bool {
    let Some(path) = cfg.conf_file() else {
        return false;
    };
    let Ok(text) = tokio::fs::read_to_string(path).await else {
        return false;
    };
    // 🔐 编号 30：逐行判断，不依赖整文件解析（后者遇到不认识的行会提前停止）。
    split_lines_keep_endings(&text)
        .into_iter()
        .any(|line| line_is_address_for(line, domain))
}

/// 🔐 P2-10：写操作成功后让规则真正进入解析链。
///
/// 背景：POST/PUT/DELETE 只写 `managed/address.conf`，而该文件只在启动与手动
/// reload 时被加载（dns_conf.rs 的 managed 目录加载段）——于是接口返回 2xx、
/// 文件也写了，解析行为却不变（"说成功了但没生效"）。
///
/// 这里在写成功后调用与 `POST /api/config/reload` 同一个 `app.reload()`：
/// 重载是异步任务、期间老规则继续服务，不阻塞解析。
///
/// 语义约定：**文件已写入**，重载失败时返回 500 并说明"规则已保存但生效失败，
/// 请检查配置后手动 POST /api/config/reload"——绝不带着假成功返回 2xx。
async fn apply_written_rules(state: &Arc<ServeState>) -> Result<(), ApiError> {
    state.app.reload().await.map_err(|e| {
        ApiError::Internal(anyhow::anyhow!(
            "the rule was saved to disk but applying it failed: {e:#}; \
             fix the problem and POST /api/config/reload"
        ))
    })
}

/// 把文本按行切开，保留每行的行尾（`\r\n` / `\n` / 无行尾的最后一行）。
///
/// 为什么不能用 `str::lines()`：它会把行尾吃掉，重新拼接时无法还原原始字节
/// （CRLF 文件会被改成 LF，导致整份文件在 diff 里全部变化）。
fn split_lines_keep_endings(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            out.push(&text[start..=i]);
            start = i + 1;
        }
        i += 1;
    }
    if start < text.len() {
        out.push(&text[start..]);
    }
    out
}

/// 编号 102：逐行解析主配置里的 address 规则。
///
/// 返回 `(规则列表, 无法解析或未完整消费的行数)`。遇到无法识别的行时不会截断后面的规则；
/// 认得出的其它配置项（`server` / `rr-ttl` / `group-begin` …）正常跳过，不计坏行。
/// `parse_config` 对无法识别的行可能以 `space0` 零消费返回 `Ok((原文本, None))`，
/// 所以必须同时要求 `leftover` 为空，不能只把 `Err` 算作坏行。
fn collect_main_address_rules(
    text: &str,
    managed_domains: &std::collections::HashSet<Domain>,
) -> (Vec<AddressRule>, usize) {
    let mut rules = Vec::new();
    let mut skipped = 0usize;
    for line in split_lines_keep_endings(text) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match crate::config::parser::parse_config(trimmed) {
            Ok((leftover, Some(ConfigItem::Address(rule)))) if leftover.trim().is_empty() => {
                if !managed_domains.contains(&rule.domain) {
                    rules.push(rule);
                }
            }
            // 认得出的是别的配置项，整行已解析完，正常跳过、不计坏行。
            Ok((leftover, _)) if leftover.trim().is_empty() => {}
            // 编号 102：认不出的行或未消费完的行计入 skipped，但不打断后续规则收集。
            Ok(_) | Err(_) => skipped += 1,
        }
    }
    (rules, skipped)
}

/// 判断一行是不是 address 规则，且域名等于 `domain`。
///
/// 这里刻意**不复用** `ConfigFile::parse`：那条路的语义是"整份文件解析"，
/// 遇到不认识的行就停。我们只需要判断单行，且必须对不认识的行返回 false
/// 而不是中断。
fn line_is_address_for(line: &str, domain: &crate::config::Domain) -> bool {
    use crate::config::parser::NomParser as _;

    const KEYWORD: &str = "address";

    let trimmed = line.trim_start();
    // 配置解析器用 `tag_no_case` 识别关键字，这里必须同样大小写不敏感。
    // `str::get` 在非字符边界返回 None，不会像固定偏移索引那样 panic。
    let Some(keyword) = trimmed.get(..KEYWORD.len()) else {
        return false;
    };
    if !keyword.eq_ignore_ascii_case(KEYWORD) {
        return false;
    }
    let Some(rest) = trimmed.get(KEYWORD.len()..) else {
        return false;
    };
    // `addressxxx` / `address/a.test/...` 这种后面不是空白的不算
    if !rest.starts_with(|c: char| c.is_whitespace()) {
        return false;
    }

    // `parse_line` 先吃掉 `address` 与规则之间的空白；单行判断也必须这样做，
    // 因为 `AddressRule::parse` 期望输入从 `/` 开始。
    let rest = rest.trim_start();

    match crate::config::AddressRule::parse(rest) {
        Ok((leftover, rule)) => {
            // 必须整行消费完（允许行尾有注释或空白）
            let tail = leftover.trim();
            let tail_ok = tail.is_empty() || tail.starts_with('#');
            tail_ok && rule.domain == *domain
        }
        Err(_) => false,
    }
}

/// 从一行里取出行尾（`\r\n` / `\n` / 空）。
fn line_ending_of(line: &str) -> &str {
    if line.ends_with("\r\n") {
        "\r\n"
    } else if line.ends_with('\n') {
        "\n"
    } else {
        ""
    }
}

// 🌟 核心修复：原子化配置文件写入，杜绝断电/强杀导致的配置清零问题
//
// 🔐 问题 13-④：**必须真正落到磁盘**，否则"原子"只做了一半。
//
// 原来是 `tokio::fs::write(tmp)` + `rename` —— 两步都没错，但缺了关键一步：
// `fs::write` 只是把数据交给**操作系统页缓存**就返回了，**没有 fsync**。
// 于是"机器掉电"时可能出现：rename 已生效（目录项指向新文件），
// 而新文件的**内容还在页缓存里没落盘** ⇒ 开机后看到一个**空的或半截的配置**。
// 这正是原注释「杜绝断电导致配置清零」想说却没说全的事 —— 注释比实现更满。
//
// 正确顺序（每一步都必要）：
//   ① 写临时文件 → ② **fsync 临时文件**（内容真的落盘）→ ③ rename（原子替换）
//   → ④ **fsync 目录**（让"改名"这个动作本身也落盘）。
// 第 ④ 步常被忽略：只 fsync 文件的话，掉电后可能"新内容已落盘、但改名还没生效"，
// 于是磁盘上仍是旧配置 —— 不算数据损坏，但与"写入已成功返回"的承诺不符。
async fn safe_write_config(file: &std::path::Path, content: String) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;

    // ① + ②：写临时文件并 fsync
    let tmp_file = file.with_extension("tmp");
    {
        let mut f = tokio::fs::File::create(&tmp_file).await?;
        f.write_all(content.as_bytes()).await?;
        f.flush().await?;
        // `sync_all` = fsync：把文件内容与元数据都刷到磁盘
        f.sync_all().await?;
    }

    // ③ 操作系统级原子重命名，只有写入完全成功后才会瞬间覆盖原文件
    tokio::fs::rename(&tmp_file, file).await?;

    // ④ 把"改名"这个目录操作也刷盘。
    // ⚠️ 目录 fsync 在 **Windows 上不支持**（打开目录会失败），所以只在 Unix 上做；
    // 失败也**不影响正确性**（最坏是掉电后回退到旧配置），因此只记 debug 日志、不报错。
    #[cfg(unix)]
    if let Some(dir) = file.parent() {
        match tokio::fs::File::open(dir).await {
            Ok(d) => {
                if let Err(err) = d.sync_all().await {
                    crate::log::debug!(
                        "could not fsync the directory {} after writing {}: {err} \
                         (the file itself is already durable; only the rename may not be)",
                        dir.display(),
                        file.display()
                    );
                }
            }
            Err(err) => {
                crate::log::debug!(
                    "could not open the directory {} to fsync it: {err}",
                    dir.display()
                );
            }
        }
    }

    Ok(())
}

#[derive(Debug, Deserialize, ToSchema)]
struct CreateAddressRule {
    rule: AddressRule,
}

/// PUT 的请求体：`rule.domain` 用来定位要替换的那条规则。
#[derive(Debug, Deserialize, ToSchema)]
struct UpdateAddressRule {
    rule: AddressRule,
}

#[derive(Debug, Deserialize, ToSchema)]
struct DeleteAddressRule {
    #[serde(with = "serde_str")]
    #[schema(value_type = String)]
    domain: Domain,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// 🔐 问题 13-④：配置写入必须**真正落盘**（fsync），而不是只交给页缓存。
    ///
    /// 原实现是 `tokio::fs::write(tmp)` + `rename`：两步都没错，但缺了 fsync ——
    /// 掉电时可能出现"改名已生效、内容还在页缓存里"⇒ 开机后看到一个空的/半截的配置。
    /// 原注释写的是「杜绝断电导致配置清零」，比实现更满。
    ///
    /// 这条测试验证三件事（fsync 本身**无法在单测里直接观测**，所以按可观测的等价物断言）：
    ///   ① 内容完整落盘（读回来一字不差）；
    ///   ② 临时文件**不残留**（说明确实走了 rename）；
    ///   ③ 覆盖写时**旧内容不残留**（长度不同也不能有尾巴）；
    ///   ④ 写入路径确实调用了 sync_all —— 用"调用链里出现过"来间接确认
    ///      （见下方注释：这是静态保证，不是运行时观测）。
    #[tokio::test]
    async fn config_write_is_durable_and_leaves_no_temp_file() {
        let dir = std::env::temp_dir().join(format!("smartdns-addr-fsync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("managed.conf");

        // ① 首次写入
        safe_write_config(&file, "address /a.test/1.2.3.4\n".to_string())
            .await
            .expect("写入应当成功");
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "address /a.test/1.2.3.4\n",
            "内容必须完整落盘"
        );

        // ② 临时文件不得残留（残留说明 rename 没走，原子性无从谈起）
        let tmp = file.with_extension("tmp");
        assert!(!tmp.exists(), "写完后不该留下临时文件：{}", tmp.display());

        // ③ 覆盖写：换成更短的内容，旧尾巴不能残留
        safe_write_config(&file, "x\n".to_string())
            .await
            .expect("覆盖写应当成功");
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "x\n",
            "覆盖写必须截断旧内容，不能留尾巴"
        );

        // ④ 用的必须是"带 fsync 的写"而不是 `fs::write`
        //    （运行时观测不到 fsync，这里用源码断言把它钉住 ——
        //     若有人把实现改回 `tokio::fs::write`，这条会失败）
        //
        // ⚠️ 判据必须**只看 safe_write_config 的函数体**，而且要**区分两种 fsync**：
        //    这个函数里有两处 `sync_all()` —— 一处刷**文件**（关键）、一处刷**目录**。
        //    只搜 "sync_all()" 会被**目录那处**蒙混过关：
        //    实测把文件的 fsync 注释掉后，断言**仍然通过**（假通过）。
        //    所以这里必须精确到 `f.sync_all()`（变量名 `f` = 临时文件句柄）。
        let src = include_str!("address.rs");
        let body_start = src
            .find("async fn safe_write_config")
            .expect("应当找得到 safe_write_config");
        let body = &src[body_start..];
        let body_end = body.find("\n}").map(|i| i + 2).unwrap_or(body.len());
        let body = &body[..body_end];
        let code: String = body
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");

        assert!(
            code.contains("f.sync_all().await"),
            "safe_write_config 必须对**临时文件**调用 sync_all（`f.sync_all()`）才能真落盘；\
             只刷目录不够 —— 掉电时可能\"改名生效、内容还在页缓存\"。实际函数体：\n{code}"
        );
        assert!(
            !code.contains("fs::write("),
            "不得退回 `tokio::fs::write`（它不 fsync），实际函数体：\n{code}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 🔐 `managed_dir` 不可用时，提示**必须给出可操作的解法**。
    ///
    /// 这是方案②的**全部价值**所在：原提示只有 `managed_dir not found` 五个词，
    /// 用户既不知道原因、也不知道 `-d` 能解决 —— 于是
    /// "地址规则功能整个不可用"这件事会变成一个查不下去的故障。
    ///
    /// 这条测试把"提示必须包含什么"钉死，避免日后被简化回一句无信息量的话。
    #[test]
    fn managed_dir_hint_tells_the_user_how_to_fix_it() {
        let msg = managed_dir_unavailable_message(None);

        // ① 保留原始关键词，便于用户/搜索引擎对上号
        assert!(
            msg.contains("managed_dir not found"),
            "应当保留原有错误关键词（便于检索与日志匹配），实际: {msg}"
        );

        // ② 必须给出**具体**的解决办法 `-d`
        assert!(
            msg.contains("-d "),
            "🔐 提示必须给出 `-d` 这个解法 —— 否则用户只能看到「功能坏了」，无从下手。实际: {msg}"
        );

        // ③ B-① 之后：不再推荐"把配置放进名叫 smartdns 的目录" —— 那条自动推导条件
        //    已被"配置文件所在目录"取代，再写会误导用户做无用功。
        //    改为推荐"给出带目录的配置路径"（这才是 B-① 之后真正有用的第二条出路）。
        assert!(
            !msg.contains("directory named `smartdns`"),
            "🔐 B-① 之后不该再推荐「把配置放进名为 smartdns 的目录」——\
             该推导条件已被放宽取代，这条建议会让人白折腾。实际: {msg}"
        );
        assert!(
            msg.contains("includes its directory"),
            "应当给出 B-① 之后真正有用的第二条出路：让 `-c` 的路径带上目录。实际: {msg}"
        );

        // ④ 说得足够具体：至少给一个可照抄的 `-c` 路径示例
        assert!(
            msg.contains("-c /path/to/smartdns.conf"),
            "提示里应当有一个可照抄的启动示例。实际: {msg}"
        );
    }

    /// 🔐 "有 `conf_dir` 却拿不到 `managed_dir`"是**不该发生**的内部矛盾：
    /// 此时提示应当让用户报障，而不是给一个明显不对的解法（让他去传 `-d`，
    /// 而他其实已经传了 —— 会白折腾一轮）。
    #[test]
    fn managed_dir_hint_distinguishes_the_internal_inconsistency_case() {
        let msg = managed_dir_unavailable_message(Some(Path::new("/etc/smartdns")));

        assert!(
            msg.contains("/etc/smartdns"),
            "应当把已确定的配置目录报出来（便于用户核对）。实际: {msg}"
        );
        assert!(
            msg.contains("please report"),
            "这是内部矛盾，应当引导用户报障。实际: {msg}"
        );
        assert!(
            !msg.contains("-d <config-dir>"),
            "已经确定了配置目录时，不该再让用户去传 `-d`（那是无效建议）。实际: {msg}"
        );
    }

    /// 🔐 编号 30：文件里含无法识别的行时，写接口必须保留它，而不是截断。
    #[tokio::test]
    async fn unrecognised_lines_survive_a_rewrite() {
        let dir = std::env::temp_dir().join(format!("smartdns-addr-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("address.conf");

        // 故意混入：一条 address、一条程序不认识的指令、一条注释
        let original = "address /keep.test/1.1.1.1\n\
                        this-is-not-a-real-directive foo bar\n\
                        # a comment\n\
                        address /other.test/2.2.2.2\n";
        std::fs::write(&file, original).unwrap();

        let text = std::fs::read_to_string(&file).unwrap();

        // 模拟 delete 的定点操作：删掉 keep.test 那一行
        let domain: crate::config::Domain = "keep.test".parse().unwrap();
        let mut out = String::new();
        for line in split_lines_keep_endings(&text) {
            if line_is_address_for(line, &domain) {
                continue;
            }
            out.push_str(line);
        }

        assert!(!out.contains("keep.test"), "the deleted rule must be gone");
        assert!(
            out.contains("this-is-not-a-real-directive"),
            "an unrecognised line must survive the rewrite"
        );
        assert!(out.contains("# a comment"), "comments must survive");
        assert!(
            out.contains("address /other.test/2.2.2.2"),
            "unrelated address rules must survive"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 🔐 编号 30：CRLF 文件被改写后行尾必须保持 CRLF。
    #[test]
    fn crlf_line_endings_are_preserved() {
        let text = "address /a.test/1.1.1.1\r\naddress /b.test/2.2.2.2\r\n";
        let domain: crate::config::Domain = "a.test".parse().unwrap();
        let mut out = String::new();
        for line in split_lines_keep_endings(text) {
            if line_is_address_for(line, &domain) {
                out.push_str(&format!("address /a.test/9.9.9.9{}", line_ending_of(line)));
            } else {
                out.push_str(line);
            }
        }
        assert_eq!(
            out, "address /a.test/9.9.9.9\r\naddress /b.test/2.2.2.2\r\n",
            "CRLF must be preserved"
        );
    }

    #[test]
    fn line_is_address_accepts_keyword_case_variants() {
        let domain: crate::config::Domain = "a.test".parse().unwrap();

        for line in [
            "address /a.test/1.2.3.4",
            "Address /a.test/1.2.3.4",
            "ADDRESS /a.test/1.2.3.4",
            "  ADDRESS /a.test/1.2.3.4 # trailing comment\r\n",
            "Address\t/a.test/1.2.3.4",
        ] {
            assert!(
                line_is_address_for(line, &domain),
                "{line:?} 应当识别为 a.test 的 address 规则"
            );
        }
    }

    #[test]
    fn line_is_address_rejects_pseudo_keywords_and_other_domains() {
        let domain: crate::config::Domain = "a.test".parse().unwrap();

        for line in [
            "address /other.test/1.2.3.4",
            "ADDRESS /other.test/1.2.3.4",
            "addressxxx /a.test/1.2.3.4",
            "ADDRESSXXX /a.test/1.2.3.4",
            "address/a.test/1.2.3.4",
            "ADDRESS/a.test/1.2.3.4",
            "address",
            "aaaaaa中 /a.test/1.2.3.4",
        ] {
            assert!(
                !line_is_address_for(line, &domain),
                "{line:?} 不应被识别为 a.test 的 address 规则"
            );
        }
    }

    /// 编号 102：主配置里出现无法识别的行时，不能截断它后面的 address 规则。
    #[test]
    fn main_config_unknown_line_does_not_truncate_later_address_rules() {
        let text = "this-is-not-a-real-directive foo bar\n\
                    rr-ttl 60\n\
                    address /x.test/1.1.1.1\n";
        let managed_domains = std::collections::HashSet::new();
        let (rules, skipped) = collect_main_address_rules(text, &managed_domains);

        assert_eq!(skipped, 1, "只有无法识别的行计入坏行，已知配置项不计");
        assert_eq!(rules.len(), 1, "坏行之后的 address 规则仍应被收集");
        assert_eq!(rules[0].domain, "x.test".parse::<Domain>().unwrap());
    }

    /// 编号 102：已在 managed 来源列出的域名，不再从主配置重复列出。
    #[test]
    fn main_config_skips_domains_already_listed_as_managed() {
        let text = "address /dup.test/1.1.1.1\n\
                    address /main.test/2.2.2.2\n";
        let mut managed_domains = std::collections::HashSet::new();
        managed_domains.insert("dup.test".parse::<Domain>().unwrap());
        let (rules, skipped) = collect_main_address_rules(text, &managed_domains);

        assert_eq!(skipped, 0);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].domain, "main.test".parse::<Domain>().unwrap());
    }
}
