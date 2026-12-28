//! 🔐 P2-1 配套：自签名证书自动生成（对齐 C 版 utils/ssl.c 的 generate_cert_key）。
//!
//! 触发语义（对齐 C 版 smartdns.c 的三态开关 bind-cert-generate）：
//! * `no`   —— 不生成，缺证书按原有报错走；
//! * `yes`  —— 生成（根 CA 已存在则复用）；
//! * `auto`（缺省）—— 证书路径与私钥路径都未配置时才生成；
//! * 用户显式配置了证书路径 —— 绝不覆盖，直接使用。
//!
//! 生成内容（对齐 C 版）：根 CA（10 年，私钥 root-ca.key 落盘复用，避免每次重启换 CA
//! 导致客户端信任库失效）+ 服务器证书（SAN 含 smartdns/主机名/server-name/全部网卡地址，
//! 默认 390 天）。证书文件同时含服务器证书与 CA 证书两条；私钥权限收紧到仅所有者可读。

use std::path::Path;

use crate::log::info;

const DEFAULT_VALIDITY_DAYS: i64 = 390;
const ROOT_CA_VALIDITY_DAYS: i64 = 3650;

/// `bind-cert-validity-days` 的最小有效值。
pub const MIN_CERT_VALIDITY_DAYS: i64 = 1;

/// 组装 SAN 列表：smartdns + 主机名 + server-name + 全部网卡地址（对齐 C 版 generate_cert_san）。
fn collect_san(
    server_name: Option<&str>,
    local_domain: Option<&str>,
    append_san: Option<&str>,
) -> Vec<rcgen::SanType> {
    use std::net::IpAddr;
    let mut sans: Vec<rcgen::SanType> = vec![rcgen::SanType::DnsName(
        rcgen::Ia5String::try_from("smartdns").expect("ascii dns name"),
    )];

    let push_dns = |name: &str, sans: &mut Vec<rcgen::SanType>| {
        if let Ok(san) = rcgen::Ia5String::try_from(name).map(rcgen::SanType::DnsName)
            && !sans.contains(&san)
        {
            sans.push(san);
        }
    };

    if let Some(name) = server_name {
        push_dns(name, &mut sans);
    }
    if let Ok(host) = hostname::get()
        && let Some(s) = host.to_str()
        && !s.is_empty()
        && s != "(none)"
    {
        push_dns(s, &mut sans);
    }
    // 本地域名（NIS 域名，getdomainname；仅 Unix——C 版同款来源，Windows 无此概念）
    if let Some(dom) = local_domain
        && !dom.is_empty()
        && dom != "(none)"
    {
        push_dns(dom, &mut sans);
    }
    // 用户追加的自定义条目（对齐 C 版 append_san；支持逗号分隔多个）。
    // 值是合法 IP 时写入 IP Address 类型（客户端按 IP 访问时才匹配），否则按 DNS 名。
    if let Some(appended) = append_san {
        for entry in appended.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let san = match entry.parse::<std::net::IpAddr>() {
                Ok(ip) => rcgen::SanType::IpAddress(ip),
                Err(_) => match rcgen::Ia5String::try_from(entry) {
                    Ok(name) => rcgen::SanType::DnsName(name),
                    Err(_) => continue,
                },
            };
            if !sans.contains(&san) {
                sans.push(san);
            }
        }
    }

    // 全部网卡地址（v4/v6）：客户端用 IP 访问时证书也匹配；回环与链路本地无意义
    if let Ok(interfaces) = local_ip_address::list_afinet_netifas() {
        for (_, ip) in interfaces {
            let ip = match ip {
                std::net::IpAddr::V4(v4) => IpAddr::V4(v4),
                std::net::IpAddr::V6(v6) => {
                    let is_link_local = v6.segments()[0] & 0xffc0 == 0xfe80;
                    if v6.is_loopback() || is_link_local {
                        continue;
                    }
                    IpAddr::V6(v6)
                }
            };
            if ip.is_loopback() {
                continue;
            }
            let san = rcgen::SanType::IpAddress(ip);
            if !sans.contains(&san) {
                sans.push(san);
            }
        }
    }

    sans
}

/// 本地域名（NIS 域名，对齐 C 版 getdomainname）。仅 Unix；Windows 返回 None。
#[cfg(unix)]
fn local_nis_domain() -> Option<String> {
    let mut buf = vec![0u8; 256];
    // 长度参数类型因平台而异：Linux 是 size_t(usize)，Apple/BSD 是 c_int(i32)
    #[cfg(target_vendor = "apple")]
    let len = buf.len() as libc::c_int;
    #[cfg(not(target_vendor = "apple"))]
    let len = buf.len();
    let ret = unsafe { libc::getdomainname(buf.as_mut_ptr() as *mut libc::c_char, len) };
    if ret != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let s = String::from_utf8_lossy(&buf[..end]).trim().to_string();
    if s.is_empty() || s == "(none)" {
        None
    } else {
        Some(s)
    }
}

#[cfg(not(unix))]
fn local_nis_domain() -> Option<String> {
    None
}

fn ca_params() -> rcgen::CertificateParams {
    let mut params = rcgen::CertificateParams::new(vec![]).expect("empty SAN is always valid");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "SmartDNS Edge Root CA");
    params.not_after =
        time::OffsetDateTime::now_utc() + time::Duration::days(ROOT_CA_VALIDITY_DAYS);
    params
}

fn server_params(sans: &[rcgen::SanType], days: i64) -> rcgen::CertificateParams {
    let mut params = rcgen::CertificateParams::new(vec![]).expect("empty SAN is always valid");
    params.subject_alt_names = sans.to_vec();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "SmartDNS Edge");
    params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(days);
    params
}

/// 🔐 编号 47：以最小权限创建并写入私钥文件。
///
/// 原来用 `std::fs::write` 创建（权限取 `0o666 & !umask`，典型 0644），写完再
/// `set_permissions(0o400)` —— 从写入完成到 chmod 之间，同机任意用户都能读到私钥。
/// 根 CA 私钥有效期 10 年、可签发任意服务器证书，这个窗口不能留。
///
/// 现在在 `open` 时就指定 `0o600`（创建即生效，没有窗口），写完再收紧到 `0o400`，
/// 并**检查 chmod 的返回值** —— 失败必须让用户知道，而不是静默留一个 0644 的私钥。
#[cfg(unix)]
fn write_private_key(path: &std::path::Path, contents: &str) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("create private key {}: {e}", path.display()))?;
    file.write_all(contents.as_bytes())
        .map_err(|e| format!("write private key {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("sync private key {}: {e}", path.display()))?;
    drop(file);

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400)).map_err(|e| {
        format!(
            "restrict permissions of private key {}: {e}",
            path.display()
        )
    })?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private_key(path: &std::path::Path, contents: &str) -> Result<(), String> {
    // Windows 用 ACL 而非 umask 位，本项修复针对 Unix 的 umask 语义，此处保持原行为。
    std::fs::write(path, contents).map_err(|e| format!("write private key {}: {e}", path.display()))
}

/// `bind-cert-validity-days` 的上限：100 年。
///
/// 🔐 编号 58：字段是 `Option<u64>`，原来两处都用 `as i64` 转换 ——
/// `u64::MAX as i64` 变成 -1，传给 rcgen 就是"立即过期"的证书，而配置自检照样通过。
/// 这里用 `i64::try_from` 并在越界时夹取 + 告警。
pub const MAX_CERT_VALIDITY_DAYS: i64 = 36500;

/// 把配置里的有效天数转成 rcgen 要的 `i64`。
///
/// 🔐 编号 7：`0` 不再当合法值 —— 它会让证书 `not_after = 现在 + 0 天`（生成即过期，
/// 客户端校验必然失败），而配置自检照样通过。
/// 现在 `0` 与「超出上限」同一口径：告警并按默认值 `DEFAULT_VALIDITY_DAYS`（390 天）处理；
/// 超出上限仍夹到 `MAX_CERT_VALIDITY_DAYS`（36500 天）。
pub fn validity_days_to_i64(days: u64) -> i64 {
    match i64::try_from(days) {
        Ok(v) if (MIN_CERT_VALIDITY_DAYS..=MAX_CERT_VALIDITY_DAYS).contains(&v) => v,
        Ok(0) => {
            crate::log::warn!(
                "the value 0 of bind-cert-validity-days is not valid (must be {MIN_CERT_VALIDITY_DAYS}..={MAX_CERT_VALIDITY_DAYS}); {DEFAULT_VALIDITY_DAYS} days is applied"
            );
            DEFAULT_VALIDITY_DAYS
        }
        _ => {
            crate::log::warn!(
                "the value {days} of bind-cert-validity-days is out of range; {MAX_CERT_VALIDITY_DAYS} days (100 years) is applied"
            );
            MAX_CERT_VALIDITY_DAYS
        }
    }
}

/// 编号 8：服务器证书的**最终生效**有效期天数。
///
/// 根 CA 的有效期固定 `ROOT_CA_VALIDITY_DAYS`（3650 天）；服务器证书若比签发它的 CA 还晚过期，
/// 按 RFC 5280 §6.1.3 的路径校验客户端会判整条链无效（自签 HTTPS/DoH/DoQ 连不上），
/// 所以这里先按 `bind-cert-validity-days` 的既有口径把原始值规范到 1..=36500（0 回退 390），
/// 再把它夹到根 CA 的有效期，并告知用户。
pub fn effective_server_validity_days(requested: Option<u64>) -> i64 {
    let days = match requested {
        Some(days) => validity_days_to_i64(days),
        None => DEFAULT_VALIDITY_DAYS,
    };
    if days > ROOT_CA_VALIDITY_DAYS {
        crate::log::warn!(
            "bind-cert-validity-days is {days} days, longer than the root CA validity ({ROOT_CA_VALIDITY_DAYS} days); \
             {ROOT_CA_VALIDITY_DAYS} days is applied so clients can verify the chain"
        );
        ROOT_CA_VALIDITY_DAYS
    } else {
        days
    }
}

/// `bind-cert-generate` 三态语义的唯一判定出口。
///
/// * `auto`（未配置，`None`）：证书与私钥路径**都**未配置时才生成；
/// * `yes`（`Some(true)`）：强制生成；
/// * `no`（`Some(false)`）：不生成。
///
/// 🔐 编号 4：降权前（`ensure_cert_for_binds`）与监听侧（`create_cert_resolver`）以前各写一套
/// 条件（前者不看 `yes`、也不看全局证书路径），同「配齐证书 + 写 yes」时两边结论相反：
/// 降权前不生成，降权后监听侧才去生成（通常无写权限而失败，或自签证书覆盖用户证书）。
/// 两处都调用本函数，不再分叉。
pub fn should_generate(has_cert: bool, has_key: bool, generate: Option<bool>) -> bool {
    if generate == Some(false) {
        return false;
    }
    (!has_cert && !has_key) || generate == Some(true)
}

/// 生成自签证书链。文件已存在时直接返回（幂等，不覆盖用户文件）。
/// `root_key_path` 缺省取私钥同目录的 root-ca.key（对齐 C 版）。
pub fn generate_self_signed_chain(
    cert_path: &Path,
    key_path: &Path,
    root_key_path: Option<&Path>,
    server_name: Option<&str>,
    append_san: Option<&str>,
    validity_days: Option<i64>,
) -> Result<(), String> {
    if cert_path.exists() && key_path.exists() {
        return Ok(());
    }

    let root_key_path = match root_key_path {
        Some(p) => p.to_path_buf(),
        None => key_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("root-ca.key"),
    };

    // 根 CA：私钥已存在则复用（客户端信任库里的旧 CA 保持有效），否则新生成
    let (ca_kp, ca_cert) = if root_key_path.exists() {
        let pem = std::fs::read_to_string(&root_key_path)
            .map_err(|e| format!("read root CA key {}: {e}", root_key_path.display()))?;
        let kp = rcgen::KeyPair::from_pem(&pem).map_err(|e| format!("parse root CA key: {e}"))?;
        let cert = ca_params()
            .self_signed(&kp)
            .map_err(|e| format!("self-sign root CA: {e}"))?;
        (kp, cert)
    } else {
        let kp = rcgen::KeyPair::generate().map_err(|e| format!("generate root CA key: {e}"))?;
        let cert = ca_params()
            .self_signed(&kp)
            .map_err(|e| format!("self-sign root CA: {e}"))?;
        if let Some(parent) = root_key_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        write_private_key(&root_key_path, &kp.serialize_pem())?;
        info!("generated root CA key: {}", root_key_path.display());
        (kp, cert)
    };

    // 编号 8：夹取放在这里，保证任何调用方（包括监听侧兜底的生成路径）都绕不过。
    // 参数仍是 `Option<i64>`（既有调用点已按 `validity_days_to_i64` 换算），
    // 这里转回原始天数口径交给唯一生效函数重新校验并夹取。
    let requested_days = validity_days.map(|days| u64::try_from(days).unwrap_or(0));
    let days = effective_server_validity_days(requested_days);
    let server_kp = rcgen::KeyPair::generate().map_err(|e| format!("generate server key: {e}"))?;
    let local_domain = local_nis_domain();
    let server_cert = server_params(
        &collect_san(server_name, local_domain.as_deref(), append_san),
        days,
    )
    .signed_by(&server_kp, &ca_cert, &ca_kp)
    .map_err(|e| format!("sign server certificate: {e}"))?;

    if let Some(parent) = key_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // 证书文件：服务器证书 + CA 证书两条（对齐 C 版，客户端可直接导入 CA 段）
    let cert_pem = format!("{}{}", server_cert.pem(), ca_cert.pem());
    std::fs::write(cert_path, cert_pem).map_err(|e| format!("write certificate: {e}"))?;
    write_private_key(key_path, &server_kp.serialize_pem())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // 🔐 编号 47：证书是公开内容，权限不对不影响安全、只影响可读性，
        // 因此失败只记 warn，不像私钥那样直接返回错误。
        if let Err(err) =
            std::fs::set_permissions(cert_path, std::fs::Permissions::from_mode(0o444))
        {
            crate::log::warn!(
                "cannot restrict the permissions of the generated certificate {}: {err}",
                cert_path.display()
            );
        }
    }

    info!(
        "generated self-signed certificate (valid {} days): cert={}, key={} ; \
         to enable full TLS verification, import the CA section into the client trust store",
        days,
        cert_path.display(),
        key_path.display()
    );
    Ok(())
}

/// 汇总自动生成证书所用的 SAN 输入，返回 `(全局 server-name, 追加 SAN 串)`。
///
/// 追加 SAN 串保留用户原有的 `bind-cert-san` 条目，并追加上所有加密监听
/// （TLS/HTTPS/H3/QUIC）各自的 `-server-name`。监听名按与全局 `server-name`
/// 相同的规则处理：去尾部根点（`trim_end_matches('.')`）、忽略空串；重复项由
/// `collect_san` 合并，避免重复写入 SAN。
///
/// 降权前的 `ensure_cert_for_binds` 与监听侧的 `create_cert_resolver` 共用本函数，
/// 保证两条生成路径给出完全一致的 SAN。
pub fn certificate_san_inputs(
    cfg: &crate::dns_conf::RuntimeConfig,
) -> (Option<String>, Option<String>) {
    let global_server_name = {
        let name = cfg.server_name().to_string();
        let name = name.trim_end_matches('.');
        if name.is_empty() {
            None
        } else {
            Some(name.to_string())
        }
    };

    // `bind-cert-san` 保持原有条目与顺序不变（只增不减）；
    // 各加密监听行上的 `-server-name` 作为额外条目追加到末尾。
    let mut append_san = cfg.bind_cert_san.clone();
    let mut listener_names: Vec<String> = Vec::new();
    for bind in cfg.binds() {
        let ssl = match bind {
            crate::config::BindAddrConfig::Tls(x) => &x.ssl_config,
            crate::config::BindAddrConfig::Https(x) => &x.ssl_config,
            crate::config::BindAddrConfig::H3(x) => &x.ssl_config,
            crate::config::BindAddrConfig::Quic(x) => &x.ssl_config,
            _ => continue,
        };
        let Some(name) = ssl.server_name.as_deref() else {
            continue;
        };
        let name = name.trim_end_matches('.');
        if name.is_empty()
            || listener_names
                .iter()
                .any(|existing| existing.as_str() == name)
        {
            continue;
        }
        listener_names.push(name.to_string());
    }
    append_san.extend(listener_names);

    let append_san = if append_san.is_empty() {
        None
    } else {
        Some(append_san.join(","))
    };

    (global_server_name, append_san)
}

/// 🔐 P2-1：启动早期（降权之前）检查并生成自签证书。
///
/// 为什么必须在降权前：程序启动后会把运行身份切到 nobody（`user nobody` 配置或默认），
/// 生成目录（配置文件所在目录）往往只有 root 可写——降权后生成会 Permission denied
/// （WSL 真机实测暴露）。C 版同样在降权前生成（smartdns.c 的启动序列）。
///
/// 判定：存在 TLS/HTTPS/H3/QUIC 监听，且任一监听满足 `should_generate(...)`
/// → 生成到 conf_dir/smartdns-cert.pem 与 conf_dir/smartdns-key.pem。
/// 与监听侧 `create_cert_resolver` 共用同一判定（编号 4，含全局证书路径的 fallback）。
pub fn ensure_cert_for_binds(
    cfg: &crate::dns_conf::RuntimeConfig,
    target_uid: Option<u32>,
    target_gid: Option<u32>,
) {
    let generate = cfg.bind_cert_generate;
    let has_tls_bind = cfg.binds().iter().any(|b| {
        matches!(
            b,
            crate::config::BindAddrConfig::Tls(_)
                | crate::config::BindAddrConfig::Https(_)
                | crate::config::BindAddrConfig::H3(_)
                | crate::config::BindAddrConfig::Quic(_)
        )
    });
    if !has_tls_bind {
        return;
    }
    let global_cert = cfg.bind_cert_file().is_some();
    let global_key = cfg.bind_cert_key_file().is_some();
    let need_generate = cfg.binds().iter().any(|b| {
        let ssl = match b {
            crate::config::BindAddrConfig::Tls(x) => Some(&x.ssl_config),
            crate::config::BindAddrConfig::Https(x) => Some(&x.ssl_config),
            crate::config::BindAddrConfig::H3(x) => Some(&x.ssl_config),
            crate::config::BindAddrConfig::Quic(x) => Some(&x.ssl_config),
            _ => None,
        };
        match ssl {
            Some(ssl) => {
                let has_cert = ssl.certificate.is_some() || global_cert;
                let has_key = ssl.certificate_key.is_some() || global_key;
                should_generate(has_cert, has_key, generate)
            }
            None => false,
        }
    });
    if !need_generate {
        return;
    }

    let cert_dir = cfg
        .conf_dir()
        .map(|d| d.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let cert_path = cert_dir.join("smartdns-cert.pem");
    let key_path = cert_dir.join("smartdns-key.pem");
    // 已存在（上次启动生成过）就不重复
    if cert_path.exists() && key_path.exists() {
        return;
    }

    // 两条生成路径共用：全局 server-name + 所有加密监听的 -server-name。
    let (server_name, append_san) = certificate_san_inputs(cfg);

    let validity_days = Some(effective_server_validity_days(cfg.bind_cert_validity_days));
    let root_key = cfg.bind_cert_root_key_file.as_deref();
    if let Err(err) = generate_self_signed_chain(
        &cert_path,
        &key_path,
        root_key,
        server_name.as_deref(),
        append_san.as_deref(),
        validity_days,
    ) {
        crate::log::error!("failed to generate a self-signed certificate: {err}");
        return;
    }

    // 🔐 对齐 C 版（smartdns.c:459-467 的 chown）：私钥收紧到 0400 后，运行身份（降权目标）
    // 必须能读——否则降权后监听加载私钥 Permission denied（WSL 真机实测暴露）。
    // 生成文件所有权移交给降权目标用户。
    if let (Some(uid), Some(gid)) = (target_uid, target_gid) {
        #[cfg(unix)]
        {
            for path in [&cert_path, &key_path] {
                let _ = std::os::unix::fs::chown(path, Some(uid), Some(gid));
            }
        }
        let _ = (uid, gid);
    }
}

#[cfg(all(test, unix))]
mod permission_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    /// 🔐 编号 47：私钥必须以 0400 落盘，证书以 0444。
    #[test]
    fn private_key_is_written_with_restrictive_permissions() {
        let dir = std::env::temp_dir().join(format!("smartdns-certperm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let cert = dir.join("server.crt");
        let key = dir.join("server.key");
        let root_key = dir.join("root-ca.key");

        generate_self_signed_chain(
            &cert,
            &key,
            Some(&root_key),
            Some("localhost"),
            None,
            Some(1),
        )
        .expect("certificate generation must succeed");

        let key_mode = std::fs::metadata(&key).unwrap().permissions().mode() & 0o777;
        assert_eq!(key_mode, 0o400, "私钥必须是 0400，实际 {key_mode:o}");

        let root_mode = std::fs::metadata(&root_key).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            root_mode, 0o400,
            "根 CA 私钥必须是 0400，实际 {root_mode:o}"
        );

        let cert_mode = std::fs::metadata(&cert).unwrap().permissions().mode() & 0o777;
        assert_eq!(cert_mode, 0o444, "证书必须是 0444，实际 {cert_mode:o}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod validity_tests {
    use super::*;

    #[test]
    fn validity_days_beyond_the_cap_are_clamped() {
        assert_eq!(validity_days_to_i64(390), 390);
        assert_eq!(validity_days_to_i64(36500), 36500);
        assert_eq!(validity_days_to_i64(36501), 36500);
        assert_eq!(validity_days_to_i64(u64::MAX), 36500);
    }

    /// 🔐 编号 7：`bind-cert-validity-days 0` 生成立即过期证书 —— 改为告警并夹到默认 390 天。
    #[test]
    fn validity_days_zero_falls_back_to_default() {
        assert_eq!(validity_days_to_i64(0), DEFAULT_VALIDITY_DAYS);
        assert_eq!(DEFAULT_VALIDITY_DAYS, 390);
    }

    /// 编号 8：服务器证书有效期不得超过根 CA（否则路径校验会判整条链无效）。
    #[test]
    fn server_validity_is_clamped_to_root_ca_validity() {
        // 3650 以内原样
        assert_eq!(effective_server_validity_days(Some(1)), 1);
        assert_eq!(effective_server_validity_days(Some(390)), 390);
        assert_eq!(effective_server_validity_days(Some(3650)), 3650);
        // 超过根 CA 有效期 → 夹到 3650
        assert_eq!(effective_server_validity_days(Some(5000)), 3650);
        assert_eq!(effective_server_validity_days(Some(36500)), 3650);
        assert_eq!(effective_server_validity_days(Some(36501)), 3650);
        assert_eq!(effective_server_validity_days(Some(u64::MAX)), 3650);
        // 0 → 回退默认 390（既有行为）
        assert_eq!(effective_server_validity_days(Some(0)), 390);
        // 未配置 → 默认 390
        assert_eq!(effective_server_validity_days(None), 390);
    }
}

#[cfg(test)]
mod generate_decision_tests {
    use super::*;

    #[test]
    fn should_generate_matches_the_documented_three_state_semantics() {
        // auto（None）：两者都缺失才生成
        assert!(should_generate(false, false, None));
        assert!(!should_generate(true, false, None));
        assert!(!should_generate(false, true, None));
        assert!(!should_generate(true, true, None));
        // yes：强制生成
        assert!(should_generate(true, true, Some(true)));
        assert!(should_generate(false, false, Some(true)));
        // no：不生成
        assert!(!should_generate(false, false, Some(false)));
        assert!(!should_generate(true, true, Some(false)));
    }
}

#[cfg(test)]
mod ensure_cert_tests {
    use super::*;

    /// 🔐 编号 4：配齐证书路径 + `bind-cert-generate yes` 时，降权前必须生成。
    ///
    /// 修复前 `ensure_cert_for_binds` 只看「证书或私钥有没有配」，不看 `yes`，配齐了直接 return；
    /// 修复后它用 `should_generate`，`yes` 时照样生成。
    #[test]
    fn ensure_cert_for_binds_generates_when_forced_with_paths_configured() {
        let dir = std::env::temp_dir().join(format!("smartdns-cert-forced-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("smartdns.conf");
        std::fs::write(
            &conf,
            concat!(
                "bind-tls 127.0.0.1:0 -ssl-certificate cert.pem -ssl-certificate-key key.pem\n",
                "bind-cert-generate yes\n",
            ),
        )
        .unwrap();

        let cfg = crate::dns_conf::RuntimeConfig::load(Some(dir.clone()), Some(&conf));
        ensure_cert_for_binds(&cfg, None, None);

        assert!(
            dir.join("smartdns-cert.pem").exists() && dir.join("smartdns-key.pem").exists(),
            "配齐证书路径并写 bind-cert-generate yes 时，降权前必须生成证书"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 🔐 编号 4 对照：配齐证书路径、未写 `bind-cert-generate`（auto）时不得自动生成。
    #[test]
    fn ensure_cert_for_binds_does_not_generate_when_paths_configured_auto() {
        let dir = std::env::temp_dir().join(format!("smartdns-cert-auto-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("smartdns.conf");
        std::fs::write(
            &conf,
            "bind-tls 127.0.0.1:0 -ssl-certificate cert.pem -ssl-certificate-key key.pem\n",
        )
        .unwrap();

        let cfg = crate::dns_conf::RuntimeConfig::load(Some(dir.clone()), Some(&conf));
        ensure_cert_for_binds(&cfg, None, None);

        assert!(
            !dir.join("smartdns-cert.pem").exists() && !dir.join("smartdns-key.pem").exists(),
            "配齐证书路径且未写 bind-cert-generate 时，auto 语义不得自动生成证书"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 从 PEM 中取出第一张证书（服务器证书）的 SAN 扩展值（DER）。
    fn san_extension_der(cert_pem: &str) -> Vec<u8> {
        let mut reader = cert_pem.as_bytes();
        let certs = rustls_pemfile::certs(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .expect("证书文件必须是合法 PEM");
        let der: &[u8] = certs.first().expect("证书文件必须包含服务器证书").as_ref();

        // subjectAltName 扩展 OID：2.5.29.17
        const SAN_OID: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];
        let oid_pos = der
            .windows(SAN_OID.len())
            .position(|window| window == SAN_OID)
            .expect("服务器证书必须包含 SAN 扩展");

        let mut rest = &der[oid_pos + SAN_OID.len()..];
        // critical 缺省为 false（不编码）；若存在则跳过 BOOLEAN TLV。
        if rest.first() == Some(&0x01) {
            rest = &rest[3..];
        }
        assert_eq!(rest.first(), Some(&0x04), "SAN 扩展值应为 OCTET STRING");
        let len_byte = *rest.get(1).expect("SAN 扩展值必须带 DER 长度");
        let (header_len, value_len) = if len_byte & 0x80 == 0 {
            (2usize, usize::from(len_byte))
        } else {
            let count = usize::from(len_byte & 0x7f);
            let mut value_len = 0usize;
            for byte in &rest[2..2 + count] {
                value_len = (value_len << 8) | usize::from(*byte);
            }
            (2 + count, value_len)
        };
        rest[header_len..header_len + value_len].to_vec()
    }

    /// 断言 SAN 扩展的 GeneralNames 中含指定 dNSName（`[2] IA5String`）。
    fn san_contains_dns_name(san_der: &[u8], name: &str) -> bool {
        let len = u8::try_from(name.len()).expect("测试域名长度应适合单字节 DER 长度");
        let mut needle = vec![0x82, len];
        needle.extend_from_slice(name.as_bytes());
        san_der.windows(needle.len()).any(|window| window == needle)
    }

    /// 两个不同加密监听各自配置的 `-server-name` 都必须进入共享自签证书的 SAN。
    #[test]
    fn ensure_cert_for_binds_puts_every_listener_server_name_in_cert_san() {
        let dir = std::env::temp_dir().join(format!(
            "smartdns-cert-listener-names-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("smartdns.conf");
        std::fs::write(
            &conf,
            concat!(
                // 两个监听须用不同 sock_addr：配置构建阶段按地址去重 TCP 类监听，
                // 同为 127.0.0.1:0 时先写的 bind-tls 会被移除。
                "bind-tls 127.0.0.1:853 -server-name tls.example.com\n",
                "bind-https 127.0.0.1:8443 -server-name doh.example.com\n",
            ),
        )
        .unwrap();

        let cfg = crate::dns_conf::RuntimeConfig::load(Some(dir.clone()), Some(&conf));
        ensure_cert_for_binds(&cfg, None, None);

        let pem = std::fs::read_to_string(dir.join("smartdns-cert.pem"))
            .expect("ensure_cert_for_binds 应生成 smartdns-cert.pem");
        let san = san_extension_der(&pem);
        assert!(
            san_contains_dns_name(&san, "tls.example.com"),
            "SAN 中缺少 bind-tls 行的 -server-name"
        );
        assert!(
            san_contains_dns_name(&san, "doh.example.com"),
            "SAN 中缺少 bind-https 行的 -server-name"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 全局 `server-name` 继续保留；监听名去尾部根点并追加到原 `bind-cert-san` 之后。
    #[test]
    fn certificate_san_inputs_keeps_global_name_and_normalizes_listener_names() {
        let dir =
            std::env::temp_dir().join(format!("smartdns-cert-san-inputs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("smartdns.conf");
        std::fs::write(
            &conf,
            concat!(
                "server-name global.example.com\n",
                "bind-cert-san custom.example.com\n",
                "bind-tls 127.0.0.1:853 -server-name tls.example.com.\n",
                "bind-https 127.0.0.1:8443 -server-name doh.example.com\n",
            ),
        )
        .unwrap();

        let cfg = crate::dns_conf::RuntimeConfig::load(Some(dir.clone()), Some(&conf));
        let (global_server_name, append_san) = certificate_san_inputs(&cfg);
        assert_eq!(global_server_name.as_deref(), Some("global.example.com"));
        assert_eq!(
            append_san.as_deref(),
            Some("custom.example.com,tls.example.com,doh.example.com")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
