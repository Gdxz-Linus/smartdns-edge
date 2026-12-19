use crate::libdns::{
    Protocol::{self, *},
    ProtocolDefaultPort,
    proto::http::DEFAULT_DNS_QUERY_PATH,
};
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::{collections::BTreeMap, ops::Deref};
use std::{net::SocketAddr, string::ToString};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};
pub use url::Host;
use url::Url;

/// alias: google、cloudflare、quad9             => not support yet
/// udp://8.8.8.8 or 8.8.8.8 or [240e:1f:1::1]  => DNS over UDP
/// tcp://8.8.8.8:53                            => DNS over TCP
/// tls://8.8.8.8:853                           => DoT:  DNS over TLS
/// quic://8.8.8.8:853                          => DoT:  DNS over QUIC
/// https://1.1.1.1/dns-query                   => DoH:  DNS over HTTPS
/// h3://1.1.1.1/dns-query                      => DoH3: DNS over HTTP/3
/// system                                      => Use system nameservers
/// dhcp://system                               => Use system nameservers
/// dhcp                                        => Use nameservers from DHCP
/// dhcp://en0                                  => Use nameservers from DHCP on interface en0
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DnsUrl {
    name: Arc<str>,
    proto: ProtocolConfig,
    host: Host,
    port: Option<u16>,
    params: Params,
    options: Params,
}

impl DnsUrl {
    fn default() -> Self {
        Self {
            name: Default::default(),
            proto: Default::default(),
            host: Host::Ipv4(Ipv4Addr::UNSPECIFIED),
            port: Default::default(),
            params: Default::default(),
            options: Default::default(),
        }
    }
    /// The server name to use in the TLS handshake.
    pub fn name(&self) -> &Arc<str> {
        &self.name
    }
    pub fn proto(&self) -> &ProtocolConfig {
        &self.proto
    }
    pub fn host(&self) -> &Host {
        &self.host
    }
    pub fn port(&self) -> u16 {
        self.port.unwrap_or_else(|| self.proto.default_port())
    }

    pub fn path(&self) -> Option<&str> {
        match self.proto() {
            #[cfg(feature = "dns-over-https")]
            ProtocolConfig::Https { path, .. } => Some(path),
            #[cfg(feature = "dns-over-h3")]
            ProtocolConfig::H3 { path, .. } => Some(path),
            _ => None,
        }
    }

    /// 🔐 Q15 `-http-host`：DoH（https/h3）请求头里的 Host。
    ///
    /// 与 TLS 的 SNI 名字是**两件事**：SNI 用 `host()` / `-host-name`，请求头用这个。
    /// 没配就返回 `None`，由调用方按"与 SNI 名字一致"处理（原行为）。
    pub fn http_host(&self) -> Option<Arc<str>> {
        self.get_param::<String>("http_host")
            .map(|host| Arc::from(host.as_str()))
    }

    pub fn set_http_host<N: Into<Arc<str>>>(&mut self, host: N) {
        self.set_param("http_host", host.into().as_ref())
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self.host() {
            Host::Domain(_) => None,
            Host::Ipv4(ip) => Some(ip.to_owned().into()),
            Host::Ipv6(ip) => Some(ip.to_owned().into()),
        }
        .or_else(|| self.get_param::<IpAddr>("ip"))
    }

    pub fn has_ip(&self) -> bool {
        use ProtocolConfig::*;
        matches!(self.proto(), System | Dhcp { .. }) || self.ip().is_some()
    }

    pub fn set_name<N: Into<Arc<str>>>(&mut self, name: N) {
        self.name = name.into();
    }

    pub fn set_proto<P: Into<ProtocolConfig>>(&mut self, proto: P) {
        self.proto = proto.into();
    }

    pub fn set_ip(&mut self, ip: IpAddr) {
        self.set_param("ip", ip);
    }

    pub fn set_port(&mut self, port: u16) {
        self.port = Some(port);
    }

    pub fn set_host(&mut self, host: &str) {
        match self.host {
            Host::Ipv4(ipv4_addr) => self.set_ip(ipv4_addr.into()),
            Host::Ipv6(ipv6_addr) => self.set_ip(ipv6_addr.into()),
            Host::Domain(_) => (),
        }
        self.host = Host::Domain(host.to_string());
        self.set_name(host);
    }
}

#[derive(Debug)]
pub enum DnsUrlParseErr {
    ParseError(String),
    ProtocolNotSupport(String),
    HostUnspecified,
}

impl FromStr for DnsUrl {
    type Err = DnsUrlParseErr;

    fn from_str(url: &str) -> Result<Self, Self::Err> {
        // 🔐 P3-6：不对整条 URL 做小写化。
        // scheme 与域名的大小写规范化由下面的 Url::parse 完成（RFC 3986：scheme/host
        // 不区分大小写，parse 后统一小写；path 是大小写敏感的，必须原样保留——
        // DoH 服务器可能区分 /dns-query 与 /DNS-QUERY 两个端点）。
        // 原实现整条 to_lowercase 会把用户写的 DoH 路径改写错。
        // system / dhcp 这两个裸关键字仍需大小写宽容，单独匹配。
        let trimmed = url.trim();
        if trimmed.eq_ignore_ascii_case("system") {
            let url = trimmed.to_lowercase();
            return Ok(Self {
                name: url.clone().into(),
                proto: ProtocolConfig::System,
                host: Host::Domain(url),
                ..Self::default()
            });
        }
        if trimmed.eq_ignore_ascii_case("dhcp") {
            let url = trimmed.to_lowercase();
            return Ok(Self {
                name: url.clone().into(),
                proto: ProtocolConfig::Dhcp {
                    interface: Default::default(),
                },
                host: Host::Domain(url),
                ..Self::default()
            });
        }
        let mut url = trimmed.to_string();
        if !url.contains("://") {
            url.insert_str(0, "udp://")
        }

        let is_endwith_slash = url.ends_with('/');

        let url = Url::parse(url.as_str())?;

        let host = url.host();
        let port = url.port();

        let host = match host {
            Some(host) => {
                let mut host = host.to_owned();
                if let Host::Domain(ref domain) = host
                    && let Ok(ip) = IpAddr::from_str(domain)
                {
                    host = match ip {
                        IpAddr::V4(ip) => Host::Ipv4(ip),
                        IpAddr::V6(ip) => Host::Ipv6(ip),
                    };
                }
                Some(host)
            }
            None => None,
        };

        let proto = match url.scheme() {
            proto @ "dhcp" => {
                return Ok(Self {
                    name: proto.into(),
                    proto: ProtocolConfig::Dhcp {
                        interface: host.map(|s| s.to_string().into()),
                    },
                    host: Host::Domain(proto.to_string()),

                    ..Self::default()
                });
            }
            "udp" => Udp,
            "tcp" => Tcp,
            "tls" => Tls,
            #[cfg(feature = "dns-over-https")]
            "https" => Https,
            #[cfg(feature = "dns-over-quic")]
            "quic" => Quic,
            #[cfg(feature = "dns-over-h3")]
            "h3" => H3,
            schema => return Err(DnsUrlParseErr::ProtocolNotSupport(schema.to_string())),
        };

        let Some(mut host) = host else {
            return Err(DnsUrlParseErr::HostUnspecified);
        };

        let mut params = Params::from(url.query().unwrap_or_default());

        let options = Params::from(url.fragment().unwrap_or_default());

        // 🔐 编号 24：握手名字（SNI / QUIC 的 server_name）不能带方括号 —— `url::Host` 的
        // Display 对 IPv6 输出 `[::1]`，TLS 的 `ServerName::try_from` 与 QUIC 的
        // `endpoint.connect` 都不认括号，导致 IPv6 字面量上游永远建不了连。
        // 这里只取「无括号的地址文本」；URL 展示（`Display`）仍走 `host`，保持带括号写法不变。
        let server_name: Arc<str> = if let Host::Domain(domain) = &host {
            Some(domain.to_string())
        } else {
            params.get("host").map(|s| s.to_string())
        }
        .unwrap_or_else(|| match &host {
            Host::Ipv4(ip) => ip.to_string(),
            Host::Ipv6(ip) => ip.to_string(),
            Host::Domain(domain) => domain.to_string(),
        })
        .into();

        let path = if url.path() == "" || (url.path() == "/" && !is_endwith_slash) {
            None
        } else {
            Some(url.path().to_string())
        };

        if let Some(domain) = params.del_param::<String>("host") {
            match host {
                Host::Ipv4(ipv4_addr) => params.set_param("ip", ipv4_addr),
                Host::Ipv6(ipv6_addr) => params.set_param("ip", ipv6_addr),
                _ => (),
            };
            host = Host::Domain(domain);
        }

        Ok(Self {
            name: server_name,
            proto: match proto {
                Udp => ProtocolConfig::Udp,
                Tcp => ProtocolConfig::Tcp,
                #[cfg(feature = "dns-over-tls")]
                Tls => ProtocolConfig::Tls,
                #[cfg(feature = "dns-over-https")]
                Https => ProtocolConfig::Https {
                    path: path
                        .unwrap_or_else(|| DEFAULT_DNS_QUERY_PATH.to_string())
                        .into(),
                    prefer: {
                        if options.is_set("h2") {
                            HttpsPrefer::H2
                        } else if options.is_set("h3") {
                            HttpsPrefer::H3
                        } else {
                            HttpsPrefer::Auto
                        }
                    },
                },
                #[cfg(feature = "dns-over-quic")]
                Quic => ProtocolConfig::Quic,
                #[cfg(feature = "dns-over-h3")]
                H3 => ProtocolConfig::H3 {
                    path: path
                        .unwrap_or_else(|| DEFAULT_DNS_QUERY_PATH.to_string())
                        .into(),
                    disable_grease: options.is_set("disable_grease"),
                },
                // 🔐 `Protocol` 是 hickory 的**非穷尽枚举**（`#[non_exhaustive]`），
                // 因此这个通配分支**必须保留**：hickory 将来新增协议变体时就会落到这里。
                // 原实现是 `unimplemented!()` —— 那会让"解析一个我们不认识的协议 URL"
                // 变成**请求路径上的 panic**。这里改为返回配置错误（本函数本来就返回 `Result`），
                // 用户看到的是"这个协议不支持"，而不是进程崩掉。
                _ => return Err(DnsUrlParseErr::ProtocolNotSupport(proto.to_string())),
            },
            host,
            port,
            params,
            options,
        })
    }
}

impl std::fmt::Display for DnsUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // schema
        write!(f, "{}", self.proto.to_str())?;

        match &self.proto {
            ProtocolConfig::System => return Ok(()),
            ProtocolConfig::Dhcp { interface } => {
                if let Some(interface) = interface {
                    write!(f, "://{interface}")?;
                }
                return Ok(());
            }
            _ => (),
        }

        // host
        write!(f, "://{}", self.host)?;

        // port

        if matches!(self.port, Some(port) if port != self.proto.default_port()) {
            write!(f, ":{}", self.port())?;
        }

        match &self.proto {
            ProtocolConfig::Https { path, .. } => {
                write!(f, "{path}")?;
            }
            ProtocolConfig::H3 { path, .. } => {
                write!(f, "{path}")?;
            }
            _ => (),
        }

        // query
        if !self.params.is_empty() {
            write!(f, "?{}", self.params)?;
        }

        // fragment
        if !self.options.is_empty() {
            write!(f, "#{}", self.options)?;
        }

        Ok(())
    }
}

impl From<url::ParseError> for DnsUrlParseErr {
    fn from(value: url::ParseError) -> Self {
        Self::ParseError(value.to_string())
    }
}

impl From<Ipv4Addr> for DnsUrl {
    #[inline]
    fn from(ip: Ipv4Addr) -> Self {
        ip.to_string().parse().unwrap()
    }
}

impl From<Ipv6Addr> for DnsUrl {
    #[inline]
    fn from(ip: Ipv6Addr) -> Self {
        format!("[{ip}]").parse().unwrap()
    }
}

impl From<IpAddr> for DnsUrl {
    #[inline]
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => ip.into(),
            IpAddr::V6(ip) => ip.into(),
        }
    }
}

impl From<SocketAddr> for DnsUrl {
    #[inline]
    fn from(addr: SocketAddr) -> Self {
        let mut v = match addr.ip() {
            IpAddr::V4(ip) => Self::from(ip),
            IpAddr::V6(ip) => Self::from(ip),
        };
        v.set_port(addr.port());

        v
    }
}

impl std::ops::Deref for DnsUrl {
    type Target = Params;

    fn deref(&self) -> &Self::Target {
        &self.params
    }
}

impl std::ops::DerefMut for DnsUrl {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.params
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for DnsUrl {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Self::from_str(&s).map_err(|_| serde::de::Error::custom(format!("{s:?}")))
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for DnsUrl {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let s = self.to_string();
        serializer.serialize_str(&s)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(deny_unknown_fields, rename_all = "snake_case", tag = "type")
)]
pub enum ProtocolConfig {
    #[default]
    Udp,
    Tcp,
    #[cfg(feature = "dns-over-tls")]
    Tls,
    #[cfg(feature = "dns-over-https")]
    Https {
        /// The path (or endpoint) to use for the DNS query.
        path: Arc<str>,
        prefer: HttpsPrefer,
    },
    #[cfg(feature = "dns-over-quic")]
    Quic,
    #[cfg(feature = "dns-over-h3")]
    H3 {
        /// The path (or endpoint) to use for the DNS query.
        path: Arc<str>,
        /// Whether to disable sending "grease"
        #[cfg_attr(feature = "serde", serde(default))]
        disable_grease: bool,
    },
    System,
    Dhcp {
        interface: Option<Arc<str>>,
    },
}

impl ProtocolConfig {
    /// Get the [`Protocol`] for this [`ProtocolConfig`].
    pub fn to_protocol(&self) -> Option<Protocol> {
        match self {
            ProtocolConfig::Udp => Some(Protocol::Udp),
            ProtocolConfig::Tcp => Some(Protocol::Tcp),
            #[cfg(feature = "dns-over-tls")]
            ProtocolConfig::Tls => Some(Protocol::Tls),
            #[cfg(feature = "dns-over-https")]
            ProtocolConfig::Https { .. } => Some(Protocol::Https),
            #[cfg(feature = "dns-over-quic")]
            ProtocolConfig::Quic => Some(Protocol::Quic),
            #[cfg(feature = "dns-over-h3")]
            ProtocolConfig::H3 { .. } => Some(Protocol::H3),
            _ => None,
        }
    }

    /**
     * Returns true if this is a datagram oriented protocol, e.g. UDP
     */
    pub fn is_datagram(&self) -> bool {
        matches!(self.to_protocol(), Some(p) if p.is_datagram())
    }

    /**
     * Is this an encrypted protocol, i.e. TLS or HTTPS
     */
    pub fn is_encrypted(&self) -> bool {
        matches!(self.to_protocol(), Some(p) if p.is_encrypted())
    }

    /**
     * Returns true if this is a stream oriented protocol, e.g. TCP
     */
    pub fn is_stream(&self) -> bool {
        matches!(self.to_protocol(), Some(p) if p.is_stream())
    }

    pub fn to_h3(&self) -> Option<Self> {
        if let Self::Https { path, prefer: _ } = self {
            Some(Self::H3 {
                path: path.clone(),
                disable_grease: false,
            })
        } else {
            None
        }
    }

    fn to_str(&self) -> &'static str {
        match self {
            ProtocolConfig::Udp => "udp",
            ProtocolConfig::Tcp => "tcp",
            #[cfg(feature = "dns-over-tls")]
            ProtocolConfig::Tls => "tls",
            #[cfg(feature = "dns-over-https")]
            ProtocolConfig::Https { .. } => "https",
            #[cfg(feature = "dns-over-quic")]
            ProtocolConfig::Quic => "quic",
            #[cfg(feature = "dns-over-h3")]
            ProtocolConfig::H3 { .. } => "h3",
            ProtocolConfig::System => "system",
            ProtocolConfig::Dhcp { .. } => "dhcp",
        }
    }
}

impl ProtocolDefaultPort for ProtocolConfig {
    fn default_port(&self) -> u16 {
        match self.to_protocol() {
            Some(p) => p.default_port(),
            None => 0,
        }
    }
}

impl PartialEq<Protocol> for ProtocolConfig {
    fn eq(&self, other: &Protocol) -> bool {
        matches!(self.to_protocol(), Some(p) if p == *other)
    }
}

impl From<Protocol> for ProtocolConfig {
    fn from(proto: Protocol) -> Self {
        match proto {
            Udp => Self::Udp,
            Tcp => Self::Tcp,
            #[cfg(feature = "dns-over-tls")]
            Tls => Self::Tls,
            #[cfg(feature = "dns-over-quic")]
            Quic => Self::Quic,

            #[cfg(feature = "dns-over-https")]
            Https => Self::Https {
                path: DEFAULT_DNS_QUERY_PATH.into(),
                prefer: Default::default(),
            },
            #[cfg(feature = "dns-over-h3")]
            H3 => Self::H3 {
                path: DEFAULT_DNS_QUERY_PATH.into(),
                disable_grease: Default::default(),
            },
            // 🔐 `Protocol` 是 hickory 的**非穷尽枚举**（`#[non_exhaustive]`），
            // 这个通配分支**必须保留**，且**确实可达**：`resolver.rs` 的 `set_proto(proto)`
            // 传的就是 `Protocol`，用户用 `resolve` 命令查一个 hickory 新增的协议时走到这里。
            //
            // 原实现是 `unimplemented!()` ⇒ 那种情况会**直接 panic**。
            // 这里改为安全兜底：退回 UDP（本项功能的语义只是"选哪种传输去做 DDNS/解析探测"，
            // 退回 UDP 与"这个协议我们还不认识"相比是明显更可取的降级），
            // 并留下告警，便于发现"hickory 又加了新协议"。
            // 采用的是与 `to_protocol()` 相同的取向：**不认识就安全处理，绝不 panic**。
            other => {
                crate::log::warn!(
                    "dns-url: unknown hickory protocol {other:?}, falling back to UDP"
                );
                Self::Udp
            }
        }
    }
}

#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(deny_unknown_fields, rename_all = "snake_case", tag = "type")
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HttpsPrefer {
    /// Automatically choose the best protocol available. This is the default.
    #[default]
    Auto,
    /// Prefer HTTP/2 over HTTP/3.
    H2,
    /// Prefer HTTP/3 over HTTP/2.
    H3,
}

impl std::fmt::Display for HttpsPrefer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            HttpsPrefer::Auto => "auto",
            HttpsPrefer::H2 => "h2",
            HttpsPrefer::H3 => "h3",
        };
        write!(f, "{s}",)?;
        Ok(())
    }
}

/// 🔐 第三部分第 2 条（上游 `-spki-pin`）：把用户写的 pin 解成 32 字节。
///
/// 和 C 版 `src/dns_client/client_tls.c:184` 的 `dns_client_spki_decode` 一个规矩：
/// base64 解码后**必须正好 32 字节**（SHA-256 的长度），否则这条 pin 不成立 ——
/// 宁可在读配置时就报错，也不要"配了却当成没配"（那正是这条问题的老毛病）。
pub fn decode_spki_pin(pin: &str) -> Result<[u8; 32], String> {
    let raw = base64::decode(pin.trim()).map_err(|err| format!("not valid base64: {err}"))?;
    let len = raw.len();

    <[u8; 32]>::try_from(raw).map_err(|_| {
        format!("decoded base64 is {len} bytes; it must be exactly 32 bytes (SHA-256 length)")
    })
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Hash)]
pub struct Params(BTreeMap<Arc<str>, Arc<str>>);

impl Params {
    pub fn get_param<T: FromStr>(&self, name: &str) -> Option<T> {
        self.0
            .get(name)
            .map(|v| T::from_str(v).ok())
            .unwrap_or_default()
    }

    pub fn set_param<T: ToString, N: Into<Arc<str>>>(&mut self, name: N, value: T) {
        *(self.0.entry(name.into()).or_default()) = value.to_string().into()
    }

    pub fn del_param<T: FromStr>(&mut self, name: &str) -> Option<T> {
        self.0
            .remove(name)
            .map(|v| T::from_str(v.deref()).ok())
            .unwrap_or_default()
    }

    /// 🔐 上游 `-spki-pin`：证书公钥（SPKI）DER 的 SHA-256，base64 编码（解码后正好 32 字节）。
    pub fn set_spki_pin(&mut self, pin: &str) {
        self.set_param("spki_pin", pin)
    }

    /// 🔐 配好的 pin（解码后的 32 字节）。没配、或写得不合法时返回 None（解析那一刻已报过错）。
    pub fn spki_pin(&self) -> Option<[u8; 32]> {
        decode_spki_pin(&self.get_param::<String>("spki_pin")?).ok()
    }

    pub fn is_set(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    pub fn set_sni_on(&mut self, value: bool) {
        self.set_param("sni", value)
    }

    pub fn set_sni_off(&mut self, value: bool) {
        self.set_param("sni", !value)
    }

    pub fn sni_on(&self) -> bool {
        !self.sni_off()
    }

    pub fn sni_off(&self) -> bool {
        self.get_param::<bool>("sni")
            .map(|v| !v)
            .or_else(|| self.get_param::<bool>("enable_sni").map(|v| !v))
            .unwrap_or(false)
    }

    pub fn ssl_verify(&self) -> bool {
        self.get_param("ssl_verify").unwrap_or(true)
    }

    pub fn set_ssl_verify(&mut self, verify: bool) {
        self.set_param("ssl_verify", verify)
    }
}

impl From<&str> for Params {
    fn from(value: &str) -> Self {
        Self(
            url::form_urlencoded::parse(value.as_bytes())
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        )
    }
}

impl std::fmt::Display for Params {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0.is_empty() {
            return Ok(());
        }
        let mut encoded = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in self.0.iter() {
            if v.is_empty() {
                encoded.append_key_only(k);
            } else {
                encoded.append_pair(k, v);
            }
        }
        write!(f, "{}", encoded.finish())?;
        Ok(())
    }
}

impl std::ops::Deref for Params {
    type Target = BTreeMap<Arc<str>, Arc<str>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
#[cfg(test)]
mod tests {

    use super::DnsUrl;
    use super::*;
    use crate::preset_ns::CLOUDFLARE;
    use std::ops::Deref;

    #[test]
    fn test_parse_udp() {
        let url = DnsUrl::from_str("8.8.8.8").unwrap();
        assert_eq!(url.proto, Protocol::Udp);
        assert_eq!(url.host.to_string(), "8.8.8.8");
        assert_eq!(url.port(), 53);
        assert_eq!(url.to_string(), "udp://8.8.8.8");
        assert!(url.ip().is_some());
    }

    #[test]
    fn test_parse_udp_1() {
        let url = DnsUrl::from_str("udp://8.8.8.8").unwrap();
        assert_eq!(url.proto, Protocol::Udp);
        assert_eq!(url.host().to_string(), "8.8.8.8");
        assert_eq!(url.port(), 53);
        assert_eq!(url.to_string(), "udp://8.8.8.8");
        assert!(url.ip().is_some());
    }

    #[test]
    fn test_parse_udp_2() {
        let url = DnsUrl::from_str("udp://1.1.1.1:8053").unwrap();
        assert_eq!(url.proto, Protocol::Udp);
        assert_eq!(url.host().to_string(), "1.1.1.1");
        assert_eq!(url.port(), 8053);
        assert_eq!(url.to_string(), "udp://1.1.1.1:8053");
        assert!(url.ip().is_some());
    }

    #[test]
    fn test_parse_udp_ipv6() {
        for ip in CLOUDFLARE.ips.iter().copied().map(DnsUrl::from) {
            assert!(ip.proto.is_datagram());
        }
    }

    #[test]
    fn test_parse_tcp() {
        let url = DnsUrl::from_str("tcp://8.8.8.8").unwrap();
        assert_eq!(url.proto, Protocol::Tcp);
        assert_eq!(url.host().to_string(), "8.8.8.8");
        assert_eq!(url.port(), 53);
        assert_eq!(url.to_string(), "tcp://8.8.8.8");
    }

    #[test]
    fn test_parse_tcp_1() {
        let url = DnsUrl::from_str("tcp://8.8.8.8:8053").unwrap();
        assert_eq!(url.proto, Protocol::Tcp);
        assert_eq!(url.host().to_string(), "8.8.8.8");
        assert_eq!(url.port(), 8053);
        assert_eq!(url.to_string(), "tcp://8.8.8.8:8053");
    }

    #[test]
    #[cfg(feature = "dns-over-tls")]
    fn test_parse_tls_1() {
        let url = DnsUrl::from_str("tls://8.8.8.8").unwrap();
        assert_eq!(url.proto, Protocol::Tls);
        assert_eq!(url.host().to_string(), "8.8.8.8");
        assert_eq!(url.port(), 853);
        assert_eq!(url.to_string(), "tls://8.8.8.8");
    }

    #[test]
    #[cfg(feature = "dns-over-tls")]
    fn test_parse_tls_2() {
        let url = DnsUrl::from_str("tls://8.8.8.8:953").unwrap();
        assert_eq!(url.proto, Protocol::Tls);
        assert_eq!(url.host().to_string(), "8.8.8.8");
        assert_eq!(url.port(), 953);
        assert_eq!(url.to_string(), "tls://8.8.8.8:953");
    }

    #[test]
    #[cfg(feature = "dns-over-tls")]
    fn test_parse_tls_3() {
        let url = DnsUrl::from_str("tls://8.8.8.8:953?host=dns.google").unwrap();
        assert_eq!(url.proto, Protocol::Tls);
        assert_eq!(url.name().as_ref(), "dns.google");
        assert_eq!(url.port(), 953);
        let ProtocolConfig::Tls = &url.proto else {
            panic!("expected tls protocol config")
        };

        assert_eq!(url.to_string(), "tls://dns.google:953?ip=8.8.8.8");
        assert_eq!(url.ip(), "8.8.8.8".parse().ok())
    }

    #[test]
    #[cfg(feature = "dns-over-https")]
    fn test_parse_https() {
        use std::ops::Deref;

        let url = DnsUrl::from_str("https://dns.google/dns-query").unwrap();
        assert_eq!(url.proto, Protocol::Https);
        assert_eq!(url.name().as_ref(), "dns.google");
        assert_eq!(url.port(), 443);
        let ProtocolConfig::Https { path, prefer } = &url.proto else {
            panic!("expected https protocol config")
        };

        assert_eq!(path.deref(), "/dns-query");
        assert_eq!(url.to_string(), "https://dns.google/dns-query");
        assert_eq!(*prefer, HttpsPrefer::Auto);
        assert!(url.ip().is_none());
    }

    /// 🔐 P3-6：DoH 路径大小写敏感，必须原样保留。
    /// scheme 与域名由 Url::parse 规范化（RFC 3986），path 不得被改写——
    /// 服务器可能区分 /dns-query 与 /DNS-QUERY 两个端点。
    #[test]
    #[cfg(feature = "dns-over-https")]
    fn test_parse_https_path_case_preserved() {
        use std::ops::Deref;

        // 大写 scheme + 大写域名 + 混合大小写路径：前两者规范化，路径原样
        let url = DnsUrl::from_str("HTTPS://DNS.Google/DNS-Query").unwrap();
        assert_eq!(url.proto, Protocol::Https);
        assert_eq!(url.name().as_ref(), "dns.google", "域名规范化为小写");
        let ProtocolConfig::Https { path, .. } = &url.proto else {
            panic!("expected https protocol config")
        };
        assert_eq!(
            path.deref(),
            "/DNS-Query",
            "DoH 路径必须原样保留，不得被小写化"
        );
    }

    #[test]
    #[cfg(feature = "dns-over-https")]
    fn test_parse_https_1() {
        use std::ops::Deref;

        let url = DnsUrl::from_str("https://dns.google/dns-query1#h2").unwrap();
        assert_eq!(url.proto, Protocol::Https);
        assert_eq!(url.name().to_string(), "dns.google");
        assert_eq!(url.port(), 443);

        let ProtocolConfig::Https { path, prefer } = &url.proto else {
            panic!("expected https protocol config")
        };

        assert_eq!(path.deref(), "/dns-query1");

        assert_eq!(url.to_string(), "https://dns.google/dns-query1#h2");
        assert_eq!(*prefer, HttpsPrefer::H2);
        assert!(url.ip().is_none());
    }

    #[test]
    #[cfg(feature = "dns-over-https")]
    fn test_parse_https_2() {
        let url = DnsUrl::from_str("https://dns.google").unwrap();

        assert_eq!(url.proto, Protocol::Https);
        assert_eq!(url.name().to_string(), "dns.google");
        assert_eq!(url.port(), 443);
        let ProtocolConfig::Https { path, prefer } = &url.proto else {
            panic!("expected https protocol config")
        };

        assert_eq!(path.deref(), "/dns-query");
        assert_eq!(url.to_string(), "https://dns.google/dns-query");
        assert!(url.ip().is_none());
        assert_eq!(*prefer, HttpsPrefer::Auto);
    }

    #[test]
    #[cfg(feature = "dns-over-quic")]
    fn test_parse_quic() {
        let url = DnsUrl::from_str("quic://dns.adguard-dns.com").unwrap();

        assert_eq!(url.proto, Protocol::Quic);
        assert_eq!(url.host().to_string(), "dns.adguard-dns.com");
        assert_eq!(url.port(), 853);

        assert_eq!(url.to_string(), "quic://dns.adguard-dns.com");
        assert!(url.ip().is_none());
    }

    #[test]
    #[cfg(feature = "dns-over-h3")]
    fn test_parse_h3() {
        let url = DnsUrl::from_str("h3://dns.adguard-dns.com#disable_grease").unwrap();

        assert_eq!(url.proto, Protocol::H3);
        assert_eq!(url.name().to_string(), "dns.adguard-dns.com");
        assert_eq!(url.port(), 443);
        let ProtocolConfig::H3 {
            path,
            disable_grease,
        } = &url.proto
        else {
            panic!("expected https protocol config")
        };

        assert_eq!(path.deref(), "/dns-query");
        assert_eq!(
            url.to_string(),
            "h3://dns.adguard-dns.com/dns-query#disable_grease"
        );
        assert!(url.ip().is_none());
        assert!(disable_grease);
    }

    #[test]
    #[cfg(feature = "dns-over-h3")]
    fn test_parse_h3_2() {
        let url = DnsUrl::from_str("https://dns.adguard-dns.com/dns-query#h3").unwrap();

        assert_eq!(url.proto, Protocol::Https);
        assert_eq!(url.name().to_string(), "dns.adguard-dns.com");
        assert_eq!(url.port(), 443);
        let ProtocolConfig::Https { path, prefer } = &url.proto else {
            panic!("expected https protocol config")
        };

        assert_eq!(path.deref(), "/dns-query");
        assert_eq!(url.to_string(), "https://dns.adguard-dns.com/dns-query#h3");
        assert_eq!(*prefer, HttpsPrefer::H3);
        assert!(url.ip().is_none());
    }

    #[test]
    #[cfg(feature = "dns-over-h3")]
    fn test_parse_h3_3() {
        use std::ops::Deref;

        let url = DnsUrl::from_str("https://dns.adguard-dns.com/#h3").unwrap();

        assert_eq!(url.proto, Protocol::Https);
        assert_eq!(url.name().to_string(), "dns.adguard-dns.com");
        assert_eq!(url.port(), 443);
        let ProtocolConfig::Https { path, prefer } = &url.proto else {
            panic!("expected https protocol config")
        };

        assert_eq!(path.deref(), "/dns-query");
        assert_eq!(url.to_string(), "https://dns.adguard-dns.com/dns-query#h3");
        assert_eq!(*prefer, HttpsPrefer::H3);
        assert!(url.ip().is_none());
    }

    #[test]
    #[cfg(feature = "dns-over-h3")]
    fn test_parse_h3_4() {
        let url = DnsUrl::from_str("https://dns.adguard-dns.com#h3").unwrap();

        assert_eq!(url.proto, Protocol::Https);
        assert_eq!(url.host.to_string(), "dns.adguard-dns.com");
        assert_eq!(url.port(), 443);

        let ProtocolConfig::Https { path, prefer } = &url.proto else {
            panic!("expected https protocol config")
        };

        assert_eq!(path.deref(), "/dns-query");
        assert_eq!(url.to_string(), "https://dns.adguard-dns.com/dns-query#h3");
        assert_eq!(*prefer, HttpsPrefer::H3);
        assert!(url.ip().is_none());
    }

    #[test]
    #[cfg(feature = "dns-over-h3")]
    fn test_parse_h3_5() {
        let url = DnsUrl::from_str("https://dns.adguard-dns.com/2dns-query#h3").unwrap();

        assert_eq!(url.proto, Protocol::Https);
        assert_eq!(url.host.to_string(), "dns.adguard-dns.com");
        assert_eq!(url.port(), 443);
        let ProtocolConfig::Https { path, prefer } = &url.proto else {
            panic!("expected https protocol config")
        };

        assert_eq!(path.deref(), "/2dns-query");
        assert_eq!(url.to_string(), "https://dns.adguard-dns.com/2dns-query#h3");
        assert_eq!(*prefer, HttpsPrefer::H3);
        assert!(url.ip().is_none());
    }

    /// 🔐 第三部分第 2 条（`-spki-pin`）：pin 必须正好 32 字节（SHA-256 的长度），
    /// 写错了要在读配置那一刻就报出来，不能"配了却当成没配"。
    #[test]
    fn test_decode_spki_pin() {
        let good = base64::encode([7u8; 32]);
        assert_eq!(decode_spki_pin(&good), Ok([7u8; 32]));
        assert_eq!(
            decode_spki_pin(&format!("  {good}  ")),
            Ok([7u8; 32]),
            "两头有空格也应认"
        );

        let short = base64::encode([7u8; 31]);
        let err = decode_spki_pin(&short).unwrap_err();
        assert!(
            err.contains("31 bytes"),
            "must state how many bytes were decoded: {err}"
        );

        let long = base64::encode([7u8; 33]);
        let err = decode_spki_pin(&long).unwrap_err();
        assert!(
            err.contains("33 bytes"),
            "must state how many bytes were decoded: {err}"
        );

        assert!(decode_spki_pin("这不是-base64!!").is_err());
        assert!(decode_spki_pin("").is_err());
    }

    /// 上游配置里写 `-spki-pin` 之后，能读回同一个 pin（存取一体）
    #[test]
    fn test_url_spki_pin_roundtrip() {
        let pin = base64::encode([0xABu8; 32]);
        let mut url = DnsUrl::from_str("tls://8.8.8.8:853").unwrap();
        assert_eq!(url.spki_pin(), None, "没配就应该是 None");

        url.set_spki_pin(&pin);
        assert_eq!(url.spki_pin(), Some([0xABu8; 32]));

        url.set_spki_pin("写错了");
        assert_eq!(
            url.spki_pin(),
            None,
            "写法不合法时按没配处理（解析那一步已经报过错）"
        );
    }

    #[test]
    #[cfg(feature = "dns-over-https")]
    fn test_url_params_equal() {
        let url1 = DnsUrl::from_str("https://dns.adguard-dns.com?a=1&b=2&c=3").unwrap();
        let url2 = DnsUrl::from_str("https://dns.adguard-dns.com?b=2&a=1&c=3").unwrap();
        assert_eq!(url1, url2);
    }

    #[test]
    fn test_parse_misc_01() {
        let url = DnsUrl::from_str("127.0.0.1:1053").unwrap();
        assert_eq!(url.proto, Protocol::Udp);
        assert_eq!(url.host.to_string(), "127.0.0.1");
        assert_eq!(url.port(), 1053);
        assert_eq!(url.to_string(), "udp://127.0.0.1:1053");
        assert!(url.ip().is_some());
    }

    #[test]
    fn test_parse_misc_02() {
        let url = DnsUrl::from_str("[240e:1f:1::1]").unwrap();
        assert_eq!(url.proto, Protocol::Udp);
        assert_eq!(url.host.to_string(), "[240e:1f:1::1]");
        assert_eq!(url.port(), 53);
        assert_eq!(url.to_string(), "udp://[240e:1f:1::1]");
        assert!(url.ip().is_some());
    }

    #[test]
    fn test_ipv6_literal_handshake_name_has_no_brackets() {
        // 🔐 编号 24：握手名字（SNI / QUIC server_name）不带方括号；URL 展示仍带
        let url = DnsUrl::from_str("[240e:1f:1::1]").unwrap();
        assert_eq!(url.name().as_ref(), "240e:1f:1::1", "握手名字不得带方括号");
        assert_eq!(
            url.host().to_string(),
            "[240e:1f:1::1]",
            "URL 展示仍带方括号"
        );
        assert_eq!(url.to_string(), "udp://[240e:1f:1::1]");

        let url = DnsUrl::from_str("tls://[::1]:853").unwrap();
        assert_eq!(url.name().as_ref(), "::1");
        // ?host= 优先的旧语义不变
        let url = DnsUrl::from_str("tls://[::1]?host=dns.example.com").unwrap();
        assert_eq!(url.name().as_ref(), "dns.example.com");
    }

    #[test]
    fn test_parse_enable_sni_false() {
        let url = DnsUrl::from_str("tls://cloudflare-dns.com?enable_sni=false").unwrap();
        assert!(url.sni_off());
        assert!(url.ip().is_none());
    }

    #[test]
    fn test_parse_enable_sni_true() {
        let url = DnsUrl::from_str("tls://cloudflare-dns.com?enable_sni=true").unwrap();
        assert!(!url.sni_off());
        assert!(url.ip().is_none());
    }

    #[test]
    fn test_parse_params_ip() {
        let url = DnsUrl::from_str("udp://cloudflare-dns.com?ip=1.1.1.1").unwrap();
        assert_eq!(url.ip(), Some("1.1.1.1".parse().unwrap()));
    }
}
