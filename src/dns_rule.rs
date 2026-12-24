use std::{collections::HashMap, ops::Deref, sync::Arc};

use crate::config::WildcardName;
use std::sync::LazyLock;

use crate::{
    collections::DomainMap,
    config::{
        AddressRules, CNameRules, ConfigForDomain, ConfigForIP, Domain, DomainRule, DomainRules,
        DomainSets, ForwardRules, HttpsRecords, IpsetConfig, NFTsetConfig, SrvRecords,
    },
};

static EMPTY: LazyLock<DomainRuleMap> = LazyLock::new(DomainRuleMap::default);

#[derive(Default)]
pub struct DomainRuleMap {
    rules: DomainMap<Arc<DomainRuleTreeNode>>,
}

impl DomainRuleMap {
    pub fn empty() -> &'static Self {
        &EMPTY
    }
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        rule_map: &mut HashMap<DomainRule, Arc<DomainRule>>, // 🌟 核心修复：直接使用对象比对，绝对安全
        domain_rules: &DomainRules,
        address_rules: &AddressRules,
        forward_rules: &ForwardRules,
        domain_sets: &DomainSets,
        cnames: &CNameRules,
        srv_records: &SrvRecords,
        https_records: &HttpsRecords,
        nftsets: &Vec<ConfigForDomain<Vec<ConfigForIP<NFTsetConfig>>>>,
        ipsets: &Vec<ConfigForDomain<Vec<ConfigForIP<IpsetConfig>>>>,
    ) -> Self {
        let expand_domain = |domain: &Domain| match &domain {
            Domain::Name(name) => {
                vec![name.clone()]
            }
            Domain::Set(s) => {
                let names = domain_sets
                    .get(s)
                    .map(|v| v.iter().map(|n| n.to_owned()).collect::<Vec<_>>())
                    .unwrap_or_default();

                // 🔐 P2：原来这里静默 `unwrap_or_default()` —— 引用了不存在/加载失败的名单时，
                // 相关规则被悄悄丢掉、零告警，用户会以为拦截/分流已经生效。
                // 🔐 B5：这里在配置构建的热路径上（启动、手动重载、`-interval` 周期刷新都会走到），
                // 用 warn_once 收口 —— 否则一条空名单会随每次周期刷新反复刷屏，把真告警淹掉。
                if names.is_empty() && crate::log::warn_once(&format!("empty-domain-set:{s}")) {
                    crate::log::warn!(
                        "domain-set `{}` is empty or failed to load; rules referencing it were dropped (check that the list file or URL is readable)",
                        s
                    );
                }

                names
            }
        };

        let mut name_rule_map = HashMap::<WildcardName, DomainRule>::new();

        // append domain_rules
        for rule in domain_rules {
            for name in expand_domain(&rule.domain) {
                // overide
                *(name_rule_map.entry(name).or_default()) += rule.config.clone();
            }
        }

        // append address rule
        for rule in address_rules.iter() {
            for name in expand_domain(&rule.domain) {
                let entry = name_rule_map.entry(name).or_default();
                if let Some(ref mut existing) = entry.address {
                    existing.merge(rule.address.clone());
                } else {
                    entry.address = Some(rule.address.clone());
                }
            }
        }

        // append forward rule
        for rule in forward_rules.iter() {
            for name in expand_domain(&rule.domain) {
                name_rule_map.entry(name).or_default().nameserver = Some(rule.nameserver.clone())
            }
        }

        // set cname
        for rule in cnames {
            for name in expand_domain(&rule.domain) {
                name_rule_map.entry(name).or_default().cname = Some(rule.config.clone())
            }
        }

        // set srv
        for rule in srv_records {
            for name in expand_domain(&rule.domain) {
                name_rule_map.entry(name).or_default().srv = Some(rule.config.clone())
            }
        }

        // set https
        for rule in https_records {
            for name in expand_domain(&rule.domain) {
                name_rule_map.entry(name).or_default().https = Some(rule.config.clone())
            }
        }

        for rule in nftsets {
            for name in expand_domain(&rule.domain) {
                // 🌟 P1-12 修复：这里是**覆盖赋值**，导致同一域名配置多条 nftset 时
                // 只有最后一条生效（README 声称的"多个 nftset 集合数组级平滑合并"因此没有兑现）。
                // 下游中间件（dns_mw_ipset_nftset.rs）本来就是遍历数组逐条写入防火墙集合的，
                // 所以这里改成"合并"即可，无需改动下游。
                let entry = name_rule_map.entry(name).or_default();
                entry
                    .nftset
                    .get_or_insert_with(Vec::new)
                    .extend(rule.config.iter().cloned());
            }
        }

        // 🔐 Q1：ipset 的组装与 nftset 完全同规矩 —— 同域名多条要**合并**，不是覆盖
        for rule in ipsets {
            for name in expand_domain(&rule.domain) {
                let entry = name_rule_map.entry(name).or_default();
                entry
                    .ipset
                    .get_or_insert_with(Vec::new)
                    .extend(rule.config.iter().cloned());
            }
        }

        fn wildcard_type_priority(name: &WildcardName) -> u8 {
            match name {
                WildcardName::Default(_) => 0,
                WildcardName::Suffix(_) => 1,
                WildcardName::Sub(_, _) => 2,
                WildcardName::Full(_) => 3,
            }
        }

        fn zone_parent(name: &WildcardName) -> crate::libdns::proto::rr::Name {
            match name {
                WildcardName::Sub(_, n) | WildcardName::Suffix(n) => n.clone(),
                WildcardName::Default(n) | WildcardName::Full(n) => n.base_name(),
            }
        }

        let mut rule_items = name_rule_map.into_iter().collect::<Vec<_>>();
        rule_items.sort_by(|(a, ..), (b, ..)| {
            a.deref()
                .iter()
                .count()
                .cmp(&b.deref().iter().count())
                .then_with(|| {
                    if a.deref() == b.deref() {
                        wildcard_type_priority(a)
                            .cmp(&wildcard_type_priority(b))
                            .then_with(|| a.cmp(b))
                    } else {
                        a.cmp(b)
                    }
                })
        });

        let mut rules = DomainMap::default();

        for (name, v) in rule_items {
            let rule = rule_map
                .entry(v.clone()) // 🌟 直接拿结构体做精准匹配
                .or_insert_with(|| Arc::new(v))
                .clone();

            let parent = zone_parent(&name);
            let zone = rules
                .find(&parent)
                .cloned()
                .filter(|node: &Arc<DomainRuleTreeNode>| node.name() != &name);

            let node = DomainRuleTreeNode { name, rule, zone };
            rules.insert(node.name.clone(), node.into());
        }

        Self { rules }
    }
}

impl Deref for DomainRuleMap {
    type Target = DomainMap<Arc<DomainRuleTreeNode>>;

    fn deref(&self) -> &Self::Target {
        &self.rules
    }
}

#[derive(Debug)]
pub struct DomainRuleTreeNode {
    name: WildcardName,                    // www.example.com
    rule: Arc<DomainRule>,                 // www.example.com
    zone: Option<Arc<DomainRuleTreeNode>>, // example.com
}

impl DomainRuleTreeNode {
    pub fn name(&self) -> &WildcardName {
        &self.name
    }

    pub fn zone(&self) -> Option<&Arc<DomainRuleTreeNode>> {
        self.zone.as_ref()
    }
}

pub trait DomainRuleGetter {
    fn get<T>(&self, f: impl Fn(&DomainRuleTreeNode) -> Option<T>) -> Option<T>;

    fn get_ref<T>(&self, f: impl Fn(&DomainRuleTreeNode) -> Option<&T>) -> Option<&T>;
}

impl DomainRuleGetter for DomainRuleTreeNode {
    fn get<T>(&self, f: impl Fn(&DomainRuleTreeNode) -> Option<T>) -> Option<T> {
        let mut cur = Some(self);
        while let Some(node) = cur {
            if let Some(v) = f(node) {
                return Some(v);
            }
            cur = node.zone().map(|z| z.as_ref());
        }
        None
    }

    fn get_ref<T>(&self, f: impl Fn(&DomainRuleTreeNode) -> Option<&T>) -> Option<&T> {
        let mut cur = Some(self);
        while let Some(node) = cur {
            if let Some(v) = f(node) {
                return Some(v);
            }
            cur = node.zone().map(|z| z.as_ref());
        }
        None
    }
}

impl<N: AsRef<DomainRuleTreeNode>> DomainRuleGetter for N {
    fn get<T>(&self, f: impl Fn(&DomainRuleTreeNode) -> Option<T>) -> Option<T> {
        self.as_ref().get(f)
    }

    fn get_ref<T>(&self, f: impl Fn(&DomainRuleTreeNode) -> Option<&T>) -> Option<&T> {
        self.as_ref().get_ref(f)
    }
}

impl DomainRuleGetter for Option<Arc<DomainRuleTreeNode>> {
    fn get<T>(&self, f: impl Fn(&DomainRuleTreeNode) -> Option<T>) -> Option<T> {
        self.as_deref().and_then(|n| n.get(f))
    }

    fn get_ref<T>(&self, f: impl Fn(&DomainRuleTreeNode) -> Option<&T>) -> Option<&T> {
        self.as_deref().and_then(|n| n.get_ref(f))
    }
}

impl Deref for DomainRuleTreeNode {
    type Target = DomainRule;

    fn deref(&self) -> &Self::Target {
        self.rule.as_ref()
    }
}

#[cfg(feature = "experimental-trie")]
impl From<Name> for crate::collections::TrieKey<Name> {
    fn from(value: Name) -> Self {
        let mut keys = vec![];
        let labels = value.into_iter().collect::<Vec<_>>();
        for i in 0..labels.len() {
            keys.push(Name::from_labels(labels[i..].to_vec()).unwrap())
        }
        keys.push(Name::root());
        Self(keys)
    }
}

#[cfg(feature = "experimental-trie")]
impl From<&Name> for crate::collections::TrieKey<Name> {
    fn from(value: &Name) -> Self {
        let mut keys = vec![];
        let labels = value.into_iter().collect::<Vec<_>>();
        for i in 0..labels.len() {
            keys.push(Name::from_labels(labels[i..].to_vec()).unwrap())
        }
        keys.push(Name::root());
        Self(keys)
    }
}

#[cfg(test)]
mod tests {

    use crate::config::{AddressRule, AddressRuleValue};
    use crate::libdns::proto::rr::Name;
    use std::{
        net::{Ipv4Addr, Ipv6Addr},
        ptr,
    };

    use super::*;

    fn rule_map(domain_rules: &DomainRules) -> DomainRuleMap {
        DomainRuleMap::create(
            &mut Default::default(),
            domain_rules,
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
        )
    }

    #[test]
    fn test_address_rule_multi_ip_merge() {
        let mut r1 = AddressRuleValue::Addr {
            v4: Some(vec!["1.1.1.1".parse().unwrap()].into()),
            v6: None,
        };
        let r2 = AddressRuleValue::Addr {
            v4: Some(vec!["1.1.1.2".parse().unwrap()].into()),
            v6: Some(vec!["::1".parse().unwrap()].into()),
        };
        r1.merge(r2);
        match r1 {
            AddressRuleValue::Addr { v4, v6 } => {
                assert_eq!(
                    v4.unwrap().to_vec(),
                    vec![
                        "1.1.1.1".parse::<Ipv4Addr>().unwrap(),
                        "1.1.1.2".parse::<Ipv4Addr>().unwrap()
                    ]
                );
                assert_eq!(
                    v6.unwrap().to_vec(),
                    vec!["::1".parse::<Ipv6Addr>().unwrap()]
                );
            }
            _ => panic!("merge 结果应为 Addr"),
        }
    }

    #[test]
    fn test_nftset_merge_same_domain() {
        // P1-12：同一域名配置多条 nftset，必须全部保留（不是只剩最后一条）
        let nftsets = vec![
            ConfigForDomain {
                domain: "a.com".parse().unwrap(),
                config: vec![ConfigForIP::V4(NFTsetConfig {
                    family: "inet",
                    table: "t1".to_string(),
                    name: "s1".to_string(),
                })],
            },
            ConfigForDomain {
                domain: "a.com".parse().unwrap(),
                config: vec![ConfigForIP::V4(NFTsetConfig {
                    family: "inet",
                    table: "t2".to_string(),
                    name: "s2".to_string(),
                })],
            },
        ];

        let map = DomainRuleMap::create(
            &mut Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &nftsets,
            &Default::default(),
        );

        let rule = map
            .find(&"a.com".parse().unwrap())
            .expect("a.com 的规则应存在");
        let got = rule.get(|n| n.nftset.as_ref().cloned()).unwrap_or_default();

        assert_eq!(got.len(), 2, "两条 nftset 都应生效，实际只有 {:?}", got);
        assert!(
            got.iter()
                .any(|c| matches!(c, ConfigForIP::V4(c) if c.table == "t1" && c.name == "s1"))
                && got
                    .iter()
                    .any(|c| matches!(c, ConfigForIP::V4(c) if c.table == "t2" && c.name == "s2")),
            "t1#s1 与 t2#s2 都应保留，实际 {:?}",
            got
        );
    }

    #[test]
    fn test_zone_rule() {
        let map = DomainRuleMap::create(
            &mut Default::default(),
            &Default::default(),
            &vec![
                AddressRule {
                    domain: "a.b.c.www.example.com".parse().unwrap(),
                    address: AddressRuleValue::Addr {
                        v4: Some([Ipv4Addr::LOCALHOST].into()),
                        v6: None,
                    },
                },
                AddressRule {
                    domain: "www.example.com".parse().unwrap(),
                    address: AddressRuleValue::Addr {
                        v4: Some([Ipv4Addr::LOCALHOST].into()),
                        v6: None,
                    },
                },
                AddressRule {
                    domain: "example.com".parse().unwrap(),
                    address: AddressRuleValue::Addr {
                        v4: Some([Ipv4Addr::LOCALHOST].into()),
                        v6: None,
                    },
                },
            ],
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
        );

        let rule1 = map.find(&"z.a.b.c.www.example.com".parse().unwrap());
        assert!(rule1.is_some());
        assert_eq!(
            rule1.map(|o| o.name()),
            Some(&"a.b.c.www.example.com".parse().unwrap())
        );

        let rule2 = map.find(&"www.example.com".parse().unwrap());

        assert_eq!(
            rule2.map(|o| o.name()),
            Some(&"www.example.com".parse().unwrap())
        );

        assert!(ptr::eq(
            rule1.as_ref().unwrap().zone().unwrap().as_ref(),
            rule2.unwrap().as_ref()
        ))
    }

    #[test]
    fn parent_domain_rule_is_inherited_by_child() {
        let domain_rules = vec![
            ConfigForDomain {
                domain: "example.com".parse().unwrap(),
                config: DomainRule {
                    no_cache: Some(true),
                    ..Default::default()
                },
            },
            ConfigForDomain {
                domain: "www.example.com".parse().unwrap(),
                config: DomainRule {
                    address: Some(AddressRuleValue::Addr {
                        v4: Some([Ipv4Addr::LOCALHOST].into()),
                        v6: None,
                    }),
                    ..Default::default()
                },
            },
        ];

        let map = DomainRuleMap::create(
            &mut Default::default(),
            &domain_rules,
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
        );

        let rule = map
            .find(&"www.example.com".parse().unwrap())
            .expect("www.example.com rule should exist");
        assert_eq!(rule.get(|n| n.no_cache), Some(true));
    }

    #[test]
    fn three_level_chain_inherits_from_top() {
        let domain_rules = vec![
            ConfigForDomain {
                domain: "example.com".parse().unwrap(),
                config: DomainRule {
                    no_cache: Some(true),
                    ..Default::default()
                },
            },
            ConfigForDomain {
                domain: "sub.example.com".parse().unwrap(),
                config: DomainRule::default(),
            },
            ConfigForDomain {
                domain: "x.sub.example.com".parse().unwrap(),
                config: DomainRule::default(),
            },
        ];

        let map = DomainRuleMap::create(
            &mut Default::default(),
            &domain_rules,
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
        );

        let rule = map
            .find(&"x.sub.example.com".parse().unwrap())
            .expect("x.sub.example.com rule should exist");
        assert_eq!(rule.get(|n| n.no_cache), Some(true));
    }

    #[test]
    fn child_explicit_value_beats_parent() {
        let domain_rules = vec![
            ConfigForDomain {
                domain: "example.com".parse().unwrap(),
                config: DomainRule {
                    rr_ttl: Some(600),
                    ..Default::default()
                },
            },
            ConfigForDomain {
                domain: "www.example.com".parse().unwrap(),
                config: DomainRule {
                    rr_ttl: Some(30),
                    ..Default::default()
                },
            },
        ];

        let map = DomainRuleMap::create(
            &mut Default::default(),
            &domain_rules,
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
        );

        let rule = map
            .find(&"www.example.com".parse().unwrap())
            .expect("www.example.com rule should exist");
        assert_eq!(rule.get(|n| n.rr_ttl), Some(30));
    }

    #[test]
    fn wildcard_sub_rule_inherits_parent_domain_rule() {
        let domain_rules = vec![
            ConfigForDomain {
                domain: "example.com".parse().unwrap(),
                config: DomainRule {
                    no_cache: Some(true),
                    ..Default::default()
                },
            },
            ConfigForDomain {
                domain: "*.example.com".parse().unwrap(),
                config: DomainRule {
                    rr_ttl: Some(60),
                    ..Default::default()
                },
            },
        ];

        let map = rule_map(&domain_rules);

        let rule = map
            .find(&"www.example.com".parse().unwrap())
            .expect("*.example.com rule should exist");
        assert_eq!(rule.name(), &"*.example.com".parse().unwrap());
        assert_eq!(rule.get(|n| n.no_cache), Some(true));
    }

    #[test]
    fn wildcard_suffix_rule_inherits_parent_domain_rule() {
        let domain_rules = vec![
            ConfigForDomain {
                domain: "example.com".parse().unwrap(),
                config: DomainRule {
                    no_cache: Some(true),
                    ..Default::default()
                },
            },
            ConfigForDomain {
                domain: "+.example.com".parse().unwrap(),
                config: DomainRule {
                    rr_ttl: Some(60),
                    ..Default::default()
                },
            },
        ];

        let map = rule_map(&domain_rules);

        let rule = map
            .find(&"www.example.com".parse().unwrap())
            .expect("+.example.com rule should exist");
        assert_eq!(rule.name(), &"+.example.com".parse().unwrap());
        assert_eq!(rule.get(|n| n.no_cache), Some(true));
    }

    #[test]
    fn wildcard_rule_without_parent_has_no_zone() {
        let domain_rules = vec![ConfigForDomain {
            domain: "*.example.com".parse().unwrap(),
            config: DomainRule {
                rr_ttl: Some(60),
                ..Default::default()
            },
        }];

        let map = rule_map(&domain_rules);

        let rule = map
            .find(&"www.example.com".parse().unwrap())
            .expect("*.example.com rule should exist");
        assert_eq!(rule.name(), &"*.example.com".parse().unwrap());
        assert!(rule.zone().is_none());
    }

    #[test]
    fn full_wildcard_zone_parent_remains_unchanged() {
        let domain_rules = vec![
            ConfigForDomain {
                domain: "com".parse().unwrap(),
                config: DomainRule {
                    no_cache: Some(true),
                    ..Default::default()
                },
            },
            ConfigForDomain {
                domain: "example.com".parse().unwrap(),
                config: DomainRule {
                    rr_ttl: Some(60),
                    ..Default::default()
                },
            },
            ConfigForDomain {
                domain: "-.example.com".parse().unwrap(),
                config: DomainRule::default(),
            },
        ];

        let map = rule_map(&domain_rules);

        let rule = map
            .find(&"example.com".parse().unwrap())
            .expect("-.example.com rule should exist");
        assert_eq!(rule.name(), &"-.example.com".parse().unwrap());
        assert_eq!(
            rule.zone().map(|zone| zone.name()),
            Some(&"com".parse().unwrap())
        );
        assert_eq!(rule.get(|n| n.no_cache), Some(true));
        assert_eq!(rule.get(|n| n.rr_ttl), None);
    }

    #[test]
    fn domain_map_wildcard_matches_uppercase_query() {
        let mut map = DomainMap::default();
        map.insert("*.example.com".parse::<WildcardName>().unwrap(), 60);

        assert_eq!(
            map.find(&Name::from_ascii("WWW.EXAMPLE.COM").unwrap()),
            Some(&60)
        );
    }
}
