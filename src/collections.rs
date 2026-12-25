use crate::{config::WildcardName, libdns::proto::rr::Name};
use std::{collections::HashMap, ops::Deref};

pub struct DomainMap<T> {
    // 🌟 核心修复 1：抛弃危险的 u64 hash，使用绝对安全的 WildcardName 内存比对！
    map: HashMap<WildcardName, T>,
    // 🌟 对于通配符索引，使用真实的 Name 作为 Key
    wildcards: HashMap<Name, Vec<WildcardName>>,
}

impl<T> DomainMap<T> {
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn find(&self, name: &Name) -> Option<&T> {
        if self.map.is_empty() {
            return None;
        }
        let mut name = if name.is_wildcard() {
            name.base_name()
        } else {
            name.to_owned()
        };

        let mut lvl = 0;
        let mut last = name.clone();
        loop {
            if lvl == 0 {
                let wildcard_name = WildcardName::Full(name.clone());
                if let Some(v) = self.map.get(&wildcard_name) {
                    return Some(v);
                }
            }

            if lvl == 1 {
                // 🌟 精准比对，杜绝哈希冲突
                if let Some(wildcards) = self.wildcards.get(&name) {
                    for w in wildcards.iter() {
                        if w.is_match(&last)
                            && let Some(v) = self.map.get(w)
                        {
                            return Some(v);
                        }
                    }
                }
            }

            if lvl >= 1 {
                let wildcard_name = WildcardName::Suffix(name.clone());
                if let Some(v) = self.map.get(&wildcard_name) {
                    return Some(v);
                }
            }

            let wildcard_name = WildcardName::Default(name.clone());
            if let Some(v) = self.map.get(&wildcard_name) {
                return Some(v);
            }

            if !name.is_fqdn() {
                name.set_fqdn(true);
                continue;
            }

            if name.is_root() {
                break;
            }

            last = name;
            name = last.base_name();
            lvl += 1;
        }

        None
    }

    #[inline]
    pub fn contains(&self, domain: &Name) -> bool {
        self.find(domain).is_some()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    #[inline]
    pub fn insert(&mut self, name: impl Into<WildcardName>, value: T) -> Option<T> {
        let mut name: WildcardName = name.into();
        name.set_fqdn(true);

        if name.is_sub() {
            let bucket = self.wildcards.entry(name.deref().clone()).or_default();
            if !bucket.contains(&name) {
                bucket.push(name.clone());
            }
        }

        self.map.insert(name, value)
    }

    #[inline]
    pub fn remove(&mut self, name: &WildcardName) -> Option<T> {
        if name.is_sub() {
            let key = name.deref().clone();
            let should_remove = if let Some(bucket) = self.wildcards.get_mut(&key) {
                bucket.retain(|n| n != name);
                bucket.is_empty()
            } else {
                false
            };
            if should_remove {
                self.wildcards.remove(&key);
            }
        }
        self.map.remove(name)
    }
}

impl<T> Default for DomainMap<T> {
    #[inline]
    fn default() -> Self {
        Self {
            map: Default::default(),
            wildcards: Default::default(),
        }
    }
}

impl<T> FromIterator<(WildcardName, T)> for DomainMap<T> {
    fn from_iter<I: IntoIterator<Item = (WildcardName, T)>>(iter: I) -> Self {
        let mut map: HashMap<WildcardName, T> = Default::default();
        let mut wildcards: HashMap<Name, Vec<WildcardName>> = Default::default();
        for (n, v) in iter.into_iter() {
            if n.is_sub() {
                wildcards
                    .entry(n.deref().clone())
                    .or_default()
                    .push(n.clone());
            }
            map.insert(n, v);
        }
        Self { map, wildcards }
    }
}

impl<T> From<HashMap<WildcardName, T>> for DomainMap<T> {
    #[inline]
    fn from(value: HashMap<WildcardName, T>) -> Self {
        value.into_iter().collect()
    }
}

#[derive(Default)]
pub struct DomainSet(DomainMap<()>);

impl DomainSet {
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn contains(&self, domain: &Name) -> bool {
        self.0.contains(domain)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn insert(&mut self, domain: impl Into<WildcardName>) -> bool {
        self.0.insert(domain, ()).is_none()
    }

    #[inline]
    pub fn remove(&mut self, domain: &WildcardName) -> bool {
        self.0.remove(domain).is_some()
    }
}

impl FromIterator<WildcardName> for DomainSet {
    fn from_iter<T: IntoIterator<Item = WildcardName>>(iter: T) -> Self {
        DomainSet(DomainMap::from_iter(
            iter.into_iter().map(|item| (item, ())),
        ))
    }
}

#[cfg(feature = "experimental-trie")]
mod trie {
    use crate::third_ext::AsSlice;
    use std::{
        collections::{HashMap, hash_map::RandomState},
        hash::{BuildHasher, Hash},
    };

    #[derive(Default)]
    pub struct TrieMap<K, V, S = RandomState>(HashMap<K, TrieNode<K, V, S>>);

    impl<K, V, S> TrieMap<K, V, S> {
        pub fn insert(&mut self, trie_key: impl Into<TrieKey<K>>, v: V) -> Option<V>
        where
            K: Eq + Hash,
            S: BuildHasher + Default,
        {
            let mut keys = Into::<TrieKey<K>>::into(trie_key);
            if let Some(key) = keys.pop() {
                self.0.entry(key).or_default().insert(keys, v)
            } else {
                Some(v)
            }
        }

        pub fn get(&self, trie_key: impl AsSlice<K>) -> Option<&V>
        where
            K: Eq + Hash,
            S: BuildHasher + Default,
        {
            let keys = trie_key.as_slice();
            keys.last()
                .and_then(|key| self.0.get(key))
                .and_then(|n| n.get(&keys[..keys.len() - 1]))
        }

        pub fn get_mut(&mut self, trie_key: impl AsSlice<K>) -> Option<&mut V>
        where
            K: Eq + Hash,
            S: BuildHasher + Default,
        {
            let keys = trie_key.as_slice();
            keys.last()
                .and_then(|key| self.0.get_mut(key))
                .and_then(|n| n.get_mut(&keys[..keys.len() - 1]))
        }

        pub fn contains(&self, trie_key: impl AsSlice<K>) -> bool
        where
            K: Eq + Hash,
            S: BuildHasher + Default,
        {
            self.get(trie_key).is_some()
        }

        pub fn degree(&self) -> usize {
            self.0
                .values()
                .map(|c| c.degree())
                .max()
                .unwrap_or_default()
        }

        pub fn len(&self) -> usize {
            self.0.values().map(|n| n.len()).sum()
        }
    }

    impl<K, V> TrieMap<K, V> {
        pub fn new() -> Self {
            Self(Default::default())
        }
    }

    pub struct TrieNode<K, V, S = RandomState> {
        value: Option<V>,
        children: HashMap<K, TrieNode<K, V, S>, S>,
    }

    impl<K, V, S: Default> Default for TrieNode<K, V, S> {
        fn default() -> Self {
            Self {
                value: Default::default(),
                children: HashMap::<K, TrieNode<K, V, S>, S>::default(),
            }
        }
    }

    impl<K, V, S> TrieNode<K, V, S> {
        pub fn insert(&mut self, trie_key: TrieKey<K>, v: V) -> Option<V>
        where
            K: Eq + Hash,
            S: BuildHasher + Default,
        {
            let mut keys = trie_key;
            if let Some(key) = keys.pop() {
                self.children.entry(key).or_default().insert(keys, v)
            } else {
                self.value.replace(v)
            }
        }

        pub fn get_node(&self, keys: &[K]) -> Option<&Self>
        where
            K: Eq + Hash,
            S: BuildHasher + Default,
        {
            if let Some(key) = keys.last() {
                self.children
                    .get(key)
                    .and_then(|n| n.get_node(&keys[..keys.len() - 1]))
            } else {
                Some(self)
            }
        }

        pub fn get_node_mut(&mut self, keys: &[K]) -> Option<&mut Self>
        where
            K: Eq + Hash,
            S: BuildHasher + Default,
        {
            if let Some(key) = keys.last() {
                self.children
                    .get_mut(key)
                    .and_then(|n| n.get_node_mut(&keys[..keys.len() - 1]))
            } else {
                Some(self)
            }
        }

        pub fn get(&self, keys: &[K]) -> Option<&V>
        where
            K: Eq + Hash,
            S: BuildHasher + Default,
        {
            self.get_node(keys).and_then(|n| n.value.as_ref())
        }

        pub fn get_mut(&mut self, keys: &[K]) -> Option<&mut V>
        where
            K: Eq + Hash,
            S: BuildHasher + Default,
        {
            self.get_node_mut(keys).and_then(|n| n.value.as_mut())
        }

        pub fn contains(&self, keys: &[K]) -> bool
        where
            K: Eq + Hash,
            S: BuildHasher + Default,
        {
            self.get(keys).is_some()
        }

        pub fn degree(&self) -> usize {
            1 + self
                .children
                .values()
                .map(|c| c.degree())
                .max()
                .unwrap_or_default()
        }

        pub fn len(&self) -> usize {
            (if self.value.is_some() { 1 } else { 0 })
                + self.children.values().map(|n| n.len()).sum::<usize>()
        }
    }

    /// TrieKey in reverse mode
    #[derive(Debug)]
    pub struct TrieKey<K>(pub Vec<K>);

    impl<K> std::ops::Deref for TrieKey<K> {
        type Target = Vec<K>;
        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }
    impl<K> std::ops::DerefMut for TrieKey<K> {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.0
        }
    }

    impl<K> AsSlice<K> for TrieKey<K> {
        fn as_slice(&self) -> &[K] {
            self.0.as_slice()
        }
    }

    pub struct TrieSet<K, S = RandomState>(TrieMap<K, (), S>);

    impl<K> TrieSet<K> {
        #[inline]
        pub fn new() -> Self {
            Self(TrieMap::new())
        }
    }

    impl<K, S> TrieSet<K, S> {
        #[inline]
        pub fn insert(&mut self, trie_key: impl Into<TrieKey<K>>) -> bool
        where
            K: Eq + Hash,
            S: BuildHasher + Default,
        {
            self.0.insert(trie_key, ()).is_none()
        }

        #[inline]
        pub fn contains(&self, trie_key: impl AsSlice<K>) -> bool
        where
            K: Eq + Hash,
            S: BuildHasher + Default,
        {
            self.0.contains(trie_key)
        }

        #[inline]
        pub fn len(&self) -> usize {
            self.0.len()
        }
    }
}
#[cfg(feature = "experimental-trie")]
pub use trie::*;

#[cfg(feature = "experimental-phf")]
mod phf {
    use std::{collections::HashMap, fmt::Debug, hash::Hash};

    use boomphf::hashmap::BoomHashMap;

    pub fn create_from_hashmap<K: Hash + Debug + PartialEq, V: Debug>(
        map: HashMap<K, V>,
    ) -> BoomHashMap<K, V> {
        let mut keys = vec![];
        let mut values = vec![];

        for (k, v) in map {
            keys.push(k);
            values.push(v);
        }
        BoomHashMap::new(keys, values)
    }
}

#[cfg(test)]
mod tests {

    use std::str::FromStr;

    use super::*;

    #[test]
    fn test_set_contains_default() {
        let mut set = DomainSet::new();

        set.insert(WildcardName::Default("example.com".parse().unwrap()));
        assert!(set.contains(&"example.com".parse().unwrap()));
        assert!(set.contains(&"www.example.com".parse().unwrap()));
        assert!(!set.contains(&"com".parse().unwrap()));
    }

    #[test]
    fn test_set_contains_suffix() {
        let mut set = DomainSet::new();

        set.insert(WildcardName::Suffix("example.com".parse().unwrap()));
        assert!(!set.contains(&"example.com".parse().unwrap()));
        assert!(set.contains(&"www.example.com".parse().unwrap()));
        assert!(set.contains(&"a.www.example.com".parse().unwrap()));
    }

    #[test]
    fn test_set_contains_sub() {
        let mut set = DomainSet::new();

        set.insert(WildcardName::Sub(
            Default::default(),
            "example.com".parse().unwrap(),
        ));
        assert!(!set.contains(&"example.com".parse().unwrap()));
        assert!(set.contains(&"www.example.com".parse().unwrap()));
        assert!(!set.contains(&"a.www.example.com".parse().unwrap()));
    }

    #[test]
    fn test_set_contains_sub2() {
        let mut set = DomainSet::new();

        set.insert(WildcardName::from_str("a*b.example.com").unwrap());

        assert!(set.contains(&"awwb.example.com".parse().unwrap()));
        assert!(!set.contains(&"aww.example.com".parse().unwrap()));
        assert!(!set.contains(&"wwb.example.com".parse().unwrap()));
        assert!(!set.contains(&"example.com".parse().unwrap()));
        assert!(!set.contains(&"www.example.com".parse().unwrap()));
        assert!(!set.contains(&"a.www.example.com".parse().unwrap()));
    }

    #[test]
    fn test_wildcards_index_dedup_and_cleanup() {
        let mut wildcard = WildcardName::from_str("*.example.com").unwrap();
        wildcard.set_fqdn(true);
        let mut other = WildcardName::from_str("a*.example.com").unwrap();
        other.set_fqdn(true);

        let mut set = DomainSet::new();
        assert!(set.insert(wildcard.clone()));
        assert!(set.insert(other.clone()));
        assert!(!set.insert(wildcard.clone()));
        assert_eq!(set.len(), 2);

        assert_eq!(set.0.wildcards.len(), 1);
        let bucket = set.0.wildcards.values().next().unwrap();
        assert_eq!(bucket.len(), 2);
        assert_eq!(bucket.iter().filter(|n| **n == wildcard).count(), 1);

        assert!(set.remove(&wildcard));
        let bucket = set.0.wildcards.values().next().unwrap();
        assert_eq!(bucket.len(), 1);
        assert_eq!(bucket[0], other);

        assert!(set.remove(&other));
        assert!(set.0.wildcards.is_empty());
        assert!(set.is_empty());
    }

    #[test]
    fn test_set_contains_full() {
        let mut set = DomainSet::new();

        set.insert(WildcardName::Full("example.com".parse().unwrap()));
        assert!(set.contains(&"example.com".parse().unwrap()));
        assert!(!set.contains(&"com".parse().unwrap()));
        assert!(!set.contains(&"www.example.com".parse().unwrap()));
        assert!(!set.contains(&"a.www.example.com".parse().unwrap()));
    }

    #[cfg(feature = "experimental-trie")]
    #[test]
    fn test_trie() {
        impl From<&str> for TrieKey<char> {
            fn from(value: &str) -> Self {
                Self(value.chars().rev().collect())
            }
        }
        let mut trie = TrieMap::new();
        assert_eq!(trie.insert("abc", "a"), None);
        assert_eq!(trie.get(TrieKey::from("abc").as_slice()), Some(&"a"));
        assert_eq!(trie.insert("abc", "w"), Some("a"));
        assert_eq!(trie.insert("axc", "w"), None);

        assert_eq!(trie.len(), 2);
        assert_eq!(trie.degree(), 3);

        assert_eq!(trie.get(TrieKey::from("ab")), None);
        assert_eq!(trie.get(TrieKey::from("abc")), Some(&"w"));
    }

    #[cfg(feature = "experimental-trie")]
    #[test]
    fn test_trie_domain_name() {
        let mut trie = TrieMap::new();

        assert_eq!(trie.insert(Name::from_str(".").unwrap(), "a"), None);

        assert_eq!(trie.insert(Name::from_str(".").unwrap(), "b"), Some("a"));

        assert_eq!(
            trie.insert(Name::from_str("example.com").unwrap(), "a"),
            None
        );

        assert_eq!(
            trie.insert(Name::from_str("Example.com").unwrap(), "b"),
            Some("a")
        );

        assert_eq!(
            trie.get(TrieKey::from(Name::from_str("Example.com").unwrap()).as_slice()),
            Some(&"b")
        );
    }
}

#[cfg(test)]
#[cfg(nightly)]
mod benchmark {
    //! rustup override set nightly
    //! rustup override unset
    extern crate test;
    use super::*;
    use crate::infra::http_client::{self, HttpResponse};
    use crate::libdns::proto::rr::Name;
    use std::{collections::HashSet, str::FromStr};

    fn get_domain_list() -> Vec<Name> {
        let mut domains = vec![];

        let text = http_client::get(
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            None,
        )
        .unwrap()
        .text()
        .unwrap();

        for mut line in text.lines() {
            line = line.trim_start();
            if line.starts_with('#') {
                continue;
            };

            if let Some(name) = line.split(' ').nth(1).and_then(|s| Name::from_str(s).ok()) {
                domains.push(name);
            }
        }

        domains
    }

    #[cfg(feature = "experimental-trie")]
    #[test]
    fn test_trie_set() {
        let domain_list = get_domain_list().into_iter().collect::<HashSet<_>>();
        let domain_count = domain_list.len();
        let mut set = TrieSet::new();
        for name in get_domain_list() {
            set.insert(name);
        }
        assert_eq!(domain_count, set.len());
    }

    #[cfg(feature = "experimental-trie")]
    #[bench]
    fn bench_trie_set(b: &mut test::Bencher) {
        let domain_list = get_domain_list();
        let mut set = TrieSet::new();
        for name in domain_list.iter() {
            set.insert(name.clone());
        }
        let set = &set;
        let domain_list = domain_list
            .into_iter()
            .map(|n| TrieKey::from(n))
            .collect::<Vec<_>>();
        let domain_list = &domain_list;
        b.iter(|| {
            for n in domain_list {
                assert!(set.contains(n.as_slice()));
            }
        })
    }

    #[bench]
    fn bench_domain_set(b: &mut test::Bencher) {
        let domain_list = get_domain_list();
        let mut set = DomainSet::new();
        for name in domain_list.iter() {
            set.insert(name.clone());
        }
        let set = &set;
        let domain_list = &domain_list;
        b.iter(|| {
            for n in domain_list {
                assert!(set.contains(&n));
            }
        })
    }

    #[cfg(feature = "experimental-phf")]
    #[bench]
    fn bench_domain_phf(b: &mut test::Bencher) {
        let domain_list = get_domain_list();
        let mut set = DomainSet::new();
        for name in domain_list.iter() {
            set.insert(name.clone());
        }
        let set = phf::create_from_hashmap(set.0.0);
        let set = &set;

        let domain_list = &domain_list;
        b.iter(|| {
            for n in domain_list {
                assert!(set.get(&n).is_some());
            }
        })
    }
}
