use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

use crate::third_ext::PathBufAddExtensionExt;

pub struct InstallerBuilder {
    items: Vec<InstallItem>,
}

impl InstallerBuilder {
    pub fn add_item<T: Into<InstallItem>>(mut self, item: T) -> Self {
        self.items.push(item.into());
        self
    }

    pub fn build(self) -> Installer {
        Installer { items: self.items }
    }
}

#[derive(Debug)]
pub struct Installer {
    items: Vec<InstallItem>,
}

impl Installer {
    pub fn builder() -> InstallerBuilder {
        InstallerBuilder {
            items: Default::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn uninstall_strategy_of(&self, path: &Path) -> Option<&UninstallStrategy> {
        self.items
            .iter()
            .find(|item| item.path.as_path() == path)
            .map(|item| &item.options.uninstall_strategy)
    }
}

#[derive(Debug)]
pub struct InstallItem {
    path: PathBuf,
    file: Option<InstallContentOrPath>,
    options: InstallOptions,
}

impl InstallItem {
    #[inline]
    pub fn is_file(&self) -> bool {
        self.file.is_some()
    }

    #[inline]
    pub fn is_directory(&self) -> bool {
        !self.is_file()
    }
}

#[derive(Debug, Default)]
pub struct InstallOptions {
    mode: Option<u32>,
    install_strategy: InstallStrategy,
    uninstall_strategy: UninstallStrategy,
}

impl<'a, 'b> From<(&'a Path, &'b [u8])> for InstallItem {
    fn from((path, content): (&'a Path, &'b [u8])) -> Self {
        Self {
            path: path.to_path_buf(),
            file: Some(content.into()),
            options: Default::default(),
        }
    }
}

impl<'a, 'b> From<(&'a Path, &'b [u8], InstallStrategy)> for InstallItem {
    fn from((path, content, strategy): (&'a Path, &'b [u8], InstallStrategy)) -> Self {
        Self {
            path: path.to_path_buf(),
            file: Some(content.into()),
            options: InstallOptions {
                install_strategy: strategy,
                ..Default::default()
            },
        }
    }
}

impl<'a, 'b> From<(&'a Path, &'b [u8], InstallStrategy, UninstallStrategy)> for InstallItem {
    fn from(
        (path, content, install_strategy, uninstall_strategy): (
            &'a Path,
            &'b [u8],
            InstallStrategy,
            UninstallStrategy,
        ),
    ) -> Self {
        Self {
            path: path.to_path_buf(),
            file: Some(content.into()),
            options: InstallOptions {
                install_strategy,
                uninstall_strategy,
                ..Default::default()
            },
        }
    }
}

impl<'a, 'b> From<(&'a Path, &'b [u8], u32)> for InstallItem {
    #[inline]
    fn from((path, content, mode): (&'a Path, &'b [u8], u32)) -> Self {
        Self {
            path: path.to_path_buf(),
            file: Some(content.into()),
            options: InstallOptions {
                mode: Some(mode),
                ..Default::default()
            },
        }
    }
}

impl<'a, 'b> From<(&'a Path, &'b [u8], u32, InstallStrategy)> for InstallItem {
    #[inline]
    fn from((path, content, mode, strategy): (&'a Path, &'b [u8], u32, InstallStrategy)) -> Self {
        Self {
            path: path.to_path_buf(),
            file: Some(content.into()),
            options: InstallOptions {
                mode: Some(mode),
                install_strategy: strategy,
                ..Default::default()
            },
        }
    }
}

impl<'a, 'b> From<(&'a Path, &'b [u8], u32, InstallStrategy, UninstallStrategy)> for InstallItem {
    #[inline]
    fn from(
        (path, content, mode, install_strategy, uninstall_strategy): (
            &'a Path,
            &'b [u8],
            u32,
            InstallStrategy,
            UninstallStrategy,
        ),
    ) -> Self {
        Self {
            path: path.to_path_buf(),
            file: Some(content.into()),
            options: InstallOptions {
                mode: Some(mode),
                install_strategy,
                uninstall_strategy,
            },
        }
    }
}

impl<'a, 'b> From<(&'a str, &'b [u8], u32)> for InstallItem {
    #[inline]
    fn from((p, c, m): (&'a str, &'b [u8], u32)) -> Self {
        (Path::new(p), c, m).into()
    }
}

impl<'a, 'b> From<(&'a str, &'b [u8], u32, InstallStrategy)> for InstallItem {
    #[inline]
    fn from((p, c, m, s): (&'a str, &'b [u8], u32, InstallStrategy)) -> Self {
        (Path::new(p), c, m, s).into()
    }
}

impl<'a, 'b> From<(&'a str, &'b [u8], InstallStrategy)> for InstallItem {
    #[inline]
    fn from((p, c, s): (&'a str, &'b [u8], InstallStrategy)) -> Self {
        (Path::new(p), c, s).into()
    }
}

impl<'a, 'b> From<(&'a str, &'b [u8], InstallStrategy, UninstallStrategy)> for InstallItem {
    #[inline]
    fn from((p, c, si, su): (&'a str, &'b [u8], InstallStrategy, UninstallStrategy)) -> Self {
        (Path::new(p), c, si, su).into()
    }
}

impl<'a, 'b> From<(&'a str, &'b str, u32)> for InstallItem {
    #[inline]
    fn from((p, c, m): (&'a str, &'b str, u32)) -> Self {
        (Path::new(p), c.as_bytes(), m).into()
    }
}

impl<'a, 'b> From<(&'a str, &'b str, u32, InstallStrategy)> for InstallItem {
    #[inline]
    fn from((p, c, m, s): (&'a str, &'b str, u32, InstallStrategy)) -> Self {
        (Path::new(p), c.as_bytes(), m, s).into()
    }
}

impl<'a, 'b> From<(&'a str, &'b str, u32, InstallStrategy, UninstallStrategy)> for InstallItem {
    #[inline]
    fn from(
        (p, c, m, si, su): (&'a str, &'b str, u32, InstallStrategy, UninstallStrategy),
    ) -> Self {
        (Path::new(p), c.as_bytes(), m, si, su).into()
    }
}

impl<'a, 'b> From<(&'a str, &'b str, InstallStrategy)> for InstallItem {
    #[inline]
    fn from((p, c, s): (&'a str, &'b str, InstallStrategy)) -> Self {
        (Path::new(p), c.as_bytes(), s).into()
    }
}

impl<'a, 'b> From<(&'a str, &'b str, InstallStrategy, UninstallStrategy)> for InstallItem {
    #[inline]
    fn from((p, c, si, su): (&'a str, &'b str, InstallStrategy, UninstallStrategy)) -> Self {
        (Path::new(p), c.as_bytes(), si, su).into()
    }
}

impl<'a, 'b> From<(&'a Path, &'b Path)> for InstallItem {
    #[inline]
    fn from((src, dest): (&'a Path, &'b Path)) -> Self {
        (src.to_path_buf(), dest.to_path_buf()).into()
    }
}

impl From<(PathBuf, PathBuf)> for InstallItem {
    fn from((src, dest): (PathBuf, PathBuf)) -> Self {
        Self {
            path: dest,
            file: Some(src.into()),
            options: Default::default(),
        }
    }
}

/// 编号 110：`install_current_exe_to` 用 —— 二进制文件在 `service uninstall` 时**保留**，
/// 只有 `--purge` 才删除（与 CLI 的 `--purge` 文案一致）。
impl From<(PathBuf, PathBuf, UninstallStrategy)> for InstallItem {
    fn from((src, dest, strategy): (PathBuf, PathBuf, UninstallStrategy)) -> Self {
        Self {
            path: dest,
            file: Some(src.into()),
            options: InstallOptions {
                uninstall_strategy: strategy,
                ..Default::default()
            },
        }
    }
}

impl<'a> From<(PathBuf, &'a Path)> for InstallItem {
    #[inline]
    fn from((src, dest): (PathBuf, &'a Path)) -> Self {
        (src, dest.to_path_buf()).into()
    }
}

impl From<PathBuf> for InstallItem {
    #[inline]
    fn from(path: PathBuf) -> Self {
        Self {
            path,
            file: None,
            options: Default::default(),
        }
    }
}

impl From<(PathBuf, UninstallStrategy)> for InstallItem {
    #[inline]
    fn from((path, strategy): (PathBuf, UninstallStrategy)) -> Self {
        Self {
            path,
            file: None,
            options: InstallOptions {
                uninstall_strategy: strategy,
                ..Default::default()
            },
        }
    }
}

impl From<&Path> for InstallItem {
    #[inline]
    fn from(path: &Path) -> Self {
        path.to_path_buf().into()
    }
}

impl From<(&Path, UninstallStrategy)> for InstallItem {
    #[inline]
    fn from((path, strategy): (&Path, UninstallStrategy)) -> Self {
        (path.to_path_buf(), strategy).into()
    }
}

impl From<&str> for InstallItem {
    #[inline]
    fn from(path: &str) -> Self {
        Path::new(path).into()
    }
}

impl From<(&str, UninstallStrategy)> for InstallItem {
    #[inline]
    fn from((path, strategy): (&str, UninstallStrategy)) -> Self {
        (Path::new(path), strategy).into()
    }
}

#[derive(Debug)]
pub enum InstallContentOrPath {
    Content(Box<[u8]>),
    Path(PathBuf),
}

impl From<&[u8]> for InstallContentOrPath {
    fn from(value: &[u8]) -> Self {
        Self::Content(value.to_vec().into_boxed_slice())
    }
}

impl From<PathBuf> for InstallContentOrPath {
    #[inline]
    fn from(path: PathBuf) -> Self {
        Self::Path(path)
    }
}

impl From<&Path> for InstallContentOrPath {
    #[inline]
    fn from(path: &Path) -> Self {
        path.to_path_buf().into()
    }
}

impl From<&str> for InstallContentOrPath {
    #[inline]
    fn from(path: &str) -> Self {
        Path::new(path).into()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum InstallStrategy {
    Overide,
    Backup,
    Preserve,
}

impl Default for InstallStrategy {
    #[inline]
    fn default() -> Self {
        Self::Overide
    }
}

#[derive(Debug, PartialEq, Eq, Default)]
pub enum UninstallStrategy {
    Keep,
    #[default]
    Remove,
    /// If directory is empty, remove it.
    RemoveIfEmpty,
}

impl Installer {
    pub fn install(&self) -> io::Result<()> {
        for install_item in self.items.iter() {
            if let InstallItem {
                path: dest_path,
                file: Some(install_file),
                options:
                    InstallOptions {
                        #[cfg(unix)]
                        mode,
                        install_strategy: strategy,
                        ..
                    },
            } = install_item
            {
                let dest_path = dest_path.to_owned();
                let mut skip_write = false;
                let is_conf = dest_path.file_name().is_some_and(|n| n == "smartdns.conf");

                if dest_path.exists() {
                    match strategy {
                        InstallStrategy::Backup => {
                            let mut path = dest_path.clone();
                            path.append_extension("bak");
                            fs::copy(dest_path.as_path(), path)?;
                        }
                        InstallStrategy::Preserve => {
                            // 🌟 真正的绿色软件：发现存在配置，直接跳过生成，绝不乱塞文件！
                            skip_write = true;
                            if is_conf {
                                println!("💡 Found existing config file, using current settings.");
                            }
                        }
                        InstallStrategy::Overide => (),
                    }
                }

                if skip_write {
                    continue; // 直接跳过后面的写入流程
                }

                let dest_path = dest_path.as_path();

                // if let Some(dir) = dest_path.parent() {
                //     if !dir.exists() {
                //         fs::create_dir_all(dir)?;
                //     }
                // }

                match &install_file {
                    InstallContentOrPath::Content(bytes) => {
                        // 🔐 记下「打开之前是否已存在」：`opts.mode()` 只在**新建**文件时生效，
                        // 对已存在的文件无效，所以这条信息决定后面要不要显式校正权限。
                        // （权限校正在 Unix 上才做，其它平台用不到这个变量。）
                        #[cfg(unix)]
                        let existed = dest_path.exists();

                        let opts = {
                            let mut opts = OpenOptions::new();
                            // 🔐 必须带 truncate：只写 write(true) 而不截断时，新内容比旧的短
                            // 就会在文件末尾留下旧内容的尾巴，把 systemd 单元 / init 脚本 /
                            // launchd plist 写坏。服务文件平时不变长变短，所以升级一次才可能踩到。
                            opts.create(true).write(true).truncate(true);
                            #[cfg(unix)]
                            if let Some(mode) = *mode {
                                use std::os::unix::fs::OpenOptionsExt;
                                opts.mode(mode);
                            }
                            opts
                        };
                        let mut file = opts.open(dest_path)?;
                        file.write_all(bytes.as_ref())?;

                        // Ensure that the data/metadata is synced and catch errors before dropping
                        file.sync_all()?;
                        drop(file);

                        // 🔐 已存在的文件：`opts.mode()` 不起作用，显式把权限校正过来。
                        // 否则旧文件带着过宽或过窄的权限被沿用（例如从一个 0644 的旧版本
                        // 升级到要求 0640 的新版本），排障时很难联想到这里。
                        #[cfg(unix)]
                        if existed && let Some(mode) = *mode {
                            use std::os::unix::fs::PermissionsExt;
                            fs::set_permissions(dest_path, fs::Permissions::from_mode(mode))?;
                        }
                    }
                    InstallContentOrPath::Path(p) => {
                        fs::copy(p.as_path(), dest_path)?;
                    }
                };

                let display_path = match dest_path.canonicalize() {
                    Ok(path) => path
                        .to_string_lossy()
                        .strip_prefix(r"\\?\")
                        .map(str::to_string)
                        .unwrap_or_else(|| path.to_string_lossy().into_owned()),
                    Err(_) => dest_path.to_string_lossy().into_owned(),
                };

                if is_conf {
                    // 只在初次真正生成文件时才高亮提示
                    println!(
                        "💡 Generated default config file at \"{}\". Please edit before starting.",
                        display_path
                    );
                } else {
                    crate::log::info!("Installed file to \"{}\"", display_path);
                }
            } else {
                // directry
                if install_item.is_directory() && !install_item.path.exists() {
                    fs::create_dir_all(install_item.path.as_path())?;
                }
            }
        }
        Ok(())
    }

    pub fn uninstall(&self, purge: bool) -> io::Result<usize> {
        let mut n = 0;
        for install_item in self.items.iter().rev() {
            let InstallItem {
                path,
                options:
                    InstallOptions {
                        uninstall_strategy, ..
                    },
                ..
            } = install_item;

            if !path.exists() {
                continue;
            }

            if purge || *uninstall_strategy == UninstallStrategy::Remove {
                if path.is_file() {
                    // 🌟 核心拆弹：容错删除！遇到占用报错只打印日志，绝不中断后续清理！
                    if let Err(err) = fs::remove_file(path) {
                        crate::log::warn!(
                            "Failed to remove file {:?} (maybe locked): {}",
                            path,
                            err
                        );
                    } else {
                        crate::log::info!("File {:?} removed", path);
                        n += 1;
                    }
                } else {
                    if let Err(err) = fs::remove_dir_all(path) {
                        crate::log::warn!("Failed to remove dir {:?}: {}", path, err);
                    } else {
                        crate::log::info!("Dir {:?} removed", path);
                        n += 1;
                    }
                }
            } else if install_item.is_directory()
                && matches!(uninstall_strategy, UninstallStrategy::RemoveIfEmpty if path.read_dir().map(|mut i| i.next().is_none()).unwrap_or(false))
            {
                if let Err(err) = fs::remove_dir_all(path) {
                    crate::log::warn!("Failed to remove empty dir {:?}: {}", path, err);
                } else {
                    crate::log::info!("Dir {:?} removed", path);
                    n += 1;
                }
            }
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {

    use chrono::Local;
    use std::path::Path;

    use super::*;

    #[test]
    fn test_install_success() {
        // 🔐 P3-14：这里原来写 `./logs/...`，依赖的是"build.rs 在源码树里建了那个目录"
        // 这个构建副作用。改用系统临时目录，测试就不再和构建时建了什么目录绑在一起。
        let file_path = std::env::temp_dir().join(format!(
            "smartdns-installer-abc-{}-{:#x}.txt",
            std::process::id(),
            Local::now().timestamp()
        ));
        let file_path = Path::new(file_path.as_path());

        assert!(!file_path.exists());

        let installer = Installer::builder()
            .add_item((file_path, b"hi123".as_ref(), 0o755))
            .build();
        installer.install().unwrap();
        assert!(file_path.exists());
        installer.uninstall(true).unwrap();
        assert!(!file_path.exists());
    }

    /// 🔐 问题 15：写服务文件时必须**先清空** —— 新内容比旧的短时，不能留下旧尾巴。
    ///
    /// 原实现用「覆盖」方式打开但没有 `truncate`，于是：
    /// 新版本的服务定义比旧的短时，旧内容会残留在文件末尾，把 systemd 单元 /
    /// init 脚本 / launchd plist **写坏**，服务可能起不来或行为异常。
    ///
    /// 这类文件平时不变长变短，所以**升级一次才可能踩到** —— 正因如此，
    /// 这条测试要显式做"先写长、再写短"，否则测不出问题。
    ///
    /// ⚠️ 本测试只用**系统临时目录**里的普通文件，不触碰任何真实服务注册
    /// （服务名 `smartdns-edge` 是编译期常量，无法隔离，因此绝不在这里执行 service 命令）。
    #[test]
    fn rewrite_must_truncate_stale_tail() {
        let file_path = std::env::temp_dir().join(format!(
            "smartdns-installer-trunc-{}-{:#x}.txt",
            std::process::id(),
            Local::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let _ = std::fs::remove_file(&file_path);

        // ① 先写一段**长**内容（模拟旧版服务文件）
        let long = b"[Unit]\nDescription=old long unit file\nExecStart=/usr/sbin/smartdns run\nRestart=always\n";
        let installer_long = Installer::builder()
            .add_item((file_path.as_path(), long.as_ref(), 0o644))
            .build();
        installer_long.install().unwrap();
        assert_eq!(
            std::fs::read(&file_path).unwrap().len(),
            long.len(),
            "长内容应当被写入"
        );

        // ② 再用**短**内容覆盖（模拟新版服务文件变短）
        let short = b"[Unit]\nDescription=new\n";
        let installer_short = Installer::builder()
            .add_item((file_path.as_path(), short.as_ref(), 0o644))
            .build();
        installer_short.install().unwrap();

        let got = std::fs::read(&file_path).unwrap();
        assert_eq!(
            got,
            short,
            "🔐 问题 15：新内容比旧的短时，文件里不得残留旧尾巴。\
             实际内容: {:?}",
            String::from_utf8_lossy(&got)
        );

        let _ = std::fs::remove_file(&file_path);
    }

    /// 编号 110：显式 `Keep` 策略的二进制在普通 `service uninstall` 后必须保留，
    /// 只有 `--purge` 才删除。
    #[test]
    fn keep_strategy_preserves_binary_on_plain_uninstall() {
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            Local::now().timestamp_nanos_opt().unwrap_or_default()
        );
        let src = std::env::temp_dir().join(format!("smartdns-installer-keep-src-{suffix}"));
        let dest = std::env::temp_dir().join(format!("smartdns-installer-keep-dest-{suffix}"));
        let _ = std::fs::remove_file(&dest);
        std::fs::write(&src, b"binary-content").unwrap();
        assert!(!dest.exists());

        let installer = Installer::builder()
            .add_item((src.clone(), dest.clone(), UninstallStrategy::Keep))
            .build();
        installer.install().unwrap();
        assert!(dest.exists(), "install() 应把二进制复制到目标路径");

        installer.uninstall(false).unwrap();
        assert!(
            dest.exists(),
            "编号 110：Keep 策略在普通 uninstall(false) 后必须保留二进制"
        );

        installer.uninstall(true).unwrap();
        assert!(!dest.exists(), "--purge 必须仍能删除二进制");

        let _ = std::fs::remove_file(&src);
        let _ = std::fs::remove_file(&dest);
    }

    /// 编号 110 反向保护：不带策略的 `(src, dest)` 必须继续走默认 `Remove`，
    /// 不能把全局默认值改成 `Keep`，否则服务单元 / init 脚本 / plist 会残留。
    #[test]
    fn default_strategy_still_removes_on_plain_uninstall() {
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            Local::now().timestamp_nanos_opt().unwrap_or_default()
        );
        let src = std::env::temp_dir().join(format!("smartdns-installer-remove-src-{suffix}"));
        let dest = std::env::temp_dir().join(format!("smartdns-installer-remove-dest-{suffix}"));
        let _ = std::fs::remove_file(&dest);
        std::fs::write(&src, b"unit-file-content").unwrap();
        assert!(!dest.exists());

        let installer = Installer::builder()
            .add_item((src.clone(), dest.clone()))
            .build();
        installer.install().unwrap();
        assert!(dest.exists());

        installer.uninstall(false).unwrap();
        assert!(
            !dest.exists(),
            "默认策略必须仍是 Remove：普通 uninstall(false) 应删除服务文件"
        );

        let _ = std::fs::remove_file(&src);
        let _ = std::fs::remove_file(&dest);
    }
}
