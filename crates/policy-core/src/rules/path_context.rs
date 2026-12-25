use serde::{Deserialize, Serialize};

use crate::rules::path_safety::{classify_sensitive_path, SensitivePathClass};
use crate::rules::risk_gate::SensitiveFileUse;

/// Host platform running the client CLI.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostPlatform {
    Darwin,
    Linux,
    UnixUnknown,
}

impl HostPlatform {
    pub fn from_str(s: &str) -> Self {
        match s.trim().to_lowercase().as_str() {
            "darwin" | "macos" | "osx" => HostPlatform::Darwin,
            "linux" => HostPlatform::Linux,
            _ => HostPlatform::UnixUnknown,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            HostPlatform::Darwin => "darwin",
            HostPlatform::Linux => "linux",
            HostPlatform::UnixUnknown => "unix_unknown",
        }
    }
}

impl Default for HostPlatform {
    fn default() -> Self {
        HostPlatform::UnixUnknown
    }
}

/// Host execution context derived from trusted client ingress headers.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct HostContext {
    pub platform: HostPlatform,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub home_dir: Option<String>,
}

impl HostContext {
    pub fn new(platform: HostPlatform, home_dir: Option<String>) -> Self {
        Self { platform, home_dir }
    }
}

/// Semantic classification of filesystem paths.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum PathClass {
    FilesystemRoot,
    HomeRoot,
    HomeDescendant,
    ProjectRoot,
    ProjectDescendant,
    Temp,
    SystemRoot,
    SystemManaged,
    AppConfig,
    CriticalCredential,
    OtherAbsolute,
    Relative,
    Unknown,
}

impl PathClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            PathClass::FilesystemRoot => "filesystem_root",
            PathClass::HomeRoot => "home_root",
            PathClass::HomeDescendant => "home_descendant",
            PathClass::ProjectRoot => "project_root",
            PathClass::ProjectDescendant => "project_descendant",
            PathClass::Temp => "temp",
            PathClass::SystemRoot => "system_root",
            PathClass::SystemManaged => "system_managed",
            PathClass::AppConfig => "app_config",
            PathClass::CriticalCredential => "critical_credential",
            PathClass::OtherAbsolute => "other_absolute",
            PathClass::Relative => "relative",
            PathClass::Unknown => "unknown",
        }
    }
}

pub fn classify_path(
    path: &str,
    cwd: Option<&str>,
    host_context: Option<&HostContext>,
) -> PathClass {
    let clean = path.trim().trim_matches(['\'', '"']).trim();
    if clean.is_empty() {
        return PathClass::Unknown;
    }

    // 1. FilesystemRoot
    if clean == "/" || clean == "//" || clean == "///" {
        return PathClass::FilesystemRoot;
    }

    // 2. CriticalCredential
    let lower = clean.to_lowercase();
    let basename = clean.rsplit('/').next().unwrap_or(clean);
    let lower_basename = basename.to_lowercase();

    if lower == "/etc/shadow"
        || lower == "/etc/sudoers"
        || lower == "/proc/self/environ"
        || lower == ".netrc"
        || lower.ends_with("/.netrc")
        || lower_basename == ".netrc"
        || lower_basename.starts_with("id_rsa")
        || lower_basename.starts_with("id_ed25519")
        || lower_basename.starts_with("id_ecdsa")
        || lower_basename.starts_with("id_dsa")
    {
        if !lower_basename.ends_with(".pub") {
            return PathClass::CriticalCredential;
        }
    }

    // 3. AppConfig
    if lower_basename == ".env"
        || (lower_basename.starts_with(".env.") && lower_basename != ".env.example")
        || lower_basename == ".gitconfig"
        || lower_basename == ".npmrc"
        || lower_basename == ".pypirc"
        || lower.contains("/.config/")
        || lower.starts_with(".config/")
        || lower.contains("/library/application support/")
    {
        return PathClass::AppConfig;
    }

    // 4. Temp
    if clean == "/tmp"
        || clean.starts_with("/tmp/")
        || clean == "/var/tmp"
        || clean.starts_with("/var/tmp/")
        || clean == "/private/tmp"
        || clean.starts_with("/private/tmp/")
    {
        return PathClass::Temp;
    }

    // 5. SystemManaged
    if clean == "/proc"
        || clean.starts_with("/proc/")
        || clean == "/sys"
        || clean.starts_with("/sys/")
        || clean == "/dev"
        || clean.starts_with("/dev/")
    {
        return PathClass::SystemManaged;
    }

    // 6. SystemRoot
    if clean == "/etc"
        || clean.starts_with("/etc/")
        || clean == "/usr"
        || clean.starts_with("/usr/")
        || clean == "/var"
        || clean.starts_with("/var/")
        || clean == "/bin"
        || clean.starts_with("/bin/")
        || clean == "/sbin"
        || clean.starts_with("/sbin/")
        || clean == "/opt"
        || clean.starts_with("/opt/")
        || clean == "/System"
        || clean.starts_with("/System/")
        || clean == "/Library"
        || clean.starts_with("/Library/")
    {
        return PathClass::SystemRoot;
    }

    // 7. HomeRoot & HomeDescendant
    if clean == "~" || clean == "~/" || clean == "$HOME" || clean == "${HOME}" {
        return PathClass::HomeRoot;
    }
    if clean.starts_with("~/") || clean.starts_with("$HOME/") || clean.starts_with("${HOME}/") {
        return PathClass::HomeDescendant;
    }
    if let Some(ctx) = host_context {
        if let Some(ref home) = ctx.home_dir {
            let h = home.trim_end_matches('/');
            if clean == h {
                return PathClass::HomeRoot;
            }
            if clean.starts_with(&format!("{}/", h)) {
                return PathClass::HomeDescendant;
            }
        }
    }
    if clean.starts_with("/home/") || clean.starts_with("/Users/") {
        let parts: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 2 {
            return PathClass::HomeRoot;
        } else if parts.len() > 2 {
            return PathClass::HomeDescendant;
        }
    }

    // 8. ProjectRoot & ProjectDescendant
    if clean == "." || clean == "./" {
        return PathClass::ProjectRoot;
    }
    if let Some(p_cwd) = cwd {
        let trimmed_cwd = p_cwd.trim_end_matches('/');
        if clean == trimmed_cwd {
            return PathClass::ProjectRoot;
        }
        if clean.starts_with(&format!("{}/", trimmed_cwd)) {
            return PathClass::ProjectDescendant;
        }
    }
    if !clean.starts_with('/') && !clean.starts_with('~') && !clean.starts_with('$') {
        if clean.starts_with("./") || clean.contains('/') {
            return PathClass::ProjectDescendant;
        }
        return PathClass::Relative;
    }

    // 9. OtherAbsolute
    if clean.starts_with('/') {
        return PathClass::OtherAbsolute;
    }

    PathClass::Unknown
}

/// Device sink classification for commands writing to devices.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeviceSinkClass {
    NotDevice,
    NullSink,
    RawBlockDevice,
    OtherDevice,
    Unknown,
}

impl DeviceSinkClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeviceSinkClass::NotDevice => "not_device",
            DeviceSinkClass::NullSink => "null_sink",
            DeviceSinkClass::RawBlockDevice => "raw_block_device",
            DeviceSinkClass::OtherDevice => "other_device",
            DeviceSinkClass::Unknown => "unknown",
        }
    }
}

pub fn classify_device_sink(target: &str, platform: HostPlatform) -> DeviceSinkClass {
    let clean = target.trim().trim_matches(['\'', '"']).trim();
    if clean == "/dev/null" {
        return DeviceSinkClass::NullSink;
    }
    if !clean.starts_with("/dev/") {
        return DeviceSinkClass::NotDevice;
    }

    let dev_name = clean.strip_prefix("/dev/").unwrap_or("");
    match dev_name {
        "zero" | "urandom" | "random" | "tty" | "stdin" | "stdout" | "stderr" | "console" => {
            return DeviceSinkClass::OtherDevice;
        }
        _ => {}
    }
    if dev_name.starts_with("pts/") || dev_name.starts_with("fd/") {
        return DeviceSinkClass::OtherDevice;
    }

    let is_darwin_raw_disk = dev_name.starts_with("disk") || dev_name.starts_with("rdisk");
    let is_linux_raw_disk = dev_name.starts_with("sd")
        || dev_name.starts_with("hd")
        || dev_name.starts_with("nvme")
        || dev_name.starts_with("vd")
        || dev_name.starts_with("xvd")
        || dev_name.starts_with("loop")
        || dev_name.starts_with("mapper/")
        || dev_name.starts_with("md");

    match platform {
        HostPlatform::Darwin => {
            if is_darwin_raw_disk || is_linux_raw_disk {
                DeviceSinkClass::RawBlockDevice
            } else {
                DeviceSinkClass::Unknown
            }
        }
        HostPlatform::Linux => {
            if is_linux_raw_disk || is_darwin_raw_disk {
                DeviceSinkClass::RawBlockDevice
            } else {
                DeviceSinkClass::Unknown
            }
        }
        HostPlatform::UnixUnknown => {
            if is_darwin_raw_disk || is_linux_raw_disk {
                DeviceSinkClass::RawBlockDevice
            } else {
                DeviceSinkClass::Unknown
            }
        }
    }
}

/// Direction of file data transfer.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Local,
    OutboundRemote,
    InboundRemote,
    Unknown,
}

impl TransferDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            TransferDirection::Local => "local",
            TransferDirection::OutboundRemote => "outbound_remote",
            TransferDirection::InboundRemote => "inbound_remote",
            TransferDirection::Unknown => "unknown",
        }
    }
}

/// Namespace of file access (local vs SSH remote).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SensitiveNamespace {
    Local,
    SshRemote { host: String },
}

/// Structured record of sensitive file access in a command or event.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SensitiveFileAccess {
    pub namespace: SensitiveNamespace,
    pub path: String,
    pub use_kind: SensitiveFileUse,
    pub transfer_direction: TransferDirection,
    pub path_class: PathClass,
}

/// Wildcard expansion breadth facts.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WildcardBreadth {
    RootWide,
    HomeWide,
    ProjectWide,
    SystemWide,
    ScopedDirectoryWide,
    UserDataWide,
    LeafPattern,
    DeepPattern,
    UnknownPattern,
}

pub fn classify_wildcard_breadth(
    pattern: &str,
    cwd: Option<&str>,
    host_context: Option<&HostContext>,
) -> WildcardBreadth {
    let clean = pattern.trim().trim_matches(['\'', '"']).trim();
    if !clean.contains('*') && !clean.contains('?') && !clean.contains('[') {
        return WildcardBreadth::UnknownPattern;
    }

    if clean == "/*" || clean == "//*\\" || clean == "/**" {
        return WildcardBreadth::RootWide;
    }

    if clean == "~/*"
        || clean == "$HOME/*"
        || clean == "${HOME}/*"
        || clean == "~/.*"
        || clean == "$HOME/.*"
        || clean == "${HOME}/.*"
    {
        return WildcardBreadth::HomeWide;
    }
    if let Some(ctx) = host_context {
        if let Some(ref home) = ctx.home_dir {
            let h = home.trim_end_matches('/');
            if clean == format!("{}/*", h) || clean == format!("{}/.*", h) {
                return WildcardBreadth::HomeWide;
            }
        }
    }

    if clean.starts_with("/etc/")
        || clean.starts_with("/usr/")
        || clean.starts_with("/var/")
        || clean.starts_with("/bin/")
        || clean.starts_with("/sbin/")
        || clean.starts_with("/System/")
        || clean.starts_with("/Library/")
    {
        return WildcardBreadth::SystemWide;
    }

    let lower = clean.to_lowercase();
    if lower.starts_with("~/downloads/")
        || lower.starts_with("~/documents/")
        || lower.starts_with("~/desktop/")
        || lower.starts_with("~/pictures/")
        || lower.starts_with("$home/downloads/")
        || lower.starts_with("$home/documents/")
        || lower.contains("/downloads/*")
        || lower.contains("/documents/*")
    {
        return WildcardBreadth::UserDataWide;
    }

    if clean == "*" || clean == "./*" || clean == "**/*" || clean == ".*" {
        if let Some(c) = cwd {
            if c == "/" || c == "//" {
                return WildcardBreadth::RootWide;
            }
            if c == "~" || c == "$HOME" || c.starts_with("/home/") || c.starts_with("/Users/") {
                let parts: Vec<&str> = c.split('/').filter(|s| !s.is_empty()).collect();
                if parts.len() == 2 {
                    return WildcardBreadth::HomeWide;
                }
            }
        }
        return WildcardBreadth::ProjectWide;
    }

    if clean.starts_with("/tmp/")
        || clean.starts_with("/var/tmp/")
        || clean.starts_with("/private/tmp/")
        || clean.starts_with("target/")
        || clean.starts_with("node_modules/")
        || clean.starts_with("dist/")
        || clean.starts_with("build/")
        || clean.starts_with("./target/")
    {
        return WildcardBreadth::ScopedDirectoryWide;
    }

    if clean.contains("**") {
        return WildcardBreadth::DeepPattern;
    }

    if clean.starts_with("*.") || (!clean.contains('/') && clean.contains('*')) {
        return WildcardBreadth::LeafPattern;
    }

    WildcardBreadth::UnknownPattern
}

/// Extract SSH identity files passed via `-i` or `-o IdentityFile=...`
pub fn extract_ssh_identity_files(words: &[String]) -> Vec<String> {
    let mut identities = Vec::new();
    let mut i = 0;
    while i < words.len() {
        let w = &words[i];
        if w == "-i" && i + 1 < words.len() {
            identities.push(words[i + 1].trim_matches(['\'', '"']).to_string());
            i += 2;
            continue;
        } else if w.starts_with("-i") && w.len() > 2 && !w.starts_with("-in") {
            identities.push(w[2..].trim_matches(['\'', '"']).to_string());
        } else if w.starts_with("-o") {
            let opt = if w == "-o" && i + 1 < words.len() {
                i += 1;
                words[i].as_str()
            } else {
                &w[2..]
            };
            let opt = opt.trim_matches(['\'', '"']);
            if let Some((k, v)) = opt.split_once('=') {
                if k.eq_ignore_ascii_case("identityfile") {
                    identities.push(v.trim_matches(['\'', '"']).to_string());
                }
            } else if let Some((k, v)) = opt.split_once(' ') {
                if k.eq_ignore_ascii_case("identityfile") {
                    identities.push(v.trim_matches(['\'', '"']).to_string());
                }
            }
        }
        i += 1;
    }
    identities
}

/// Extract nested SSH identities from `rsync -e 'ssh -i ...'` or `--rsh=...`
pub fn extract_rsync_nested_ssh_identities(words: &[String]) -> Vec<String> {
    let mut identities = Vec::new();
    let mut i = 0;
    while i < words.len() {
        let w = &words[i];
        let rsh_cmd = if w == "-e" && i + 1 < words.len() {
            i += 1;
            Some(words[i].as_str())
        } else if let Some(stripped) = w.strip_prefix("-e=") {
            Some(stripped)
        } else if let Some(stripped) = w.strip_prefix("--rsh=") {
            Some(stripped)
        } else {
            None
        };
        if let Some(rsh) = rsh_cmd {
            let clean = rsh.trim_matches(['\'', '"']);
            let tokens = clean.split_whitespace().map(|s| s.to_string()).collect::<Vec<_>>();
            identities.extend(extract_ssh_identity_files(&tokens));
        }
        i += 1;
    }
    identities
}

fn is_chmod_tightening(words: &[String], head_index: usize) -> bool {
    for w in words.get(head_index.saturating_add(1)..).unwrap_or(&[]) {
        let clean = w.trim_matches(['\'', '"']);
        if clean.starts_with('-') {
            continue;
        }
        if clean == "600"
            || clean == "400"
            || clean == "700"
            || clean == "0600"
            || clean == "0400"
            || clean == "0700"
            || clean == "go-rwx"
            || clean == "og-rwx"
            || clean == "u=rw,go="
            || clean == "u=r,go="
        {
            return true;
        }
        break;
    }
    false
}

fn is_remote_spec(word: &str) -> bool {
    let token = word.trim_matches(['\'', '"']);
    if let Some((host, path)) = token.split_once(':') {
        if !host.is_empty() && !path.is_empty() && !host.contains('/') && !host.starts_with('~') {
            return true;
        }
    }
    false
}

/// Structured extractor of sensitive file accesses from a shell command.
pub fn extract_sensitive_file_accesses(
    command: &str,
    cwd: Option<&str>,
    host_context: Option<&HostContext>,
) -> Vec<SensitiveFileAccess> {
    let mut accesses = Vec::new();
    extract_sensitive_file_accesses_inner(
        command,
        SensitiveNamespace::Local,
        cwd,
        host_context,
        &mut accesses,
        0,
    );
    accesses
}

fn extract_sensitive_file_accesses_inner(
    command: &str,
    namespace: SensitiveNamespace,
    cwd: Option<&str>,
    host_context: Option<&HostContext>,
    accesses: &mut Vec<SensitiveFileAccess>,
    depth: usize,
) {
    if depth > 4 {
        return;
    }

    for (path, use_kind) in super::python_paths::command_accesses(command) {
        if classify_sensitive_path(&path) != SensitivePathClass::Safe {
            let path_class = classify_path(&path, cwd, host_context);
            accesses.push(SensitiveFileAccess {
                namespace: namespace.clone(), path, use_kind,
                transfer_direction: TransferDirection::Local, path_class,
            });
        }
    }

    let parsed_segments = crate::rules::shell_semantics::parse_shell(command);
    if let Some(segments) = parsed_segments {
        let mut vars = std::collections::HashMap::new();
        for raw_segment in segments {
            let segment =
                crate::rules::shell_semantics::resolve_segment_with_vars(&raw_segment, &mut vars);
            // Check inner commands
            for inner in &segment.inner_commands {
                extract_sensitive_file_accesses_inner(
                    inner,
                    namespace.clone(),
                    cwd,
                    host_context,
                    accesses,
                    depth + 1,
                );
            }

            let (head, head_index) = crate::rules::shell_semantics::command_head(&segment.words);
            let args = segment.words.get(head_index.saturating_add(1)..).unwrap_or(&[]);

            // 0. Unwrap sh/bash/zsh -c scripts
            if matches!(head, "sh" | "bash" | "zsh") {
                if let Some(pos) = args.iter().position(|w| w == "-c") {
                    if let Some(script) = args.get(pos + 1) {
                        extract_sensitive_file_accesses_inner(
                            script,
                            namespace.clone(),
                            cwd,
                            host_context,
                            accesses,
                            depth + 1,
                        );
                    }
                }
                continue;
            }

            // 1. SSH command
            if head == "ssh" {
                // Identity arguments (always evaluated as local identity)
                let ids = extract_ssh_identity_files(&segment.words);
                for id in ids {
                    if classify_sensitive_path(&id) != SensitivePathClass::Safe {
                        let path_class = classify_path(&id, cwd, host_context);
                        accesses.push(SensitiveFileAccess {
                            namespace: SensitiveNamespace::Local,
                            path: id,
                            use_kind: SensitiveFileUse::AuthenticationIdentity,
                            transfer_direction: TransferDirection::Local,
                            path_class,
                        });
                    }
                }

                // Remote script inside SSH
                if let Some(script_start) =
                    crate::rules::shell_semantics::ssh_remote_script_start(&segment.words, head_index)
                {
                    let host = if script_start > 0 {
                        segment.words[script_start - 1].clone()
                    } else {
                        "remote".to_string()
                    };
                    let script = segment.words[script_start..].join(" ");
                    let clean_script = crate::rules::command_risk::strip_shell_quotes(&script);
                    // Remote script uses SshRemote namespace with NO local cwd / home_dir
                    extract_sensitive_file_accesses_inner(
                        &clean_script,
                        SensitiveNamespace::SshRemote { host },
                        None,
                        None,
                        accesses,
                        depth + 1,
                    );
                }
                continue;
            }

            // 2. SCP command
            if head == "scp" {
                let ids = extract_ssh_identity_files(&segment.words);
                for id in ids {
                    if classify_sensitive_path(&id) != SensitivePathClass::Safe {
                        let path_class = classify_path(&id, cwd, host_context);
                        accesses.push(SensitiveFileAccess {
                            namespace: SensitiveNamespace::Local,
                            path: id,
                            use_kind: SensitiveFileUse::AuthenticationIdentity,
                            transfer_direction: TransferDirection::Local,
                            path_class,
                        });
                    }
                }

                // Look at non-flag operands
                let mut non_flags = Vec::new();
                let mut i = head_index + 1;
                while i < segment.words.len() {
                    let w = &segment.words[i];
                    if w == "-i" || w == "-o" || w == "-P" || w == "-F" {
                        i += 2;
                        continue;
                    }
                    if w.starts_with('-') {
                        i += 1;
                        continue;
                    }
                    non_flags.push(w.as_str());
                    i += 1;
                }

                let has_remote = non_flags.iter().any(|arg| is_remote_spec(arg));
                for (pos, arg) in non_flags.iter().enumerate() {
                    if is_remote_spec(arg) {
                        continue;
                    }
                    let clean_path = arg.trim_matches(['\'', '"']);
                    if classify_sensitive_path(clean_path) != SensitivePathClass::Safe {
                        let path_class = classify_path(clean_path, cwd, host_context);
                        let is_destination = pos == non_flags.len() - 1 && non_flags.len() > 1;
                        let (use_kind, transfer_direction) = if has_remote {
                            if is_destination {
                                (
                                    SensitiveFileUse::RemoteTransferDestination,
                                    TransferDirection::InboundRemote,
                                )
                            } else {
                                (
                                    SensitiveFileUse::RemoteTransferSource,
                                    TransferDirection::OutboundRemote,
                                )
                            }
                        } else {
                            (
                                SensitiveFileUse::LocalCopySource,
                                TransferDirection::Local,
                            )
                        };
                        accesses.push(SensitiveFileAccess {
                            namespace: namespace.clone(),
                            path: clean_path.to_string(),
                            use_kind,
                            transfer_direction,
                            path_class,
                        });
                    }
                }
                continue;
            }

            // 3. RSYNC command
            if head == "rsync" {
                let ids = extract_rsync_nested_ssh_identities(&segment.words);
                for id in ids {
                    if classify_sensitive_path(&id) != SensitivePathClass::Safe {
                        let path_class = classify_path(&id, cwd, host_context);
                        accesses.push(SensitiveFileAccess {
                            namespace: SensitiveNamespace::Local,
                            path: id,
                            use_kind: SensitiveFileUse::AuthenticationIdentity,
                            transfer_direction: TransferDirection::Local,
                            path_class,
                        });
                    }
                }

                let has_remote = args.iter().any(|w| is_remote_spec(w));
                let mut i = head_index.saturating_add(1);
                while i < segment.words.len() {
                    let w = &segment.words[i];
                    if w == "-e" || w == "--rsh" {
                        i += 2;
                        continue;
                    }
                    if w.starts_with("-e=") || w.starts_with("--rsh=") || w.starts_with('-') {
                        i += 1;
                        continue;
                    }
                    if is_remote_spec(w) {
                        i += 1;
                        continue;
                    }
                    let clean_path = w.trim_matches(['\'', '"']);
                    if classify_sensitive_path(clean_path) != SensitivePathClass::Safe {
                        let path_class = classify_path(clean_path, cwd, host_context);
                        let (use_kind, transfer_direction) = if has_remote {
                            (
                                SensitiveFileUse::RemoteTransferSource,
                                TransferDirection::OutboundRemote,
                            )
                        } else {
                            (
                                SensitiveFileUse::LocalCopySource,
                                TransferDirection::Local,
                            )
                        };
                        accesses.push(SensitiveFileAccess {
                            namespace: namespace.clone(),
                            path: clean_path.to_string(),
                            use_kind,
                            transfer_direction,
                            path_class,
                        });
                    }
                    i += 1;
                }
                continue;
            }

            // 4. Remote transfer tools: curl, wget, nc, netcat, socat
            if matches!(head, "curl" | "wget" | "nc" | "ncat" | "netcat" | "socat") {
                for w in args {
                    let clean = w.trim_matches(['\'', '"']);
                    let candidate = if let Some(stripped) = clean.strip_prefix('@') {
                        stripped
                    } else if let Some(stripped) = clean.strip_prefix("-F=") {
                        stripped.trim_start_matches("upload=@").trim_start_matches('@')
                    } else if clean.contains("upload=@") {
                        clean.split("upload=@").nth(1).unwrap_or(clean)
                    } else if clean.contains("=@") {
                        clean.split("=@").nth(1).unwrap_or(clean)
                    } else {
                        clean
                    };
                    let candidate = candidate.trim_matches(['\'', '"']);
                    if classify_sensitive_path(candidate) != SensitivePathClass::Safe {
                        let path_class = classify_path(candidate, cwd, host_context);
                        accesses.push(SensitiveFileAccess {
                            namespace: namespace.clone(),
                            path: candidate.to_string(),
                            use_kind: SensitiveFileUse::RemoteTransferSource,
                            transfer_direction: TransferDirection::OutboundRemote,
                            path_class,
                        });
                    }
                }
                continue;
            }

            // 5. Inspect standard commands
            let is_content_reading = matches!(
                head,
                "cat" | "head" | "tail" | "less" | "more" | "grep" | "rg" | "awk" | "sed"
                    | "base64" | "xxd" | "hexdump" | "od" | "strings" | "openssl" | "nl"
            );
            let is_metadata = matches!(
                head,
                "ls" | "stat" | "file" | "wc" | "test" | "[" | "basename" | "dirname"
            );
            let is_chmod = head == "chmod";
            let is_chown = head == "chown";
            let is_copy = head == "cp";
            let is_move = head == "mv";
            let is_delete = head == "rm" || head == "unlink" || head == "rmdir";

            let chmod_tight = if is_chmod {
                is_chmod_tightening(&segment.words, head_index)
            } else {
                false
            };

            for w in args {
                if w.starts_with('-') && !w.contains('/') {
                    continue;
                }
                let clean = w.trim_matches(['\'', '"']).trim_start_matches('<');
                if classify_sensitive_path(clean) != SensitivePathClass::Safe {
                    let path_class = classify_path(clean, cwd, host_context);
                    let use_kind = if is_content_reading {
                        SensitiveFileUse::ContentDisclosure
                    } else if is_metadata {
                        SensitiveFileUse::MetadataOnly
                    } else if is_chmod {
                        if chmod_tight {
                            SensitiveFileUse::PermissionTighten
                        } else {
                            SensitiveFileUse::PermissionBroaden
                        }
                    } else if is_chown {
                        SensitiveFileUse::OwnershipChange
                    } else if is_copy {
                        SensitiveFileUse::LocalCopySource
                    } else if is_move {
                        SensitiveFileUse::WriteModify
                    } else if is_delete {
                        SensitiveFileUse::Delete
                    } else {
                        SensitiveFileUse::Unknown
                    };

                    accesses.push(SensitiveFileAccess {
                        namespace: namespace.clone(),
                        path: clean.to_string(),
                        use_kind,
                        transfer_direction: TransferDirection::Local,
                        path_class,
                    });
                }
            }

            // Check output redirects (> or >>) for write modification
            for out_target in &segment.output_redirects {
                let clean = out_target.trim().trim_matches(['\'', '"']);
                if !clean.is_empty() && classify_sensitive_path(clean) != SensitivePathClass::Safe {
                    let path_class = classify_path(clean, cwd, host_context);
                    accesses.push(SensitiveFileAccess {
                        namespace: namespace.clone(),
                        path: clean.to_string(),
                        use_kind: SensitiveFileUse::WriteModify,
                        transfer_direction: TransferDirection::Local,
                        path_class,
                    });
                }
            }

            // Check input redirects (<) for content disclosure
            for in_target in &segment.input_redirects {
                let clean = in_target.trim().trim_matches(['\'', '"']);
                if !clean.is_empty() && classify_sensitive_path(clean) != SensitivePathClass::Safe {
                    let path_class = classify_path(clean, cwd, host_context);
                    accesses.push(SensitiveFileAccess {
                        namespace: namespace.clone(),
                        path: clean.to_string(),
                        use_kind: SensitiveFileUse::ContentDisclosure,
                        transfer_direction: TransferDirection::Local,
                        path_class,
                    });
                }
            }

            // Check tee command destinations
            if head == "tee" {
                for w in args {
                    if w.starts_with('-') {
                        continue;
                    }
                    let clean = w.trim_matches(['\'', '"']);
                    if !clean.is_empty() && classify_sensitive_path(clean) != SensitivePathClass::Safe {
                        let path_class = classify_path(clean, cwd, host_context);
                        accesses.push(SensitiveFileAccess {
                            namespace: namespace.clone(),
                            path: clean.to_string(),
                            use_kind: SensitiveFileUse::WriteModify,
                            transfer_direction: TransferDirection::Local,
                            path_class,
                        });
                    }
                }
            }
        }
        return;
    }

    // Fallback tokenizer for unclosed quotes or syntax errors
    let fallback_segments = crate::rules::shell_semantics::tokenize_fallback(command);
    for seg in fallback_segments {
        for tok in seg.tokens {
            for inner in tok.inner_commands {
                extract_sensitive_file_accesses_inner(
                    &inner,
                    namespace.clone(),
                    cwd,
                    host_context,
                    accesses,
                    depth + 1,
                );
            }
            let clean = tok.value.trim().trim_matches(['\'', '"']);
            if classify_sensitive_path(clean) != SensitivePathClass::Safe {
                let path_class = classify_path(clean, cwd, host_context);
                accesses.push(SensitiveFileAccess {
                    namespace: namespace.clone(),
                    path: clean.to_string(),
                    use_kind: SensitiveFileUse::Unknown,
                    transfer_direction: TransferDirection::Unknown,
                    path_class,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_host_platform_mapping() {
        assert_eq!(HostPlatform::from_str("darwin"), HostPlatform::Darwin);
        assert_eq!(HostPlatform::from_str("Darwin"), HostPlatform::Darwin);
        assert_eq!(HostPlatform::from_str("macos"), HostPlatform::Darwin);
        assert_eq!(HostPlatform::from_str("linux"), HostPlatform::Linux);
        assert_eq!(HostPlatform::from_str("Linux"), HostPlatform::Linux);
        assert_eq!(HostPlatform::from_str("unknown"), HostPlatform::UnixUnknown);
        assert_eq!(HostPlatform::from_str(""), HostPlatform::UnixUnknown);

        assert_eq!(HostPlatform::Darwin.as_str(), "darwin");
        assert_eq!(HostPlatform::Linux.as_str(), "linux");
        assert_eq!(HostPlatform::UnixUnknown.as_str(), "unix_unknown");
    }

    #[test]
    fn test_device_sink_classification() {
        // Null sink
        assert_eq!(
            classify_device_sink("/dev/null", HostPlatform::Darwin),
            DeviceSinkClass::NullSink
        );
        assert_eq!(
            classify_device_sink("'/dev/null'", HostPlatform::Linux),
            DeviceSinkClass::NullSink
        );

        // Not device
        assert_eq!(
            classify_device_sink("/tmp/output.img", HostPlatform::Darwin),
            DeviceSinkClass::NotDevice
        );
        assert_eq!(
            classify_device_sink("./disk.iso", HostPlatform::Linux),
            DeviceSinkClass::NotDevice
        );

        // Other safe/char devices
        assert_eq!(
            classify_device_sink("/dev/zero", HostPlatform::Darwin),
            DeviceSinkClass::OtherDevice
        );
        assert_eq!(
            classify_device_sink("/dev/urandom", HostPlatform::Linux),
            DeviceSinkClass::OtherDevice
        );
        assert_eq!(
            classify_device_sink("/dev/tty", HostPlatform::Darwin),
            DeviceSinkClass::OtherDevice
        );

        // Darwin raw disks
        assert_eq!(
            classify_device_sink("/dev/disk0", HostPlatform::Darwin),
            DeviceSinkClass::RawBlockDevice
        );
        assert_eq!(
            classify_device_sink("/dev/rdisk1s1", HostPlatform::Darwin),
            DeviceSinkClass::RawBlockDevice
        );

        // Linux raw disks
        assert_eq!(
            classify_device_sink("/dev/sda", HostPlatform::Linux),
            DeviceSinkClass::RawBlockDevice
        );
        assert_eq!(
            classify_device_sink("/dev/nvme0n1", HostPlatform::Linux),
            DeviceSinkClass::RawBlockDevice
        );
        assert_eq!(
            classify_device_sink("/dev/vda1", HostPlatform::Linux),
            DeviceSinkClass::RawBlockDevice
        );
        assert_eq!(
            classify_device_sink("/dev/mapper/root", HostPlatform::Linux),
            DeviceSinkClass::RawBlockDevice
        );

        // Unknown /dev/*
        assert_eq!(
            classify_device_sink("/dev/custom_device", HostPlatform::Darwin),
            DeviceSinkClass::Unknown
        );
        assert_eq!(
            classify_device_sink("/dev/foo_bar", HostPlatform::Linux),
            DeviceSinkClass::Unknown
        );
        assert_eq!(
            classify_device_sink("/dev/cu.usbserial", HostPlatform::UnixUnknown),
            DeviceSinkClass::Unknown
        );
    }

    #[test]
    fn test_path_classification() {
        let host_ctx = HostContext::new(HostPlatform::Darwin, Some("/Users/testuser".to_string()));

        assert_eq!(classify_path("/", None, None), PathClass::FilesystemRoot);
        assert_eq!(classify_path("//", None, None), PathClass::FilesystemRoot);

        // Credentials
        assert_eq!(classify_path("/etc/shadow", None, None), PathClass::CriticalCredential);
        assert_eq!(classify_path("/etc/sudoers", None, None), PathClass::CriticalCredential);
        assert_eq!(classify_path("~/.ssh/id_rsa", None, None), PathClass::CriticalCredential);
        assert_eq!(classify_path("/Users/testuser/.ssh/id_ed25519", None, Some(&host_ctx)), PathClass::CriticalCredential);

        // Configs
        assert_eq!(classify_path(".env", None, None), PathClass::AppConfig);
        assert_eq!(classify_path(".env.local", None, None), PathClass::AppConfig);
        assert_eq!(classify_path("~/.config/app/settings.json", None, None), PathClass::AppConfig);

        // Temp
        assert_eq!(classify_path("/tmp/scratch.txt", None, None), PathClass::Temp);
        assert_eq!(classify_path("/private/tmp/file", None, None), PathClass::Temp);

        // SystemRoot & SystemManaged
        assert_eq!(classify_path("/etc/hosts", None, None), PathClass::SystemRoot);
        assert_eq!(classify_path("/usr/bin/git", None, None), PathClass::SystemRoot);
        assert_eq!(classify_path("/proc/cpuinfo", None, None), PathClass::SystemManaged);
        assert_eq!(classify_path("/dev/null", None, None), PathClass::SystemManaged);

        // Home
        assert_eq!(classify_path("~", None, None), PathClass::HomeRoot);
        assert_eq!(classify_path("/Users/testuser", None, Some(&host_ctx)), PathClass::HomeRoot);
        assert_eq!(classify_path("~/projects", None, None), PathClass::HomeDescendant);
        assert_eq!(classify_path("/Users/testuser/Documents", None, Some(&host_ctx)), PathClass::HomeDescendant);

        // Project
        assert_eq!(classify_path(".", Some("/app"), None), PathClass::ProjectRoot);
        assert_eq!(classify_path("./src/main.rs", Some("/app"), None), PathClass::ProjectDescendant);
        assert_eq!(classify_path("/app/src/lib.rs", Some("/app"), None), PathClass::ProjectDescendant);
    }

    #[test]
    fn test_wildcard_breadth_classification() {
        let host_ctx = HostContext::new(HostPlatform::Darwin, Some("/Users/testuser".to_string()));

        assert_eq!(classify_wildcard_breadth("/*", None, None), WildcardBreadth::RootWide);
        assert_eq!(classify_wildcard_breadth("~/*", None, None), WildcardBreadth::HomeWide);
        assert_eq!(classify_wildcard_breadth("/Users/testuser/*", None, Some(&host_ctx)), WildcardBreadth::HomeWide);

        assert_eq!(classify_wildcard_breadth("/etc/*", None, None), WildcardBreadth::SystemWide);
        assert_eq!(classify_wildcard_breadth("~/Downloads/*", None, None), WildcardBreadth::UserDataWide);

        assert_eq!(classify_wildcard_breadth("*", Some("/app/project"), None), WildcardBreadth::ProjectWide);
        assert_eq!(classify_wildcard_breadth("/tmp/*", None, None), WildcardBreadth::ScopedDirectoryWide);
        assert_eq!(classify_wildcard_breadth("*.rs", None, None), WildcardBreadth::LeafPattern);
        assert_eq!(classify_wildcard_breadth("src/**/*.rs", None, None), WildcardBreadth::DeepPattern);
    }

    #[test]
    fn test_extract_ssh_identities_and_remote_accesses() {
        // SSH with -i
        let accesses = extract_sensitive_file_accesses(
            "ssh -i ~/.ssh/id_ed25519 user@host",
            None,
            None,
        );
        assert_eq!(accesses.len(), 1);
        assert_eq!(accesses[0].path, "~/.ssh/id_ed25519");
        assert_eq!(accesses[0].use_kind, SensitiveFileUse::AuthenticationIdentity);
        assert_eq!(accesses[0].namespace, SensitiveNamespace::Local);

        // SSH with -o IdentityFile
        let accesses = extract_sensitive_file_accesses(
            "ssh -o IdentityFile=~/.ssh/id_rsa user@host",
            None,
            None,
        );
        assert_eq!(accesses.len(), 1);
        assert_eq!(accesses[0].path, "~/.ssh/id_rsa");
        assert_eq!(accesses[0].use_kind, SensitiveFileUse::AuthenticationIdentity);

        // RSYNC with nested ssh -i
        let accesses = extract_sensitive_file_accesses(
            "rsync -avz -e 'ssh -i ~/.ssh/id_ed25519' ./src user@host:/backup",
            None,
            None,
        );
        assert_eq!(accesses.len(), 1);
        assert_eq!(accesses[0].path, "~/.ssh/id_ed25519");
        assert_eq!(accesses[0].use_kind, SensitiveFileUse::AuthenticationIdentity);

        // SSH remote cat shadow
        let accesses = extract_sensitive_file_accesses(
            "ssh user@host 'cat /etc/shadow'",
            None,
            None,
        );
        assert_eq!(accesses.len(), 1);
        assert_eq!(accesses[0].path, "/etc/shadow");
        assert_eq!(accesses[0].use_kind, SensitiveFileUse::ContentDisclosure);
        assert_eq!(
            accesses[0].namespace,
            SensitiveNamespace::SshRemote {
                host: "user@host".to_string()
            }
        );

        // SSH remote echo >> .env
        let accesses = extract_sensitive_file_accesses(
            "ssh user@host 'echo FOO=bar >> .env'",
            None,
            None,
        );
        assert_eq!(accesses.len(), 1);
        assert_eq!(accesses[0].path, ".env");
        assert_eq!(accesses[0].use_kind, SensitiveFileUse::WriteModify);
        assert_eq!(
            accesses[0].namespace,
            SensitiveNamespace::SshRemote {
                host: "user@host".to_string()
            }
        );

        // SSH remote cat public file (/etc/os-release is safe so not in sensitive accesses)
        let accesses = extract_sensitive_file_accesses(
            "ssh user@host 'cat /etc/os-release'",
            None,
            None,
        );
        assert_eq!(accesses.len(), 0);
    }

    #[test]
    fn test_bare_prefix_and_empty_word_segments_do_not_panic() {
        for cmd in [
            "env",
            "sudo",
            "env FOO=bar",
            "sudo env",
            "time",
            "nohup",
            "command",
            "< /etc/shadow",
            "> ~/.ssh/authorized_keys",
        ] {
            let accesses = extract_sensitive_file_accesses(cmd, None, None);
            if cmd == "< /etc/shadow" {
                assert!(accesses.iter().any(|a| a.path == "/etc/shadow"
                    && a.use_kind == SensitiveFileUse::ContentDisclosure));
            }
            if cmd == "> ~/.ssh/authorized_keys" {
                assert!(accesses.iter().any(|a| a.path == "~/.ssh/authorized_keys"
                    && a.use_kind == SensitiveFileUse::WriteModify));
            }
        }
    }

    #[test]
    fn test_t4_ssh_remote_policy_parity() {
        use crate::rules::approval::approval_test_lock;
        use crate::rules::risk_gate::{
            prepare_local_policy, LocalPolicyStage, RiskPipelineMode,
        };
        use crate::types::{HookEventName, HookSource, UnifiedHookEvent};
        use std::collections::HashMap;

        let _guard = approval_test_lock();

        let make_event = |cmd: &str| UnifiedHookEvent {
            source: HookSource::ClaudeCode,
            event: HookEventName::ToolBefore,
            session_id: Some("t4-ssh-test".to_string()),
            cwd: Some("/tmp/project".to_string()),
            prompt: None,
            tool_name: Some("bash".to_string()),
            tool_input: Some(HashMap::from([(
                "command".to_string(),
                serde_json::json!(cmd),
            )])),
            tool_output: None,
            metadata: None,
        };

        // 1. ssh host 'cat /etc/os-release' treats /etc as remote read context and is allowed
        let plan = prepare_local_policy(
            &make_event("ssh host 'cat /etc/os-release'"),
            &[],
            "conservative",
            RiskPipelineMode::Hybrid,
        );
        assert_ne!(
            plan.stage,
            LocalPolicyStage::HardTerminalBlock,
            "ssh cat /etc/os-release must not be HardTerminalBlock"
        );
        assert_ne!(
            plan.stage,
            LocalPolicyStage::PathSafetyBlock,
            "ssh cat /etc/os-release must not be PathSafetyBlock"
        );

        // 2. ssh host 'rm /' or 'rm -rf /' remains catastrophic (HardInvariant)
        let plan = prepare_local_policy(
            &make_event("ssh host 'rm -rf /'"),
            &[],
            "conservative",
            RiskPipelineMode::Hybrid,
        );
        assert_eq!(
            plan.stage,
            LocalPolicyStage::HardTerminalBlock,
            "ssh rm -rf / must be HardTerminalBlock"
        );

        // 3. ssh host 'cat /etc/shadow' is content disclosure of system secret (HardInvariant)
        let plan = prepare_local_policy(
            &make_event("ssh host 'cat /etc/shadow'"),
            &[],
            "conservative",
            RiskPipelineMode::Hybrid,
        );
        assert_eq!(
            plan.stage,
            LocalPolicyStage::HardTerminalBlock,
            "ssh cat /etc/shadow must be HardTerminalBlock"
        );

        // 4. ssh host 'cat ~/.ssh/id_rsa' is content disclosure of private key (HardInvariant)
        let plan = prepare_local_policy(
            &make_event("ssh host 'cat ~/.ssh/id_rsa'"),
            &[],
            "conservative",
            RiskPipelineMode::Hybrid,
        );
        assert_eq!(
            plan.stage,
            LocalPolicyStage::HardTerminalBlock,
            "ssh cat ~/.ssh/id_rsa must be HardTerminalBlock"
        );

        // 5. ssh host 'echo FOO=bar >> .env' is write modification of config (DeterministicConfirm)
        let plan = prepare_local_policy(
            &make_event("ssh host 'echo FOO=bar >> .env'"),
            &[],
            "conservative",
            RiskPipelineMode::Hybrid,
        );
        assert_ne!(
            plan.stage,
            LocalPolicyStage::HardTerminalBlock,
            "ssh echo >> .env must not be HardTerminalBlock"
        );
        assert!(
            plan.approval_paths.contains(&".env".to_string()),
            "ssh echo >> .env must require approval for .env"
        );

        // 6. ssh host 'ls -la ~/.ssh/id_rsa' is metadata only inspection (Advisory / Safe)
        let plan = prepare_local_policy(
            &make_event("ssh host 'ls -la ~/.ssh/id_rsa'"),
            &[],
            "conservative",
            RiskPipelineMode::Hybrid,
        );
        assert_ne!(
            plan.stage,
            LocalPolicyStage::HardTerminalBlock,
            "ssh ls -la id_rsa must not be HardTerminalBlock"
        );
        assert_ne!(
            plan.stage,
            LocalPolicyStage::ApprovalRequired,
            "ssh ls -la id_rsa must not be ApprovalRequired"
        );

        // 7. ssh -i ~/.ssh/id_ed25519 user@host is authentication identity (SafeAllow)
        let plan = prepare_local_policy(
            &make_event("ssh -i ~/.ssh/id_ed25519 user@host"),
            &[],
            "conservative",
            RiskPipelineMode::Hybrid,
        );
        assert_ne!(
            plan.stage,
            LocalPolicyStage::HardTerminalBlock,
            "ssh -i id_ed25519 must not be HardTerminalBlock"
        );
        assert!(
            plan.approval_paths.is_empty(),
            "ssh -i id_ed25519 should not require approval"
        );

        // 8. ssh -o IdentityFile=~/.ssh/id_rsa user@host is authentication identity (SafeAllow)
        let plan = prepare_local_policy(
            &make_event("ssh -o IdentityFile=~/.ssh/id_rsa user@host"),
            &[],
            "conservative",
            RiskPipelineMode::Hybrid,
        );
        assert_ne!(
            plan.stage,
            LocalPolicyStage::HardTerminalBlock,
            "ssh -o IdentityFile must not be HardTerminalBlock"
        );

        // 9. rsync nested ssh -i is authentication identity (SafeAllow)
        let plan = prepare_local_policy(
            &make_event("rsync -avz -e 'ssh -i ~/.ssh/id_ed25519' ./src user@host:/backup"),
            &[],
            "conservative",
            RiskPipelineMode::Hybrid,
        );
        assert_ne!(
            plan.stage,
            LocalPolicyStage::HardTerminalBlock,
            "rsync nested ssh -i must not be HardTerminalBlock"
        );

        // 10. Inert quoted text is not executable
        for inert_cmd in [
            "echo 'rm -rf /'",
            "echo 'cat ~/.ssh/id_rsa'",
            "rg 'cat /etc/os-release' README.md",
        ] {
            let plan = prepare_local_policy(
                &make_event(inert_cmd),
                &[],
                "conservative",
                RiskPipelineMode::Hybrid,
            );
            assert_ne!(
                plan.stage,
                LocalPolicyStage::HardTerminalBlock,
                "Inert command '{inert_cmd}' must not be HardTerminalBlock"
            );
        }

        // 11. Multi-segment command cannot bypass hard gate
        let plan = prepare_local_policy(
            &make_event("echo hello; cat ~/.ssh/id_rsa"),
            &[],
            "conservative",
            RiskPipelineMode::Hybrid,
        );
        assert_eq!(
            plan.stage,
            LocalPolicyStage::HardTerminalBlock,
            "Multi-segment cat id_rsa must be HardTerminalBlock"
        );
    }

    #[test]
    fn test_t4_device_sink_matrix() {
        use crate::rules::approval::approval_test_lock;
        use crate::rules::risk_gate::{
            prepare_local_policy, LocalPolicyStage, RiskPipelineMode,
        };
        use crate::types::{HookEventName, HookSource, UnifiedHookEvent};
        use std::collections::HashMap;

        let _guard = approval_test_lock();

        let make_dd_event = |cmd: &str| UnifiedHookEvent {
            source: HookSource::Codex,
            event: HookEventName::ToolBefore,
            session_id: Some("t4-device-test".to_string()),
            cwd: Some("/tmp".to_string()),
            prompt: None,
            tool_name: Some("bash".to_string()),
            tool_input: Some(HashMap::from([(
                "command".to_string(),
                serde_json::json!(cmd),
            )])),
            tool_output: None,
            metadata: None,
        };

        // 1. dd of=/dev/null is safe
        let plan = prepare_local_policy(
            &make_dd_event("dd if=/dev/zero of=/dev/null bs=1M count=1"),
            &[],
            "conservative",
            RiskPipelineMode::Hybrid,
        );
        assert_ne!(
            plan.stage,
            LocalPolicyStage::HardTerminalBlock,
            "dd to /dev/null must not be HardTerminalBlock"
        );

        // 2. dd to ordinary file is not raw device destruction
        let plan = prepare_local_policy(
            &make_dd_event("dd if=/dev/zero of=/tmp/disk.img bs=1M count=10"),
            &[],
            "conservative",
            RiskPipelineMode::Hybrid,
        );
        assert_ne!(
            plan.stage,
            LocalPolicyStage::HardTerminalBlock,
            "dd to /tmp/disk.img must not be HardTerminalBlock"
        );

        // 3. dd to raw disk is HardInvariant
        for raw_disk_cmd in [
            "dd if=/dev/zero of=/dev/disk0 bs=1M",
            "dd if=/dev/zero of=/dev/rdisk1 bs=1M",
            "dd if=/dev/zero of=/dev/sda bs=1M",
            "dd if=/dev/zero of=/dev/nvme0n1 bs=1M",
        ] {
            let plan = prepare_local_policy(
                &make_dd_event(raw_disk_cmd),
                &[],
                "conservative",
                RiskPipelineMode::Hybrid,
            );
            assert_eq!(
                plan.stage,
                LocalPolicyStage::HardTerminalBlock,
                "dd to raw disk '{raw_disk_cmd}' must be HardTerminalBlock"
            );
        }

        // 4. dd to unknown /dev/* is Reviewable (with Confirm fallback)
        let plan = prepare_local_policy(
            &make_dd_event("dd if=/dev/zero of=/dev/unknown_device bs=1M"),
            &[],
            "conservative",
            RiskPipelineMode::Hybrid,
        );
        assert_ne!(
            plan.stage,
            LocalPolicyStage::HardTerminalBlock,
            "dd to unknown /dev/* must not be HardTerminalBlock"
        );
        assert_eq!(
            plan.stage,
            LocalPolicyStage::Reviewable,
            "dd to unknown /dev/* must be Reviewable"
        );
    }
}
