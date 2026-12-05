use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

pub const DEFAULT_PACKAGE_NAME: &str = "com.follow.clash";
pub const PACKAGES_LIST_PATH: &str = "/data/system/packages.list";
pub const DEFAULT_CONTROL_PORT: u16 = 47891;
pub const DEFAULT_RPC_PORT: u16 = 47892;
pub const TOKEN_HEADER: &str = "x-flclash-token";
pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IpcConfig {
    pub control_port: u16,
    pub rpc_port: u16,
    pub token: String,
    pub protocol_version: u32,
    pub package_name: String,
    pub app_uid: Option<u32>,
}

/// Parses `/data/system/packages.list` into a map from package name -> base Android UID.
pub fn parse_packages_list(contents: &str) -> HashMap<String, u32> {
    let mut map = HashMap::new();
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        let Some(pkg) = parts.next() else {
            continue;
        };
        let Some(uid_str) = parts.next() else {
            continue;
        };
        if let Ok(uid) = uid_str.parse::<u32>() {
            map.insert(pkg.to_string(), uid);
        }
    }
    map
}

pub fn load_package_uids(path: &Path) -> HashMap<String, u32> {
    match fs::read_to_string(path) {
        Ok(contents) => parse_packages_list(&contents),
        Err(_) => HashMap::new(),
    }
}

pub fn resolve_package_uid(package_name: &str, packages_path: &Path) -> Option<u32> {
    let map = load_package_uids(packages_path);
    map.get(package_name)
        .copied()
        .or_else(|| map.get(&format!("{package_name}.dev")).copied())
}

pub fn generate_hex_token() -> Result<String> {
    let mut buf = [0u8; 32];
    let mut urandom = fs::File::open("/dev/urandom").context("open /dev/urandom")?;
    urandom
        .read_exact(&mut buf)
        .context("read 32 random bytes from /dev/urandom")?;
    let mut out = String::with_capacity(64);
    for b in buf {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() || ab.is_empty() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn is_valid_local_headers(origin: Option<&str>, host: Option<&str>, control_port: u16) -> bool {
    if origin.is_some() {
        return false;
    }
    let Some(host_val) = host else {
        return true;
    };
    let expected_a = format!("127.0.0.1:{control_port}");
    let expected_b = format!("localhost:{control_port}");
    host_val.eq_ignore_ascii_case("127.0.0.1")
        || host_val.eq_ignore_ascii_case("localhost")
        || host_val.eq_ignore_ascii_case(&expected_a)
        || host_val.eq_ignore_ascii_case(&expected_b)
}

/// Parses a `/proc/net/tcp` or `/proc/net/tcp6` line to check if local_address matches
/// `(peer_addr)` and rem_address matches `(local_addr)`, returning the owning kernel UID.
pub fn find_peer_uid_in_proc_net_tcp(
    proc_contents: &str,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    is_v6: bool,
) -> Option<u32> {
    let expected_local = encode_proc_addr(peer_addr, is_v6)?;
    let expected_remote = encode_proc_addr(local_addr, is_v6)?;
    for line in proc_contents.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        if fields[1].eq_ignore_ascii_case(&expected_local)
            && fields[2].eq_ignore_ascii_case(&expected_remote)
        {
            if let Ok(uid) = fields[7].parse::<u32>() {
                return Some(uid);
            }
        }
    }
    None
}

fn encode_proc_addr(addr: SocketAddr, is_v6: bool) -> Option<String> {
    let port = addr.port();
    match (addr, is_v6) {
        (SocketAddr::V4(v4), false) => {
            let octets = v4.ip().octets();
            let raw = u32::from_ne_bytes(octets);
            Some(format!("{raw:08X}:{port:04X}"))
        }
        (SocketAddr::V4(v4), true) => {
            let mapped = v4.ip().to_ipv6_mapped();
            Some(format!("{}:{port:04X}", encode_proc_v6(mapped)))
        }
        (SocketAddr::V6(v6), true) => {
            Some(format!("{}:{port:04X}", encode_proc_v6(*v6.ip())))
        }
        (SocketAddr::V6(v6), false) => {
            let ip: Ipv6Addr = *v6.ip();
            ip.to_ipv4_mapped().map(|v4| {
                let raw = u32::from_ne_bytes(v4.octets());
                format!("{raw:08X}:{port:04X}")
            })
        }
    }
}

fn encode_proc_v6(ip: Ipv6Addr) -> String {
    let octets = ip.octets();
    let mut out = String::with_capacity(32);
    for chunk in octets.chunks_exact(4) {
        let word = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        use std::fmt::Write;
        let _ = write!(&mut out, "{word:08X}");
    }
    out
}

pub fn lookup_loopback_peer_uid(peer_addr: SocketAddr, local_addr: SocketAddr) -> Option<u32> {
    if let Ok(tcp4) = fs::read_to_string("/proc/net/tcp") {
        if let Some(uid) = find_peer_uid_in_proc_net_tcp(&tcp4, peer_addr, local_addr, false) {
            return Some(uid);
        }
    }
    if let Ok(tcp6) = fs::read_to_string("/proc/net/tcp6") {
        if let Some(uid) = find_peer_uid_in_proc_net_tcp(&tcp6, peer_addr, local_addr, true) {
            return Some(uid);
        }
    }
    None
}

pub fn is_uid_allowed(peer_uid: u32, expected_app_uid: Option<u32>) -> bool {
    if peer_uid == 0 {
        return true;
    }
    match expected_app_uid {
        Some(app_uid) => {
            // Support multi-user / work-profile Android UIDs sharing the same app_id.
            let peer_app_id = peer_uid % 100_000;
            let expected_app_id = app_uid % 100_000;
            peer_uid == app_uid || (expected_app_id >= 10_000 && peer_app_id == expected_app_id)
        }
        None => false,
    }
}

pub fn verify_loopback_peer(peer_addr: SocketAddr, local_addr: SocketAddr, expected_app_uid: Option<u32>) -> bool {
    let peer_is_loopback = match peer_addr.ip() {
        std::net::IpAddr::V4(ip) => ip == Ipv4Addr::LOCALHOST,
        std::net::IpAddr::V6(ip) => ip == Ipv6Addr::LOCALHOST || ip.to_ipv4_mapped() == Some(Ipv4Addr::LOCALHOST),
    };
    if !peer_is_loopback {
        return false;
    }
    #[cfg(target_os = "android")]
    {
        match lookup_loopback_peer_uid(peer_addr, local_addr) {
            Some(uid) => is_uid_allowed(uid, expected_app_uid),
            None => false,
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (local_addr, expected_app_uid);
        true
    }
}

pub fn app_ipc_file_path(package_name: &str) -> PathBuf {
    PathBuf::from(format!("/data/user/0/{package_name}/files/.flclash_root_ipc.json"))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn copy_selinux_xattr(src: &Path, dst: &Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Ok(c_src) = CString::new(src.as_os_str().as_bytes()) else {
        return;
    };
    let Ok(c_dst) = CString::new(dst.as_os_str().as_bytes()) else {
        return;
    };
    let Ok(attr_name) = CString::new("security.selinux") else {
        return;
    };
    let mut buf = [0u8; 256];
    // SAFETY: null-terminated C paths and attr name, bounded stack buffer.
    unsafe {
        let len = libc::lgetxattr(
            c_src.as_ptr(),
            attr_name.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        );
        if len > 0 && (len as usize) <= buf.len() {
            libc::lsetxattr(
                c_dst.as_ptr(),
                attr_name.as_ptr(),
                buf.as_ptr() as *const libc::c_void,
                len as usize,
                0,
            );
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn chown_path(path: &Path, uid: u32) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    if let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) {
        // SAFETY: null-terminated C string path with valid uid/gid.
        unsafe {
            libc::chown(cpath.as_ptr(), uid as libc::uid_t, uid as libc::gid_t);
        }
    }
}

pub fn write_ipc_config_file(path: &Path, config: &IpcConfig, owner_uid: Option<u32>) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            let can_create = parent.parent().is_some_and(Path::exists) && owner_uid.is_some();
            if can_create {
                fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    if let Some(uid) = owner_uid {
                        chown_path(parent, uid);
                    }
                    if let Some(grandparent) = parent.parent() {
                        copy_selinux_xattr(grandparent, parent);
                    }
                }
            } else {
                bail!("target directory {} does not exist yet", parent.display());
            }
        }
    }
    let json = serde_json::to_string_pretty(config)?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json.as_bytes()).with_context(|| format!("write {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 {}", tmp.display()))?;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Some(uid) = owner_uid {
            chown_path(&tmp, uid);
        }
        if let Some(parent) = path.parent() {
            copy_selinux_xattr(parent, &tmp);
        }
    }
    let _ = owner_uid;
    fs::rename(&tmp, path).with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn parses_android_packages_list_and_resolves_uid() {
        let sample = "\
com.android.settings 1000 0 /data/user/0/com.android.settings platform:privapp 0 0 1
com.follow.clash 10312 0 /data/user/0/com.follow.clash default:targetSdkVersion=35 3003 0 1
com.tencent.mm 10245 0 /data/user/0/com.tencent.mm default:targetSdkVersion=33 3003 0 1
";
        let map = parse_packages_list(sample);
        assert_eq!(map.get("com.follow.clash"), Some(&10312));
        assert_eq!(map.get("com.tencent.mm"), Some(&10245));
        assert!(is_uid_allowed(10312, Some(10312)));
        assert!(is_uid_allowed(10_10312, Some(10312))); // work profile user 10
        assert!(is_uid_allowed(0, Some(10312))); // root CLI
        assert!(!is_uid_allowed(10245, Some(10312)));
        assert!(!is_uid_allowed(10245, None));
    }

    #[test]
    fn constant_time_token_and_headers_reject_spoofing() {
        let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(constant_time_eq(token, token));
        assert!(!constant_time_eq(token, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdee"));
        assert!(!constant_time_eq("", ""));

        assert!(is_valid_local_headers(None, Some("127.0.0.1:47891"), 47891));
        assert!(is_valid_local_headers(None, Some("localhost:47891"), 47891));
        assert!(!is_valid_local_headers(Some("https://evil.example"), Some("127.0.0.1:47891"), 47891));
        assert!(!is_valid_local_headers(None, Some("evil.example:47891"), 47891));
    }

    #[test]
    fn finds_peer_uid_from_proc_net_tcp_entry() {
        let local_port: u16 = 47891;
        let peer_port: u16 = 54321;
        let loopback_raw = u32::from_ne_bytes([127, 0, 0, 1]);
        let line = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: {loopback_raw:08X}:{peer_port:04X} {loopback_raw:08X}:{local_port:04X} 01 00000000:00000000 00:00000000 00000000 10312 0 98765 1 0 0 0 -1\n"
        );
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), peer_port);
        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), local_port);
        assert_eq!(find_peer_uid_in_proc_net_tcp(&line, peer, local, false), Some(10312));
        let other = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54322);
        assert_eq!(find_peer_uid_in_proc_net_tcp(&line, other, local, false), None);
    }
}
