use std::collections::HashSet;
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkSnapshot {
    pub default_interface: Option<String>,
    pub dns_servers: Vec<String>,
}

pub fn parse_android_dns_props(raw_lines: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in raw_lines.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Normalize bare IP into host:53 for Mihomo DNS Transform.
        if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
            let normalized = match ip {
                std::net::IpAddr::V4(v4) => format!("{v4}:53"),
                std::net::IpAddr::V6(v6) => format!("[{v6}]:53"),
            };
            if seen.insert(normalized.clone()) {
                out.push(normalized);
            }
        }
    }
    out
}

pub fn read_android_dns_servers() -> Vec<String> {
    let mut collected = String::new();
    for prop in ["net.dns1", "net.dns2", "net.dns3", "net.dns4"] {
        if let Ok(output) = Command::new("getprop").arg(prop).output() {
            if output.status.success() {
                if let Ok(val) = String::from_utf8(output.stdout) {
                    collected.push_str(&val);
                    collected.push('\n');
                }
            }
        }
    }
    let servers = parse_android_dns_props(&collected);
    if servers.is_empty() {
        vec!["223.5.5.5:53".to_string(), "119.29.29.29:53".to_string()]
    } else {
        servers
    }
}

pub fn read_active_uplink_interface() -> Option<String> {
    if let Ok(output) = Command::new("ip")
        .args(["route", "get", "1.1.1.1", "mark", "0x20000000"])
        .output()
    {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            let tokens: Vec<&str> = text.split_whitespace().collect();
            if let Some(dev) = tokens
                .windows(2)
                .find(|w| w[0] == "dev")
                .map(|w| w[1].to_string())
                .filter(|name| name != "flclash0" && name != "dummy0" && name != "lo")
            {
                return Some(dev);
            }
        }
    }
    let output = Command::new("ip")
        .args(["route", "show", "table", "all"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("default ") {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if let Some(dev) = tokens
            .windows(2)
            .find(|w| w[0] == "dev")
            .map(|w| w[1].to_string())
            .filter(|name| name != "flclash0" && name != "dummy0" && name != "lo")
        {
            return Some(dev);
        }
    }
    None
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn spawn_netlink_watcher(tx: tokio::sync::mpsc::UnboundedSender<()>) {
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    std::thread::spawn(move || {
        // RTMGRP_LINK (1) | RTMGRP_IPV4_IFADDR (0x10) | RTMGRP_IPV4_ROUTE (0x40) | RTMGRP_IPV6_IFADDR (0x100) | RTMGRP_IPV6_ROUTE (0x400)
        const GROUPS: u32 = 1 | 0x10 | 0x40 | 0x100 | 0x400;
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return;
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_groups = GROUPS;
        let rc = unsafe {
            libc::bind(
                owned.as_raw_fd(),
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return;
        }
        let mut buf = [0u8; 8192];
        loop {
            let n = unsafe {
                libc::recv(
                    owned.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                )
            };
            if n <= 0 {
                std::thread::sleep(std::time::Duration::from_secs(1));
                continue;
            }
            if tx.send(()).is_err() {
                break;
            }
        }
    });
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub async fn spawn_netlink_watcher(_tx: tokio::sync::mpsc::UnboundedSender<()>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_deduplicates_android_dns_props() {
        let raw = "192.168.1.1\n192.168.1.1\n\n240c::6666\ninvalid\n";
        assert_eq!(
            parse_android_dns_props(raw),
            vec!["192.168.1.1:53".to_string(), "[240c::6666]:53".to_string()]
        );
    }
}
