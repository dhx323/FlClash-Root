use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

pub const ROUTING_MARK: u32 = 0x2000_0000;
pub const ROUTING_MARK_MASK: u32 = 0x2000_0000;
pub const TUN_ROUTE_TABLE: u32 = 2022;
pub const RULE_PREF_MIN: u32 = 9000;
pub const RULE_PREF_MAX: u32 = 9299;
pub const ANDROID_NETD_GOTO: u32 = 10000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum AppFilterMode {
    All,
    Bypass,
    Include,
}

impl Default for AppFilterMode {
    fn default() -> Self {
        Self::Bypass
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TunRouteSpec {
    pub device: String,
    pub ipv6: bool,
    pub bypass_private_route: bool,
    pub fake_ip_cidr: Option<String>,
    pub route_exclude_addresses: Vec<String>,
    pub app_filter_mode: AppFilterMode,
    pub app_packages: Vec<String>,
    pub app_uids: Vec<u32>,
}

impl Default for TunRouteSpec {
    fn default() -> Self {
        Self {
            device: "flclash0".to_string(),
            ipv6: false,
            bypass_private_route: true,
            fake_ip_cidr: Some("198.18.0.0/15".to_string()),
            route_exclude_addresses: Vec::new(),
            app_filter_mode: AppFilterMode::Bypass,
            app_packages: Vec::new(),
            app_uids: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { addr: [u8; 4], prefix_len: u8 },
    V6 { addr: [u8; 16], prefix_len: u8 },
}

pub fn parse_cidr(input: &str) -> Result<IpCidr> {
    let trimmed = input.trim();
    if let Some((addr_str, prefix_str)) = trimmed.split_once('/') {
        let prefix_len: u8 = prefix_str.parse().with_context(|| format!("invalid prefix in {trimmed}"))?;
        if let Ok(v4) = addr_str.parse::<Ipv4Addr>() {
            if prefix_len > 32 {
                bail!("IPv4 prefix > 32 in {trimmed}");
            }
            return Ok(IpCidr::V4 {
                addr: v4.octets(),
                prefix_len,
            });
        }
        if let Ok(v6) = addr_str.parse::<Ipv6Addr>() {
            if prefix_len > 128 {
                bail!("IPv6 prefix > 128 in {trimmed}");
            }
            return Ok(IpCidr::V6 {
                addr: v6.octets(),
                prefix_len,
            });
        }
        bail!("invalid IP in CIDR {trimmed}");
    }
    if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
        return Ok(IpCidr::V4 {
            addr: v4.octets(),
            prefix_len: 32,
        });
    }
    if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
        return Ok(IpCidr::V6 {
            addr: v6.octets(),
            prefix_len: 128,
        });
    }
    bail!("invalid CIDR/IP: {trimmed}");
}

pub const DEFAULT_BYPASS_V4_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
];

pub const DEFAULT_BYPASS_V6_CIDRS: &[&str] = &[
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleAction {
    Goto(u32),
    Table(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRuleSpec {
    pub family_v6: bool,
    pub priority: u32,
    pub fwmark: Option<(u32, u32)>,
    pub invert: bool,
    pub iif_name: Option<String>,
    pub dst: Option<IpCidr>,
    pub ip_proto: Option<u8>,
    pub dport_range: Option<(u16, u16)>,
    pub uid_range: Option<(u32, u32)>,
    pub action: RuleAction,
}

pub fn resolve_target_uids(spec: &TunRouteSpec, package_map: &HashMap<String, u32>) -> Vec<u32> {
    let mut set: HashSet<u32> = spec.app_uids.iter().copied().collect();
    for pkg in &spec.app_packages {
        if let Some(uid) = package_map.get(pkg) {
            set.insert(*uid);
        }
    }
    let mut list: Vec<u32> = set.into_iter().collect();
    list.sort_unstable();
    list
}

/// Builds deterministic IPv4/IPv6 Netlink FIB policy rules inside priority band 9000..9299
/// jumping to explicit Android netd target priorities (resolved dynamically per address family).
pub fn build_policy_rules(spec: &TunRouteSpec, resolved_uids: &[u32]) -> Vec<PolicyRuleSpec> {
    build_policy_rules_with_gotos(spec, resolved_uids, ANDROID_NETD_GOTO, ANDROID_NETD_GOTO)
}

pub fn build_policy_rules_with_gotos(
    spec: &TunRouteSpec,
    resolved_uids: &[u32],
    goto_v4: u32,
    goto_v6: u32,
) -> Vec<PolicyRuleSpec> {
    let mut rules = Vec::new();
    let families: &[bool] = if spec.ipv6 { &[false, true] } else { &[false] };

    for &is_v6 in families {
        let goto_target = if is_v6 { goto_v6 } else { goto_v4 };
        // 9000: fwmark 0x20000000/0x20000000 -> goto Android netd rules (Mihomo marked outbound & DNS bypass TUN)
        rules.push(PolicyRuleSpec {
            family_v6: is_v6,
            priority: 9000,
            fwmark: Some((ROUTING_MARK, ROUTING_MARK_MASK)),
            invert: false,
            iif_name: None,
            dst: None,
            ip_proto: None,
            dport_range: None,
            uid_range: None,
            action: RuleAction::Goto(goto_target),
        });

        // 9005: iif <tun_device> -> goto Android netd rules (prevent TUN re-entry)
        rules.push(PolicyRuleSpec {
            family_v6: is_v6,
            priority: 9005,
            fwmark: None,
            invert: false,
            iif_name: Some(spec.device.clone()),
            dst: None,
            ip_proto: None,
            dport_range: None,
            uid_range: None,
            action: RuleAction::Goto(goto_target),
        });

        // 9008: Fake-IP CIDR -> table 2022 before private-route bypass
        if !is_v6 {
            if let Some(fake_ip) = spec.fake_ip_cidr.as_deref() {
                if let Ok(cidr @ IpCidr::V4 { .. }) = parse_cidr(fake_ip) {
                    rules.push(PolicyRuleSpec {
                        family_v6: false,
                        priority: 9008,
                        fwmark: None,
                        invert: false,
                        iif_name: None,
                        dst: Some(cidr),
                        ip_proto: None,
                        dport_range: None,
                        uid_range: None,
                        action: RuleAction::Table(TUN_ROUTE_TABLE),
                    });
                }
            }
        }

        // 9009: Hijack UDP/53 & TCP/53 before private CIDR bypass so LAN DNS (192.168.x.x:53) enters Mihomo.
        for proto in [17u8, 6u8] {
            rules.push(PolicyRuleSpec {
                family_v6: is_v6,
                priority: 9009,
                fwmark: None,
                invert: false,
                iif_name: None,
                dst: None,
                ip_proto: Some(proto),
                dport_range: Some((53, 53)),
                uid_range: None,
                action: RuleAction::Table(TUN_ROUTE_TABLE),
            });
        }

        // 9010..9049: Bypass private/multicast + user excluded CIDRs -> goto 10000
        let mut bypass_prio: u32 = 9010;
        if spec.bypass_private_route {
            let defaults = if is_v6 {
                DEFAULT_BYPASS_V6_CIDRS
            } else {
                DEFAULT_BYPASS_V4_CIDRS
            };
            for cidr_str in defaults {
                if let Ok(cidr) = parse_cidr(cidr_str) {
                    rules.push(PolicyRuleSpec {
                        family_v6: is_v6,
                        priority: bypass_prio,
                        fwmark: None,
                        invert: false,
                        iif_name: None,
                        dst: Some(cidr),
                        ip_proto: None,
                        dport_range: None,
                        uid_range: None,
                        action: RuleAction::Goto(goto_target),
                    });
                    if bypass_prio < 9048 {
                        bypass_prio += 1;
                    }
                }
            }
        }
        for raw_cidr in &spec.route_exclude_addresses {
            if let Ok(cidr) = parse_cidr(raw_cidr) {
                let matches_family = matches!(
                    (cidr, is_v6),
                    (IpCidr::V4 { .. }, false) | (IpCidr::V6 { .. }, true)
                );
                if matches_family {
                    rules.push(PolicyRuleSpec {
                        family_v6: is_v6,
                        priority: bypass_prio,
                        fwmark: None,
                        invert: false,
                        iif_name: None,
                        dst: Some(cidr),
                        ip_proto: None,
                        dport_range: None,
                        uid_range: None,
                        action: RuleAction::Goto(goto_target),
                    });
                    if bypass_prio < 9049 {
                        bypass_prio += 1;
                    }
                }
            }
        }

        // 9050..9199: Per-app UID filter + 9200 default catch-all
        match spec.app_filter_mode {
            AppFilterMode::All => {
                rules.push(PolicyRuleSpec {
                    family_v6: is_v6,
                    priority: 9200,
                    fwmark: None,
                    invert: false,
                    iif_name: None,
                    dst: None,
                    ip_proto: None,
                    dport_range: None,
                    uid_range: None,
                    action: RuleAction::Table(TUN_ROUTE_TABLE),
                });
            }
            AppFilterMode::Bypass => {
                let mut prio = 9050u32;
                for &uid in resolved_uids {
                    rules.push(PolicyRuleSpec {
                        family_v6: is_v6,
                        priority: prio.min(9199),
                        fwmark: None,
                        invert: false,
                        iif_name: None,
                        dst: None,
                        ip_proto: None,
                        dport_range: None,
                        uid_range: Some((uid, uid)),
                        action: RuleAction::Goto(goto_target),
                    });
                    if prio < 9199 {
                        prio += 1;
                    }
                }
                rules.push(PolicyRuleSpec {
                    family_v6: is_v6,
                    priority: 9200,
                    fwmark: None,
                    invert: false,
                    iif_name: None,
                    dst: None,
                    ip_proto: None,
                    dport_range: None,
                    uid_range: None,
                    action: RuleAction::Table(TUN_ROUTE_TABLE),
                });
            }
            AppFilterMode::Include => {
                let mut prio = 9050u32;
                for &uid in resolved_uids {
                    rules.push(PolicyRuleSpec {
                        family_v6: is_v6,
                        priority: prio.min(9199),
                        fwmark: None,
                        invert: false,
                        iif_name: None,
                        dst: None,
                        ip_proto: None,
                        dport_range: None,
                        uid_range: Some((uid, uid)),
                        action: RuleAction::Table(TUN_ROUTE_TABLE),
                    });
                    if prio < 9199 {
                        prio += 1;
                    }
                }
            }
        }
    }

    rules
}

// --- Pure-Rust Netlink Packet Serialization (Linux NETLINK_ROUTE) ---

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_ROOT: u16 = 0x0100;
const NLM_F_MATCH: u16 = 0x0200;
const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_REPLACE: u16 = 0x0100;

const AF_INET_U8: u8 = 2;
const AF_INET6_U8: u8 = 10;

const RT_TABLE_UNSPEC: u8 = 0;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RTN_UNICAST: u8 = 1;

const FR_ACT_TO_TBL: u8 = 1;
const FR_ACT_GOTO: u8 = 2;

const FIB_RULE_INVERT: u32 = 0x0000_0002;

const FRA_DST: u16 = 1;
const FRA_IIFNAME: u16 = 3;
const FRA_GOTO: u16 = 4;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FRA_UID_RANGE: u16 = 20;
const FRA_IP_PROTO: u16 = 22;
const FRA_DPORT_RANGE: u16 = 24;

const RTA_OIF: u16 = 4;
const RTA_TABLE: u16 = 15;

fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

fn push_nlattr(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let rta_len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&rta_len.to_ne_bytes());
    buf.extend_from_slice(&rta_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = nlmsg_align(payload.len()) - payload.len();
    buf.resize(buf.len() + pad, 0);
}

fn push_nlmsghdr(buf: &mut Vec<u8>, msg_type: u16, flags: u16, seq: u32) {
    buf.extend_from_slice(&0u32.to_ne_bytes()); // placeholder len
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // pid = 0 (kernel)
}

fn finalize_nlmsg(buf: &mut Vec<u8>) {
    let total_len = buf.len() as u32;
    buf[0..4].copy_from_slice(&total_len.to_ne_bytes());
}

pub fn encode_rule_msg(spec: &PolicyRuleSpec, delete: bool, seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(96);
    let msg_type = if delete { RTM_DELRULE } else { RTM_NEWRULE };
    let flags = if delete {
        NLM_F_REQUEST | NLM_F_ACK
    } else {
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
    };
    push_nlmsghdr(&mut buf, msg_type, flags, seq);

    let family = if spec.family_v6 { AF_INET6_U8 } else { AF_INET_U8 };
    let dst_len = match spec.dst {
        Some(IpCidr::V4 { prefix_len, .. }) => prefix_len,
        Some(IpCidr::V6 { prefix_len, .. }) => prefix_len,
        None => 0,
    };
    let action_code = match spec.action {
        RuleAction::Table(_) => FR_ACT_TO_TBL,
        RuleAction::Goto(_) => FR_ACT_GOTO,
    };
    let hdr_flags = if spec.invert { FIB_RULE_INVERT } else { 0 };

    // struct fib_rule_hdr (12 bytes):
    // family(u8), dst_len(u8), src_len(u8), tos(u8), table(u8), res1(u8), res2(u8), action(u8), flags(u32)
    buf.push(family);
    buf.push(dst_len);
    buf.push(0); // src_len
    buf.push(0); // tos
    buf.push(RT_TABLE_UNSPEC);
    buf.push(0);
    buf.push(0);
    buf.push(action_code);
    buf.extend_from_slice(&hdr_flags.to_ne_bytes());

    push_nlattr(&mut buf, FRA_PRIORITY, &spec.priority.to_ne_bytes());

    if let Some((mark, mask)) = spec.fwmark {
        push_nlattr(&mut buf, FRA_FWMARK, &mark.to_ne_bytes());
        push_nlattr(&mut buf, FRA_FWMASK, &mask.to_ne_bytes());
    }
    if let Some(ref iif) = spec.iif_name {
        let mut bytes = iif.as_bytes().to_vec();
        bytes.push(0);
        push_nlattr(&mut buf, FRA_IIFNAME, &bytes);
    }
    if let Some(dst) = spec.dst {
        match dst {
            IpCidr::V4 { addr, .. } => push_nlattr(&mut buf, FRA_DST, &addr),
            IpCidr::V6 { addr, .. } => push_nlattr(&mut buf, FRA_DST, &addr),
        }
    }
    if let Some(proto) = spec.ip_proto {
        push_nlattr(&mut buf, FRA_IP_PROTO, &[proto]);
    }
    if let Some((start_port, end_port)) = spec.dport_range {
        let mut range = [0u8; 4];
        range[0..2].copy_from_slice(&start_port.to_ne_bytes());
        range[2..4].copy_from_slice(&end_port.to_ne_bytes());
        push_nlattr(&mut buf, FRA_DPORT_RANGE, &range);
    }
    if let Some((uid_start, uid_end)) = spec.uid_range {
        let mut range = [0u8; 8];
        range[0..4].copy_from_slice(&uid_start.to_ne_bytes());
        range[4..8].copy_from_slice(&uid_end.to_ne_bytes());
        push_nlattr(&mut buf, FRA_UID_RANGE, &range);
    }

    match spec.action {
        RuleAction::Table(tbl) => push_nlattr(&mut buf, FRA_TABLE, &tbl.to_ne_bytes()),
        RuleAction::Goto(target) => push_nlattr(&mut buf, FRA_GOTO, &target.to_ne_bytes()),
    }

    finalize_nlmsg(&mut buf);
    buf
}

pub fn encode_default_route_msg(family_v6: bool, oif_index: u32, table: u32, delete: bool, seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    let msg_type = if delete { RTM_DELROUTE } else { RTM_NEWROUTE };
    let flags = if delete {
        NLM_F_REQUEST | NLM_F_ACK
    } else {
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
    };
    push_nlmsghdr(&mut buf, msg_type, flags, seq);

    let family = if family_v6 { AF_INET6_U8 } else { AF_INET_U8 };
    // struct rtmsg (12 bytes)
    buf.push(family);
    buf.push(0); // rtm_dst_len = 0 (default route)
    buf.push(0); // rtm_src_len
    buf.push(0); // rtm_tos
    buf.push(RT_TABLE_UNSPEC);
    buf.push(RTPROT_BOOT);
    buf.push(RT_SCOPE_UNIVERSE);
    buf.push(RTN_UNICAST);
    buf.extend_from_slice(&0u32.to_ne_bytes()); // rtm_flags

    push_nlattr(&mut buf, RTA_TABLE, &table.to_ne_bytes());
    push_nlattr(&mut buf, RTA_OIF, &oif_index.to_ne_bytes());

    finalize_nlmsg(&mut buf);
    buf
}

pub fn encode_get_rules_msg(family_v6: bool, seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(32);
    push_nlmsghdr(&mut buf, RTM_GETRULE, NLM_F_REQUEST | NLM_F_DUMP, seq);
    let family = if family_v6 { AF_INET6_U8 } else { AF_INET_U8 };
    buf.push(family);
    buf.extend_from_slice(&[0u8; 11]);
    finalize_nlmsg(&mut buf);
    buf
}

#[derive(Debug, Clone)]
pub struct ParsedDumpRule {
    pub family_v6: bool,
    pub priority: Option<u32>,
    pub raw_body: Vec<u8>,
}

/// Parses a single `RTM_NEWRULE` payload (after the 16-byte `nlmsghdr`) to inspect priority and preserve raw attributes for exact deletion.
pub fn parse_dump_rule_payload(payload: &[u8]) -> Option<ParsedDumpRule> {
    if payload.len() < 12 {
        return None;
    }
    let family = payload[0];
    let family_v6 = match family {
        AF_INET6_U8 => true,
        AF_INET_U8 => false,
        _ => return None,
    };
    let mut priority = None;
    let mut offset = 12;
    while offset + 4 <= payload.len() {
        let attr_len = u16::from_ne_bytes([payload[offset], payload[offset + 1]]) as usize;
        let attr_type = u16::from_ne_bytes([payload[offset + 2], payload[offset + 3]]);
        if attr_len < 4 || offset + attr_len > payload.len() {
            break;
        }
        if attr_type == FRA_PRIORITY && attr_len >= 8 {
            priority = Some(u32::from_ne_bytes([
                payload[offset + 4],
                payload[offset + 5],
                payload[offset + 6],
                payload[offset + 7],
            ]));
        }
        offset += nlmsg_align(attr_len);
    }
    Some(ParsedDumpRule {
        family_v6,
        priority,
        raw_body: payload.to_vec(),
    })
}

pub fn encode_delete_raw_rule(raw_body: &[u8], seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16 + raw_body.len());
    push_nlmsghdr(&mut buf, RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK, seq);
    buf.extend_from_slice(raw_body);
    finalize_nlmsg(&mut buf);
    buf
}

// --- Live Linux/Android Netlink Execution ---

#[cfg(any(target_os = "linux", target_os = "android"))]
mod sys_netlink {
    use super::*;
    use std::ffi::CString;
    use std::io;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::{AtomicU32, Ordering};

    static NL_SEQ: AtomicU32 = AtomicU32::new(1);

    fn next_seq() -> u32 {
        NL_SEQ.fetch_add(1, Ordering::Relaxed)
    }

    fn open_netlink_route() -> Result<OwnedFd> {
        // SAFETY: standard socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE).
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error()).context("open AF_NETLINK NETLINK_ROUTE socket");
        }
        // SAFETY: fd is newly opened and owned solely here.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let rc = unsafe {
            libc::bind(
                owned.as_raw_fd(),
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error()).context("bind AF_NETLINK socket");
        }
        Ok(owned)
    }

    fn send_and_ack(fd: &OwnedFd, msg: &[u8], ignore_exists: bool, ignore_missing: bool) -> Result<()> {
        let rc = unsafe { libc::send(fd.as_raw_fd(), msg.as_ptr() as *const libc::c_void, msg.len(), 0) };
        if rc < 0 {
            return Err(io::Error::last_os_error()).context("netlink send");
        }
        let mut buf = [0u8; 8192];
        loop {
            let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            if n < 0 {
                return Err(io::Error::last_os_error()).context("netlink recv");
            }
            let n = n as usize;
            let mut offset = 0;
            while offset + 16 <= n {
                let nl_len = u32::from_ne_bytes([buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3]]) as usize;
                let nl_type = u16::from_ne_bytes([buf[offset + 4], buf[offset + 5]]);
                if nl_len < 16 || offset + nl_len > n {
                    break;
                }
                if nl_type == NLMSG_ERROR && nl_len >= 20 {
                    let err_code = i32::from_ne_bytes([
                        buf[offset + 16],
                        buf[offset + 17],
                        buf[offset + 18],
                        buf[offset + 19],
                    ]);
                    if err_code == 0 {
                        return Ok(());
                    }
                    let errno = -err_code;
                    if ignore_exists && errno == libc::EEXIST {
                        return Ok(());
                    }
                    if ignore_missing && (errno == libc::ENOENT || errno == libc::ESRCH) {
                        return Ok(());
                    }
                    return Err(io::Error::from_raw_os_error(errno)).context("netlink kernel error");
                }
                offset += nlmsg_align(nl_len);
            }
        }
    }

    fn dump_rules(fd: &OwnedFd, family_v6: bool) -> Result<Vec<ParsedDumpRule>> {
        let msg = encode_get_rules_msg(family_v6, next_seq());
        let rc = unsafe { libc::send(fd.as_raw_fd(), msg.as_ptr() as *const libc::c_void, msg.len(), 0) };
        if rc < 0 {
            return Err(io::Error::last_os_error()).context("netlink send getrule");
        }
        let mut rules = Vec::new();
        let mut buf = [0u8; 16384];
        loop {
            let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            if n < 0 {
                return Err(io::Error::last_os_error()).context("netlink recv getrule");
            }
            let n = n as usize;
            let mut offset = 0;
            while offset + 16 <= n {
                let nl_len = u32::from_ne_bytes([buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3]]) as usize;
                let nl_type = u16::from_ne_bytes([buf[offset + 4], buf[offset + 5]]);
                if nl_len < 16 || offset + nl_len > n {
                    break;
                }
                if nl_type == NLMSG_DONE {
                    return Ok(rules);
                }
                if nl_type == NLMSG_ERROR && nl_len >= 20 {
                    let err_code = i32::from_ne_bytes([
                        buf[offset + 16],
                        buf[offset + 17],
                        buf[offset + 18],
                        buf[offset + 19],
                    ]);
                    if err_code != 0 {
                        return Err(io::Error::from_raw_os_error(-err_code)).context("netlink dump rules");
                    }
                    return Ok(rules);
                }
                if nl_type == RTM_NEWRULE {
                    if let Some(parsed) = parse_dump_rule_payload(&buf[offset + 16..offset + nl_len]) {
                        rules.push(parsed);
                    }
                }
                offset += nlmsg_align(nl_len);
            }
        }
    }

    pub fn interface_index(name: &str) -> Result<u32> {
        let cname = CString::new(name).context("invalid interface name")?;
        let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        if idx == 0 {
            return Err(io::Error::last_os_error()).with_context(|| format!("if_nametoindex({name})"));
        }
        Ok(idx)
    }

    pub fn flush_all_rules() -> Result<usize> {
        let fd = open_netlink_route()?;
        let mut removed = 0usize;
        for family_v6 in [false, true] {
            let rules = dump_rules(&fd, family_v6)?;
            for rule in rules {
                if let Some(prio) = rule.priority {
                    if (RULE_PREF_MIN..=RULE_PREF_MAX).contains(&prio) {
                        let del = encode_delete_raw_rule(&rule.raw_body, next_seq());
                        send_and_ack(&fd, &del, false, true)?;
                        removed += 1;
                    }
                }
            }
            // Also clean table 2022 default route if any interface remains.
            let del_route = encode_default_route_msg(family_v6, 0, TUN_ROUTE_TABLE, true, next_seq());
            let _ = send_and_ack(&fd, &del_route, false, true);
        }
        Ok(removed)
    }

    pub fn count_managed_rules() -> Result<usize> {
        let fd = open_netlink_route()?;
        let mut count = 0usize;
        for family_v6 in [false, true] {
            for rule in dump_rules(&fd, family_v6)? {
                if let Some(prio) = rule.priority {
                    if (RULE_PREF_MIN..=RULE_PREF_MAX).contains(&prio) {
                        count += 1;
                    }
                }
            }
        }
        Ok(count)
    }

    pub fn apply_tun_routes(spec: &TunRouteSpec, resolved_uids: &[u32]) -> Result<usize> {
        let ifindex = interface_index(&spec.device)?;
        let fd = open_netlink_route()?;

        // Flush previous 9000..9299 rules first so updates are atomic & clean.
        let _ = flush_all_rules()?;

        // Resolve the lowest existing Android netd rule priority (> 9299) per family so FR_ACT_GOTO never stays unresolved.
        let resolve_goto = |family_v6: bool| -> u32 {
            dump_rules(&fd, family_v6)
                .ok()
                .and_then(|existing| {
                    existing
                        .into_iter()
                        .filter_map(|r| r.priority)
                        .filter(|&p| p > RULE_PREF_MAX)
                        .min()
                })
                .unwrap_or(ANDROID_NETD_GOTO)
        };
        let goto_v4 = resolve_goto(false);
        let goto_v6 = if spec.ipv6 { resolve_goto(true) } else { ANDROID_NETD_GOTO };

        // Install default route(s) into table 2022.
        let v4_route = encode_default_route_msg(false, ifindex, TUN_ROUTE_TABLE, false, next_seq());
        send_and_ack(&fd, &v4_route, true, false)?;
        if spec.ipv6 {
            let v6_route = encode_default_route_msg(true, ifindex, TUN_ROUTE_TABLE, false, next_seq());
            let _ = send_and_ack(&fd, &v6_route, true, false);
        }

        let rules = build_policy_rules_with_gotos(spec, resolved_uids, goto_v4, goto_v6);
        let installed = rules.len();
        for rule in &rules {
            let msg = encode_rule_msg(rule, false, next_seq());
            send_and_ack(&fd, &msg, true, false)?;
        }
        Ok(installed)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use sys_netlink::{apply_tun_routes, count_managed_rules, flush_all_rules, interface_index};

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn interface_index(_name: &str) -> Result<u32> {
    Ok(1)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn flush_all_rules() -> Result<usize> {
    Ok(0)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn count_managed_rules() -> Result<usize> {
    Ok(0)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn apply_tun_routes(spec: &TunRouteSpec, resolved_uids: &[u32]) -> Result<usize> {
    Ok(build_policy_rules(spec, resolved_uids).len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_rules_preserve_dns_hijack_before_lan_bypass_and_uids() {
        let spec = TunRouteSpec {
            device: "flclash0".to_string(),
            ipv6: true,
            bypass_private_route: true,
            fake_ip_cidr: Some("198.18.0.0/15".to_string()),
            route_exclude_addresses: vec!["192.168.50.0/24".to_string()],
            app_filter_mode: AppFilterMode::Bypass,
            app_packages: vec!["com.tencent.mm".to_string()],
            app_uids: vec![10312],
        };
        let mut pkg_map = HashMap::new();
        pkg_map.insert("com.tencent.mm".to_string(), 10245);
        let uids = resolve_target_uids(&spec, &pkg_map);
        assert_eq!(uids, vec![10245, 10312]);

        let rules = build_policy_rules(&spec, &uids);
        // Priority ordering invariants:
        // 1. fwmark bypass at 9000
        // 2. iif flclash0 at 9005
        // 3. fake-ip 198.18.0.0/15 at 9008
        // 4. DNS hijack (UDP/53 & TCP/53) at 9009 < LAN bypass (9010+)
        assert!(rules.iter().all(|r| (RULE_PREF_MIN..=RULE_PREF_MAX).contains(&r.priority)));
        let dns_v4 = rules
            .iter()
            .filter(|r| !r.family_v6 && r.priority == 9009 && r.dport_range == Some((53, 53)))
            .count();
        assert_eq!(dns_v4, 2);
        assert!(rules.iter().any(|r| !r.family_v6 && r.priority == 9050 && r.uid_range == Some((10245, 10245))));
        assert!(rules.iter().any(|r| !r.family_v6 && r.priority == 9200 && r.action == RuleAction::Table(TUN_ROUTE_TABLE)));
    }

    #[test]
    fn netlink_rule_and_route_packets_encode_and_parse_roundtrip() {
        let rule = PolicyRuleSpec {
            family_v6: false,
            priority: 9009,
            fwmark: None,
            invert: false,
            iif_name: None,
            dst: None,
            ip_proto: Some(17),
            dport_range: Some((53, 53)),
            uid_range: None,
            action: RuleAction::Table(TUN_ROUTE_TABLE),
        };
        let encoded = encode_rule_msg(&rule, false, 7);
        assert!(encoded.len() > 28);
        let nl_len = u32::from_ne_bytes([encoded[0], encoded[1], encoded[2], encoded[3]]) as usize;
        assert_eq!(nl_len, encoded.len());

        let parsed = parse_dump_rule_payload(&encoded[16..]).expect("parse roundtrip");
        assert!(!parsed.family_v6);
        assert_eq!(parsed.priority, Some(9009));

        let del_msg = encode_delete_raw_rule(&parsed.raw_body, 8);
        assert_eq!(u16::from_ne_bytes([del_msg[4], del_msg[5]]), RTM_DELRULE);

        let route_msg = encode_default_route_msg(false, 12, TUN_ROUTE_TABLE, false, 9);
        let route_len = u32::from_ne_bytes([route_msg[0], route_msg[1], route_msg[2], route_msg[3]]) as usize;
        assert_eq!(route_len, route_msg.len());
    }
}
