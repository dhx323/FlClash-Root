pub mod auth;
pub mod core_supervisor;
pub mod delay_scheduler;
pub mod netlink_route;
pub mod network_monitor;

use anyhow::{bail, Result};
use core_supervisor::{DaemonPaths, RootDaemon};
use netlink_route::flush_all_rules;
use std::fs;
use tokio::runtime::Runtime;

pub fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [] => run_daemon(),
        [flag] if flag == "--cleanup-routes" => {
            let removed = flush_all_rules()?;
            println!("cleaned up {removed} Netlink rules and route table 2022");
            Ok(())
        }
        [flag] if flag == "--stop" => stop_running_daemon(),
        [flag] if flag == "--status" => print_daemon_status(),
        _ => bail!("usage: flclash-rootd [--cleanup-routes|--status|--stop]"),
    }
}

fn run_daemon() -> Result<()> {
    let paths = DaemonPaths::android_default();
    let rt = Runtime::new()?;
    rt.block_on(async move {
        let daemon = RootDaemon::new(paths)?;
        daemon.run().await
    })
}

fn stop_running_daemon() -> Result<()> {
    let paths = DaemonPaths::android_default();
    if let Ok(pid_str) = fs::read_to_string(paths.pid_file_path()) {
        if let Ok(pid) = pid_str.trim().parse::<i32>() {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let _ = pid;
        }
    }
    let _ = flush_all_rules();
    Ok(())
}

fn print_daemon_status() -> Result<()> {
    let paths = DaemonPaths::android_default();
    let meta = fs::read_to_string(paths.ipc_meta_path())?;
    println!("{meta}");
    Ok(())
}
