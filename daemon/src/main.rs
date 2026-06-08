use anyhow::Result;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
};
use stun::{AppliedRule, Pid};
use tracing::{info, warn};

struct LoggingProcessHandler;

enum ProcessKind {
    Kernel,
    Userspace(PathBuf),
}

impl LoggingProcessHandler {
    fn lookup_process_kind(pid: Pid) -> Option<ProcessKind> {
        let path = format!("/proc/{pid}/exe");
        let result = std::fs::read_link(&path);
        match result {
            Ok(exe) => Some(ProcessKind::Userspace(exe)),
            Err(err) => match err.kind() {
                std::io::ErrorKind::InvalidInput => Some(ProcessKind::Kernel),
                _ => None,
            },
        }
    }
}

impl stun::ProcessHandler for LoggingProcessHandler {
    fn handle_spawn(&mut self, pid: Pid) -> stun::HandleSpawnVerdict {
        match Self::lookup_process_kind(pid) {
            Some(ProcessKind::Userspace(exe)) => {
                info!(?exe, "Userspace process spawned");
            }
            Some(ProcessKind::Kernel) => {
                info!("Kernel process spawned");
            }
            None => {
                warn!("Failed to lookup process kind");
                info!("Process of unknown kind spawned");
            }
        }
        stun::HandleSpawnVerdict::DoNothing
    }

    fn handle_exec(&mut self, pid: Pid) -> stun::HandleExecVerdict {
        match Self::lookup_process_kind(pid) {
            Some(ProcessKind::Userspace(exe)) => {
                info!(?exe, "Process switched to userspace executable");
            }
            Some(ProcessKind::Kernel) => {
                info!("Process turned into kernel worker");
            }
            None => {
                warn!("Failed to lookup process kind");
                info!("Process switched to executable of unknown kind");
            }
        }
        stun::HandleExecVerdict::DoNothing
    }

    #[allow(unused_variables)]
    fn handle_exit(&mut self, pid: Pid) -> stun::HandleExitVerdict {
        info!("Process exited");
        stun::HandleExitVerdict::DoNothing
    }
}

struct LoggingHostResolutionHandler;

impl stun::HostResolutionHandler for LoggingHostResolutionHandler {
    #[allow(unused_variables)]
    fn handle_resolved(&mut self, host: &str, addr: &IpAddr) -> stun::AddrVerdict {
        info!("Host resolved");
        stun::AddrVerdict::DoNothing
    }
}

struct LoggingConnectReporter;

impl stun::ConnectReporter for LoggingConnectReporter {
    #[allow(unused_variables)]
    fn report_connect4(&mut self, pid: Pid, addr: Ipv4Addr, port: u16, rule: AppliedRule) {
        info!(?addr, port, applied_rule = ?rule, "Established IPv4 connection");
    }

    #[allow(unused_variables)]
    fn report_connect6(&mut self, pid: Pid, addr: Ipv6Addr, port: u16, rule: AppliedRule) {
        info!(?addr, port, applied_rule = ?rule, "Established IPv6 connection");
    }
}

struct LoggingKillswitchReporter;

impl stun::KillswitchReporter for LoggingKillswitchReporter {
    #[allow(unused_variables)]
    fn report_ks4(&mut self, pid: Pid, addr: Ipv4Addr, port: u16) {
        warn!(?addr, port, "Triggered killswitch on IPv4 connection");
    }

    #[allow(unused_variables)]
    fn report_ks6(&mut self, pid: Pid, addr: Ipv6Addr, port: u16) {
        warn!(?addr, port, "Triggered killswitch on IPv6 connection");
    }
}

fn main() -> Result<()> {
    let subscriber = tracing_subscriber::FmtSubscriber::builder()
        .with_max_level(tracing::Level::TRACE)
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();
    let endpoints = stun::Endpoints {
        process_handler: &mut LoggingProcessHandler,
        host_resolution_handler: &mut LoggingHostResolutionHandler,
        connect_reporter: &mut LoggingConnectReporter,
        killswitch_reporter: &mut LoggingKillswitchReporter,
    };
    stun::run(endpoints)
}
