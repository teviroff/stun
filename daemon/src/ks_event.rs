use crate::{Pid, raw};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Represents objects that can report triggers of killswitch functionality inside kernel
pub trait KillswitchReporter {
    /// Reports triggers of killswitch for IPv4 connections
    fn report_ks4(&mut self, pid: Pid, addr: Ipv4Addr, port: u16);

    /// Reports triggers of killswitch for IPv6 connections
    fn report_ks6(&mut self, pid: Pid, addr: Ipv6Addr, port: u16);
}

/// No-op `KillswitchReporter` provided for convenience
pub struct StubKillswitchReporter;

#[allow(unused_variables)]
impl KillswitchReporter for StubKillswitchReporter {
    fn report_ks4(&mut self, pid: Pid, addr: Ipv4Addr, port: u16) {}
    fn report_ks6(&mut self, pid: Pid, addr: Ipv6Addr, port: u16) {}
}

impl raw::Ks4Event {
    #[cfg_attr(
        not(all(feature = "logging", feature = "killswitch")),
        allow(dead_code)
    )]
    pub(crate) fn into_parts(&self) -> (Pid, Ipv4Addr, u16) {
        let addr_bytes_be = &raw const self.addr as *const [u8; 4];
        let port_bytes_be = &raw const self.port as *const [u8; 2];
        let addr = Ipv4Addr::from_bits(u32::from_be_bytes(unsafe { *addr_bytes_be }));
        let port = u16::from_be_bytes(unsafe { *port_bytes_be });
        (self.pid, addr, port)
    }
}

impl raw::Ks6Event {
    #[cfg_attr(
        not(all(feature = "logging", feature = "killswitch")),
        allow(dead_code)
    )]
    pub(crate) fn into_parts(&self) -> (Pid, Ipv6Addr, u16) {
        let addr_bytes_be = &raw const self.addr as *const [u8; 16];
        let port_bytes_be = &raw const self.port as *const [u8; 2];
        let addr = Ipv6Addr::from_bits(u128::from_be_bytes(unsafe { *addr_bytes_be }));
        let port = u16::from_be_bytes(unsafe { *port_bytes_be });
        (self.pid, addr, port)
    }
}
