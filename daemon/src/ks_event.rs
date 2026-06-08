use crate::Pid;
use std::net::{Ipv4Addr, Ipv6Addr};

/// TODO: write docs
pub trait KillswitchReporter {
    fn report_ks4(&mut self, pid: Pid, addr: Ipv4Addr, port: u16);
    fn report_ks6(&mut self, pid: Pid, addr: Ipv6Addr, port: u16);
}

/// TODO: write docs
pub struct StubKillswitchReporter;

#[allow(unused_variables)]
impl KillswitchReporter for StubKillswitchReporter {
    fn report_ks4(&mut self, pid: Pid, addr: Ipv4Addr, port: u16) {}
    fn report_ks6(&mut self, pid: Pid, addr: Ipv6Addr, port: u16) {}
}

#[repr(C)]
#[derive(Debug)]
pub(crate) struct Ks4Event {
    pid: Pid,
    addr: u32,
    port: u32,
}

impl Ks4Event {
    pub(crate) fn into_parts(&self) -> (Pid, Ipv4Addr, u16) {
        let addr_bytes_be = &raw const self.addr as *const [u8; 4];
        let port_bytes_be = &raw const self.port as *const [u8; 2];
        let addr = Ipv4Addr::from_bits(u32::from_be_bytes(unsafe { *addr_bytes_be }));
        let port = u16::from_be_bytes(unsafe { *port_bytes_be });
        (self.pid, addr, port)
    }
}

#[repr(C)]
#[derive(Debug)]
pub(crate) struct Ks6Event {
    pid: Pid,
    addr: [u32; 4],
    port: u32,
}

impl Ks6Event {
    pub(crate) fn into_parts(&self) -> (Pid, Ipv6Addr, u16) {
        let addr_bytes_be = &raw const self.addr as *const [u8; 16];
        let port_bytes_be = &raw const self.port as *const [u8; 2];
        let addr = Ipv6Addr::from_bits(u128::from_be_bytes(unsafe { *addr_bytes_be }));
        let port = u16::from_be_bytes(unsafe { *port_bytes_be });
        (self.pid, addr, port)
    }
}
