use crate::Pid;
use std::{
    mem::MaybeUninit,
    net::{Ipv4Addr, Ipv6Addr},
};

/// TODO: write docs
#[derive(Debug)]
pub enum AppliedRule {
    None,
    SetMark(u32),
}

/// TODO: write docs
pub trait ConnectReporter {
    fn report_connect4(&mut self, pid: Pid, addr: Ipv4Addr, port: u16, rule: AppliedRule);
    fn report_connect6(&mut self, pid: Pid, addr: Ipv6Addr, port: u16, rule: AppliedRule);
}

/// TODO: write docs
pub struct StubConnectReporter;

#[allow(unused_variables)]
impl ConnectReporter for StubConnectReporter {
    fn report_connect4(&mut self, pid: Pid, addr: Ipv4Addr, port: u16, rule: AppliedRule) {}
    fn report_connect6(&mut self, pid: Pid, addr: Ipv6Addr, port: u16, rule: AppliedRule) {}
}

#[allow(dead_code, reason = "this enum is constructed within kernel")]
#[repr(u32)]
#[derive(Debug)]
enum AppliedRuleType {
    None = 1,
    SetMark = 2,
}

#[repr(C)]
#[derive(Debug)]
pub(crate) struct Connect4Event {
    pid: Pid,
    addr: u32,
    port: u32,
    applied_rule_type: AppliedRuleType,
    mark: MaybeUninit<u32>,
}

impl Connect4Event {
    pub(crate) fn into_parts(&self) -> (Pid, Ipv4Addr, u16, AppliedRule) {
        let addr_bytes_be = &raw const self.addr as *const [u8; 4];
        let port_bytes_be = &raw const self.port as *const [u8; 2];
        let addr = Ipv4Addr::from_bits(u32::from_be_bytes(unsafe { *addr_bytes_be }));
        let port = u16::from_be_bytes(unsafe { *port_bytes_be });
        let applied_rule = match self.applied_rule_type {
            AppliedRuleType::None => AppliedRule::None,
            // Safe because `mark` must be set, when `applied_rule_type` is `SetMark`
            AppliedRuleType::SetMark => AppliedRule::SetMark(unsafe { self.mark.assume_init() }),
        };
        (self.pid, addr, port, applied_rule)
    }
}

#[repr(C)]
#[derive(Debug)]
pub(crate) struct Connect6Event {
    pid: Pid,
    addr: [u32; 4],
    port: u32,
    applied_rule_type: AppliedRuleType,
    mark: MaybeUninit<u32>,
}

impl Connect6Event {
    pub(crate) fn into_parts(&self) -> (Pid, Ipv6Addr, u16, AppliedRule) {
        let addr_bytes_be = &raw const self.addr as *const [u8; 16];
        let port_bytes_be = &raw const self.port as *const [u8; 2];
        let addr = Ipv6Addr::from_bits(u128::from_be_bytes(unsafe { *addr_bytes_be }));
        let port = u16::from_be_bytes(unsafe { *port_bytes_be });
        let applied_rule = match self.applied_rule_type {
            AppliedRuleType::None => AppliedRule::None,
            // Safe because `mark` must be set, when `applied_rule_type` is `SetMark`
            AppliedRuleType::SetMark => AppliedRule::SetMark(unsafe { self.mark.assume_init() }),
        };
        (self.pid, addr, port, applied_rule)
    }
}
