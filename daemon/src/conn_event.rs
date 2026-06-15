use crate::{Pid, raw};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Represents rule that was applied to connection
#[derive(Debug)]
pub enum AppliedRule {
    None,
    SetMark(u32),
}

/// Represents objects that can report connections processed inside kernel
pub trait ConnectReporter {
    /// Reports processed IPv4 connections
    fn report_connect4(&mut self, pid: Pid, addr: Ipv4Addr, port: u16, rule: AppliedRule);

    /// Reports processed IPv6 connections
    fn report_connect6(&mut self, pid: Pid, addr: Ipv6Addr, port: u16, rule: AppliedRule);
}

/// No-op `ConnectReporter` provided for convenience
pub struct StubConnectReporter;

#[allow(unused_variables)]
impl ConnectReporter for StubConnectReporter {
    fn report_connect4(&mut self, pid: Pid, addr: Ipv4Addr, port: u16, rule: AppliedRule) {}
    fn report_connect6(&mut self, pid: Pid, addr: Ipv6Addr, port: u16, rule: AppliedRule) {}
}

impl raw::Connect4Event {
    #[cfg_attr(not(feature = "logging"), allow(dead_code))]
    pub(crate) fn into_parts(&self) -> (Pid, Ipv4Addr, u16, AppliedRule) {
        let addr_bytes_be = &raw const self.addr as *const [u8; 4];
        let port_bytes_be = &raw const self.port as *const [u8; 2];
        let addr = Ipv4Addr::from_bits(u32::from_be_bytes(unsafe { *addr_bytes_be }));
        let port = u16::from_be_bytes(unsafe { *port_bytes_be });
        let applied_rule = match self.applied_rule_type {
            raw::AppliedRuleType::None => AppliedRule::None,
            // Safe because `mark` must be set, when `applied_rule_type` is `SetMark`
            raw::AppliedRuleType::SetMark => {
                AppliedRule::SetMark(unsafe { self.mark.assume_init() })
            }
        };
        (self.pid, addr, port, applied_rule)
    }
}

impl raw::Connect6Event {
    #[cfg_attr(not(feature = "logging"), allow(dead_code))]
    pub(crate) fn into_parts(&self) -> (Pid, Ipv6Addr, u16, AppliedRule) {
        let addr_bytes_be = &raw const self.addr as *const [u8; 16];
        let port_bytes_be = &raw const self.port as *const [u8; 2];
        let addr = Ipv6Addr::from_bits(u128::from_be_bytes(unsafe { *addr_bytes_be }));
        let port = u16::from_be_bytes(unsafe { *port_bytes_be });
        let applied_rule = match self.applied_rule_type {
            raw::AppliedRuleType::None => AppliedRule::None,
            // Safe because `mark` must be set, when `applied_rule_type` is `SetMark`
            raw::AppliedRuleType::SetMark => {
                AppliedRule::SetMark(unsafe { self.mark.assume_init() })
            }
        };
        (self.pid, addr, port, applied_rule)
    }
}
