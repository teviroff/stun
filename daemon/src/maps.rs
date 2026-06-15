use crate::{Pid, SetMarkRule, bpf};
use libbpf_rs::{Map, MapFlags};
use std::net::IpAddr;
#[cfg(feature = "proc_rule_delayed")]
use {crate::raw, std::mem::MaybeUninit};

/// Represents kernel maps used by runtime
pub struct Maps<'a>(pub(crate) bpf::KernelMaps<'a>);

impl<'a> Maps<'a> {
    /// Returns process rule map associated with this `Maps` object
    pub fn proc_rule_map(&self) -> ProcRuleMap<'_> {
        cfg_select! {
            not(feature = "proc_rule_delayed") => ProcRuleMap(self.0.proc_mark_map()),
            feature = "proc_rule_delayed" => ProcRuleMap(self.0.proc_rule_map()),
        }
    }

    /// Returns IP rule map associated with this `Maps` object
    pub fn ip_rule_map(&self) -> IpRuleMap<'_> {
        cfg_select! {
            not(feature = "proc_rule_delayed") => IpRuleMap {
                v4: self.0.ipv4_mark_map(),
                v6: self.0.ipv6_mark_map(),
            },
            feature = "proc_rule_delayed" => IpRuleMap {
                v4: self.0.ipv4_rule_map(),
                v6: self.0.ipv6_rule_map(),
            },
        }
    }
}

/// Represents kernel map used for marking processes
///
/// Can be used to specify some rules for known processes during runtime initialization (e.g.
/// marking connections from local DNS resolver).
pub struct ProcRuleMap<'a>(&'a Map);

/// Represents various rules that can be applied to connection based on process making it
pub enum ProcRule {
    /// Signals that connections from associated process must be marked with provided mark and
    /// priority
    SetMark(SetMarkRule),
    /// Signals that `ProcRule` for associated process must be inferred upon first connection made
    /// by it
    #[cfg(feature = "proc_rule_delayed")]
    WaitForConnect,
}

#[cfg(not(feature = "proc_rule_delayed"))]
impl From<ProcRule> for SetMarkRule {
    fn from(rule: ProcRule) -> SetMarkRule {
        let ProcRule::SetMark(rule) = rule;
        rule
    }
}

#[cfg(feature = "proc_rule_delayed")]
impl From<ProcRule> for raw::ProcRule {
    fn from(rule: ProcRule) -> raw::ProcRule {
        match rule {
            ProcRule::SetMark(rule) => raw::ProcRule {
                lock: Default::default(),
                r#type: raw::ProcRuleType::SetMark,
                rule: MaybeUninit::new(rule),
            },
            ProcRule::WaitForConnect => raw::ProcRule {
                lock: Default::default(),
                r#type: raw::ProcRuleType::Delayed,
                rule: MaybeUninit::uninit(),
            },
        }
    }
}

impl<'a> ProcRuleMap<'a> {
    /// Tries to set `ProcRule` applied to specified `pid` to provided `rule`
    pub fn update_entry(&self, pid: Pid, rule: ProcRule) -> libbpf_rs::Result<()> {
        macro_rules! do_update {
            ($pid:expr, $map:expr, $rule_ty:ty) => {{
                let rule: $rule_ty = rule.into();
                let rule_bytes: [u8; std::mem::size_of::<$rule_ty>()] =
                    unsafe { std::mem::transmute(rule) };
                ($map).update(&($pid).to_ne_bytes(), &rule_bytes, MapFlags::ANY)
            }};
        }

        cfg_select! {
            not(feature = "proc_rule_delayed") => do_update!(pid, self.0, SetMarkRule),
            feature = "proc_rule_delayed" => do_update!(pid, self.0, raw::ProcRule),
        }
    }

    /// Tries to remove `ProcRule` applied to specified `pid`
    pub fn delete_entry(&self, pid: Pid) -> libbpf_rs::Result<()> {
        self.0.delete(&pid.to_ne_bytes())
    }
}

/// Represents kernel map used for marking IP connections
///
/// Can be used to specify some rules for fixed addresses during runtime initialization (e.g.
/// marking connections to DNS resolver).
pub struct IpRuleMap<'a> {
    v4: &'a Map,
    v6: &'a Map,
}

/// Represents various rules that can be applied to connection based on destination IP address
#[derive(Debug, Clone, Copy)]
pub enum IpRule {
    /// Signals that connections to associated IP address must be marked with provided mark and
    /// priority
    SetMark(SetMarkRule),
    /// Signals that connections to associated IP address should not be used for inference of
    /// `ProcRule` for processes with `ProcRule::WaitForConnect`
    #[cfg(feature = "proc_rule_delayed")]
    Skip,
}

#[cfg(not(feature = "proc_rule_delayed"))]
impl From<IpRule> for SetMarkRule {
    fn from(rule: IpRule) -> SetMarkRule {
        let IpRule::SetMark(rule) = rule;
        rule
    }
}

#[cfg(feature = "proc_rule_delayed")]
impl From<IpRule> for raw::Ipv4Rule {
    fn from(rule: IpRule) -> raw::Ipv4Rule {
        match rule {
            IpRule::SetMark(rule) => raw::Ipv4Rule {
                r#type: raw::Ipv4RuleType::SetMark,
                rule: MaybeUninit::new(rule),
            },
            IpRule::Skip => raw::Ipv4Rule {
                r#type: raw::Ipv4RuleType::Skip,
                rule: MaybeUninit::uninit(),
            },
        }
    }
}

#[cfg(feature = "proc_rule_delayed")]
impl From<IpRule> for raw::Ipv6Rule {
    fn from(rule: IpRule) -> raw::Ipv6Rule {
        match rule {
            IpRule::SetMark(rule) => raw::Ipv6Rule {
                r#type: raw::Ipv6RuleType::SetMark,
                rule: MaybeUninit::new(rule),
            },
            IpRule::Skip => raw::Ipv6Rule {
                r#type: raw::Ipv6RuleType::Skip,
                rule: MaybeUninit::uninit(),
            },
        }
    }
}

impl<'a> IpRuleMap<'a> {
    /// Tries to set `IpRule` applied to specified `addr` to provided `rule`
    pub fn update_entry(&self, addr: IpAddr, rule: IpRule) -> libbpf_rs::Result<()> {
        macro_rules! do_update {
            ($addr:expr, $map:expr, $rule_ty:ty) => {{
                let rule: $rule_ty = rule.into();
                let rule_bytes: [u8; std::mem::size_of::<$rule_ty>()] =
                    unsafe { std::mem::transmute(rule) };
                ($map).update(&($addr).to_bits().to_be_bytes(), &rule_bytes, MapFlags::ANY)
            }};
        }

        cfg_select! {
            not(feature = "proc_rule_delayed") => match addr {
                IpAddr::V4(addr) => do_update!(addr, self.v4, SetMarkRule),
                IpAddr::V6(addr) => do_update!(addr, self.v6, SetMarkRule),
            }
            feature = "proc_rule_delayed" => match addr {
                IpAddr::V4(addr) => do_update!(addr, self.v4, raw::Ipv4Rule),
                IpAddr::V6(addr) => do_update!(addr, self.v6, raw::Ipv6Rule),
            }
        }
    }

    /// Tries to remove `IpRule` applied to specified `addr`
    pub fn delete_entry(&self, addr: IpAddr) -> libbpf_rs::Result<()> {
        match addr {
            IpAddr::V4(addr) => self.v4.delete(&addr.to_bits().to_be_bytes()),
            IpAddr::V6(addr) => self.v6.delete(&addr.to_bits().to_be_bytes()),
        }
    }
}
