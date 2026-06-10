use crate::{Pid, SetMarkRule, bpf, raw};
use libbpf_rs::{Map, MapFlags};
use std::{mem::MaybeUninit, net::IpAddr};

/// TODO: write docs
pub struct Maps<'a>(pub(crate) bpf::KernelMaps<'a>);

impl<'a> Maps<'a> {
    /// TODO: write docs
    pub fn proc_rule_map(&self) -> ProcRuleMap<'_> {
        cfg_select! {
            not(feature = "proc_rule_delayed") => ProcRuleMap(self.0.proc_mark_map()),
            feature = "proc_rule_delayed" => ProcRuleMap(self.0.proc_rule_map()),
        }
    }

    /// TODO: write docs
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

/// TODO: write docs
pub struct ProcRuleMap<'a>(&'a Map);

/// TODO: write docs
pub enum ProcRule {
    SetMark(SetMarkRule),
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
    /// TODO: write docs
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

    /// TODO: write docs
    pub fn delete_entry(&self, pid: Pid) -> libbpf_rs::Result<()> {
        self.0.delete(&pid.to_ne_bytes())
    }
}

/// TODO: write docs
pub struct IpRuleMap<'a> {
    v4: &'a Map,
    v6: &'a Map,
}

/// TODO: write docs
#[derive(Debug, Clone, Copy)]
pub enum IpRule {
    SetMark(SetMarkRule),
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
    /// TODO: write docs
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

    /// TODO: write docs
    pub fn delete_entry(&self, addr: IpAddr) -> libbpf_rs::Result<()> {
        match addr {
            IpAddr::V4(addr) => self.v4.delete(&addr.to_bits().to_be_bytes()),
            IpAddr::V6(addr) => self.v6.delete(&addr.to_bits().to_be_bytes()),
        }
    }
}
