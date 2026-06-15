/// Alias to integral type used for identification of processes in OS
pub type Pid = u32;
pub(crate) type BpfSpinLock = u32;

#[allow(unused_imports, reason = "re-exporting for convenience")]
pub(crate) use self::{
    conn::{Ipv4Rule, Ipv4RuleType, Ipv6Rule, Ipv6RuleType},
    host::HostEvent,
    logs::{AppliedRuleType, Connect4Event, Connect6Event, Ks4Event, Ks6Event},
    proc::{ProcEvent, ProcEventType, ProcRule, ProcRuleType},
};

/// Representation of mark-assigning rules within kernel
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SetMarkRule {
    /// Firewall mark that will be applied to connections impacted by this rule
    pub mark: u32,
    /// Priority of given rule
    ///
    /// There can be more than one rule that applies to connection, in which case resulting rule is
    /// determined by comparison of priorities. Rule with **strictly** lower `priority` wins. If
    /// priorities compare equal the resulting rule is unspecified.
    pub priority: u32,
}

pub(crate) mod proc {
    use super::{BpfSpinLock, Pid, SetMarkRule};
    use std::mem::MaybeUninit;

    #[allow(dead_code, reason = "this enum is constructed in kernel")]
    #[repr(u32)]
    #[derive(Debug, Clone, Copy)]
    pub(crate) enum ProcEventType {
        Spawn = 1,
        Exec = 2,
        Exit = 3,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct ProcEvent {
        pub r#type: ProcEventType,
        pub pid: Pid,
    }

    #[repr(u32)]
    #[cfg_attr(not(feature = "proc_rule_delayed"), allow(dead_code))]
    pub(crate) enum ProcRuleType {
        SetMark = 1,
        Delayed = 2,
        #[allow(dead_code, reason = "this `ProcRuleType` is used within kernel")]
        Tombstone = 3,
    }

    #[repr(C)]
    #[cfg_attr(not(feature = "proc_rule_delayed"), allow(dead_code))]
    pub(crate) struct ProcRule {
        pub lock: BpfSpinLock,
        pub r#type: ProcRuleType,
        pub rule: MaybeUninit<SetMarkRule>,
    }
}

pub(crate) mod conn {
    use super::SetMarkRule;
    use std::mem::MaybeUninit;

    #[repr(u32)]
    #[cfg_attr(not(feature = "proc_rule_delayed"), allow(dead_code))]
    pub(crate) enum Ipv4RuleType {
        SetMark = 1,
        Skip = 2,
    }

    #[repr(C)]
    #[cfg_attr(not(feature = "proc_rule_delayed"), allow(dead_code))]
    pub(crate) struct Ipv4Rule {
        pub r#type: Ipv4RuleType,
        pub rule: MaybeUninit<SetMarkRule>,
    }

    #[repr(u32)]
    #[cfg_attr(not(feature = "proc_rule_delayed"), allow(dead_code))]
    pub(crate) enum Ipv6RuleType {
        SetMark = 1,
        Skip = 2,
    }

    #[repr(C)]
    #[cfg_attr(not(feature = "proc_rule_delayed"), allow(dead_code))]
    pub(crate) struct Ipv6Rule {
        pub r#type: Ipv6RuleType,
        pub rule: MaybeUninit<SetMarkRule>,
    }
}

pub(crate) mod logs {
    use super::Pid;
    use std::mem::MaybeUninit;

    #[repr(u32)]
    #[allow(dead_code, reason = "this enum is constructed in kernel")]
    pub(crate) enum AppliedRuleType {
        None = 1,
        SetMark = 2,
    }

    #[repr(C)]
    #[cfg_attr(not(feature = "logging"), allow(dead_code))]
    pub(crate) struct Connect4Event {
        pub pid: Pid,
        pub addr: u32,
        pub port: u32,
        pub applied_rule_type: AppliedRuleType,
        pub mark: MaybeUninit<u32>,
    }

    #[repr(C)]
    #[cfg_attr(not(feature = "logging"), allow(dead_code))]
    pub(crate) struct Connect6Event {
        pub pid: Pid,
        pub addr: [u32; 4],
        pub port: u32,
        pub applied_rule_type: AppliedRuleType,
        pub mark: MaybeUninit<u32>,
    }

    #[repr(C)]
    #[cfg_attr(not(feature = "logging"), allow(dead_code))]
    pub(crate) struct Ks4Event {
        pub pid: Pid,
        pub addr: u32,
        pub port: u32,
    }

    #[repr(C)]
    #[cfg_attr(not(feature = "logging"), allow(dead_code))]
    pub(crate) struct Ks6Event {
        pub pid: Pid,
        pub addr: [u32; 4],
        pub port: u32,
    }
}

pub(crate) mod host {
    use std::net::IpAddr;

    #[derive(Debug)]
    pub(crate) struct HostEvent {
        pub index: u32,
        pub hosts: Vec<(String, IpAddr)>,
    }
}
