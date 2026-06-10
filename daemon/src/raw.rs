pub type Pid = u32;
pub(crate) type BpfSpinLock = u32;

#[allow(unused_imports, reason = "re-exporting for convenience")]
pub(crate) use self::{
    conn::{Ipv4Rule, Ipv4RuleType, Ipv6Rule, Ipv6RuleType},
    host::HostEvent,
    logs::{AppliedRuleType, Connect4Event, Connect6Event, Ks4Event, Ks6Event},
    proc::{ProcEvent, ProcEventType, ProcRule, ProcRuleType},
};

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SetMarkRule {
    pub mark: u32,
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
    pub(crate) enum ProcRuleType {
        SetMark = 1,
        Delayed = 2,
        #[allow(dead_code, reason = "this `ProcRuleType` is used within kernel")]
        Tombstone = 3,
    }

    #[repr(C)]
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
    pub(crate) enum Ipv4RuleType {
        SetMark = 1,
        Skip = 2,
    }

    #[repr(C)]
    pub(crate) struct Ipv4Rule {
        pub r#type: Ipv4RuleType,
        pub rule: MaybeUninit<SetMarkRule>,
    }

    #[repr(u32)]
    pub(crate) enum Ipv6RuleType {
        SetMark = 1,
        Skip = 2,
    }

    #[repr(C)]
    pub(crate) struct Ipv6Rule {
        pub r#type: Ipv6RuleType,
        pub rule: MaybeUninit<SetMarkRule>,
    }
}

pub(crate) mod logs {
    use super::Pid;
    use std::mem::MaybeUninit;

    #[allow(dead_code, reason = "this enum is constructed in kernel")]
    #[repr(u32)]
    pub(crate) enum AppliedRuleType {
        None = 1,
        SetMark = 2,
    }

    #[repr(C)]
    pub(crate) struct Connect4Event {
        pub pid: Pid,
        pub addr: u32,
        pub port: u32,
        pub applied_rule_type: AppliedRuleType,
        pub mark: MaybeUninit<u32>,
    }

    #[repr(C)]
    pub(crate) struct Connect6Event {
        pub pid: Pid,
        pub addr: [u32; 4],
        pub port: u32,
        pub applied_rule_type: AppliedRuleType,
        pub mark: MaybeUninit<u32>,
    }

    #[repr(C)]
    pub(crate) struct Ks4Event {
        pub pid: Pid,
        pub addr: u32,
        pub port: u32,
    }

    #[repr(C)]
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
