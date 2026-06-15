use crate::{Maps, Pid, ProcRuleMap, SetMarkRule, maps::ProcRule, raw};
#[cfg(feature = "killswitch")]
use libbpf_rs::Map;
use tracing::error;

/// Represents various rules that can be applied to connections made by spawned process
///
/// See `ProcRule` for details on meaning of particular rules.
pub enum HandleSpawnVerdict {
    DoNothing,
    SetMark(SetMarkRule),
    #[cfg(feature = "proc_rule_delayed")]
    WaitForConnect,
}

/// Represents various rules that can be applied to connections made by repurposed process
///
/// See `ProcRule` for details on meaning of particular rules.
pub enum HandleExecVerdict {
    DoNothing,
    ClearRule,
    SetMark(SetMarkRule),
    #[cfg(feature = "proc_rule_delayed")]
    WaitForConnect,
}

/// Represents actions that can be done to `ProcRuleMap` entry when related process exits
pub enum HandleExitVerdict {
    DoNothing,
    ClearRule,
}

/// Represents objects that can respond to various events related to process lifetime
pub trait ProcessHandler {
    /// Handles process spawn events
    fn handle_spawn(&mut self, pid: Pid) -> HandleSpawnVerdict;

    /// Handles process executable change events
    fn handle_exec(&mut self, pid: Pid) -> HandleExecVerdict;

    /// Handles process exit events
    fn handle_exit(&mut self, pid: Pid) -> HandleExitVerdict;
}

/// No-op `ProcessHandler` provided for convenience
pub struct StubProcessHandler;

#[allow(unused_variables)]
impl ProcessHandler for StubProcessHandler {
    fn handle_spawn(&mut self, pid: Pid) -> HandleSpawnVerdict {
        HandleSpawnVerdict::DoNothing
    }

    fn handle_exec(&mut self, pid: Pid) -> HandleExecVerdict {
        HandleExecVerdict::DoNothing
    }

    fn handle_exit(&mut self, pid: Pid) -> HandleExitVerdict {
        HandleExitVerdict::DoNothing
    }
}

pub(crate) struct ProcEventHandler<'a, H: ?Sized> {
    rule_map: ProcRuleMap<'a>,
    handler: &'a mut H,
    #[cfg(feature = "killswitch")]
    fresh_proc_set: &'a Map,
}

impl<'a, H> ProcEventHandler<'a, H>
where
    H: ProcessHandler + ?Sized,
{
    pub(crate) fn new(maps: &'a Maps<'a>, handler: &'a mut H) -> Self {
        Self {
            rule_map: maps.proc_rule_map(),
            handler,
            #[cfg(feature = "killswitch")]
            fresh_proc_set: maps.0.fresh_proc_set(),
        }
    }

    pub(crate) fn handle(&mut self, event: raw::ProcEvent) -> Option<()> {
        match event.r#type {
            raw::ProcEventType::Spawn => self.handle_spawn(event.pid),
            raw::ProcEventType::Exec => self.handle_exec(event.pid),
            raw::ProcEventType::Exit => self.handle_exit(event.pid),
        }
    }
}

impl<'a, H> ProcEventHandler<'a, H>
where
    H: ProcessHandler + ?Sized,
{
    fn handle_spawn(&mut self, pid: Pid) -> Option<()> {
        match self.handler.handle_spawn(pid) {
            HandleSpawnVerdict::DoNothing => (),
            HandleSpawnVerdict::SetMark(rule) => {
                self.update_map_entry(pid, ProcRule::SetMark(rule))?
            }
            #[cfg(feature = "proc_rule_delayed")]
            HandleSpawnVerdict::WaitForConnect => {
                self.update_map_entry(pid, ProcRule::WaitForConnect)?
            }
        }
        #[cfg(feature = "killswitch")]
        self.clear_fresh_set_entry(pid)?;
        Some(())
    }

    fn handle_exec(&mut self, pid: Pid) -> Option<()> {
        match self.handler.handle_exec(pid) {
            HandleExecVerdict::DoNothing => (),
            HandleExecVerdict::ClearRule => self.clear_map_entry(pid)?,
            HandleExecVerdict::SetMark(rule) => {
                self.update_map_entry(pid, ProcRule::SetMark(rule))?
            }
            #[cfg(feature = "proc_rule_delayed")]
            HandleExecVerdict::WaitForConnect => {
                self.update_map_entry(pid, ProcRule::WaitForConnect)?
            }
        }
        #[cfg(feature = "killswitch")]
        self.clear_fresh_set_entry(pid)?;
        Some(())
    }

    fn handle_exit(&mut self, pid: Pid) -> Option<()> {
        if let HandleExitVerdict::ClearRule = self.handler.handle_exit(pid) {
            self.clear_map_entry(pid)?;
        }
        Some(())
    }

    #[cfg(feature = "killswitch")]
    fn clear_fresh_set_entry(&self, pid: Pid) -> Option<()> {
        use {libbpf_rs::Error, tracing::warn};

        match self.fresh_proc_set.delete(&pid.to_ne_bytes()) {
            Ok(_) => Some(()),
            Err(Error::System(libc::ENOENT)) => {
                warn!("Tried deleting non-existent `fresh_proc_set` entry");
                Some(())
            }
            Err(error) => {
                error!(?error, "Failed to delete `fresh_proc_set` entry");
                None
            }
        }
    }

    fn clear_map_entry(&self, pid: Pid) -> Option<()> {
        self.rule_map
            .delete_entry(pid)
            .inspect_err(|err| error!(error = ?err, "Failed to delete `ProcRuleMap` entry"))
            .ok()
    }

    fn update_map_entry(&self, pid: Pid, rule: ProcRule) -> Option<()> {
        self.rule_map
            .update_entry(pid, rule)
            .inspect_err(|err| error!(error = ?err, "Failed to update `ProcRuleMap` entry"))
            .ok()
    }
}
