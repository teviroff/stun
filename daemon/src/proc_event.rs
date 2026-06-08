use crate::bpf;
use libbpf_rs::MapFlags;
use tracing::{error, warn};

/// TODO: write docs
pub type Pid = u32;

/// TODO: write docs
pub enum HandleSpawnVerdict {
    DoNothing,
    SetMark { mark: u32, priority: u32 },
}

/// TODO: write docs
pub enum HandleExecVerdict {
    DoNothing,
    RemoveMark,
    SetMark { mark: u32, priority: u32 },
}

/// TODO: write docs
pub enum HandleExitVerdict {
    DoNothing,
    RemoveMark,
}

/// TODO: write docs
pub trait ProcessHandler {
    fn handle_spawn(&mut self, pid: Pid) -> HandleSpawnVerdict;
    fn handle_exec(&mut self, pid: Pid) -> HandleExecVerdict;
    fn handle_exit(&mut self, pid: Pid) -> HandleExitVerdict;
}

/// TODO: write docs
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

#[allow(dead_code, reason = "this enum is constructed within kernel")]
#[repr(u32)]
#[derive(Clone, Copy, Debug)]
pub(crate) enum ProcEventType {
    Spawn = 1,
    Exec = 2,
    Exit = 3,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProcEvent {
    pub r#type: ProcEventType,
    pub pid: Pid,
}

pub(crate) struct ProcEventHandler<'a, H: ?Sized> {
    pub maps: &'a bpf::KernelMaps<'a>,
    pub handler: &'a mut H,
}

impl<'a, H> ProcEventHandler<'a, H>
where
    H: ProcessHandler + ?Sized,
{
    pub(crate) fn handle(&mut self, event: ProcEvent) -> Option<()> {
        match event.r#type {
            ProcEventType::Spawn => self.handle_spawn(event.pid),
            ProcEventType::Exec => self.handle_exec(event.pid),
            ProcEventType::Exit => self.handle_exit(event.pid),
        }
    }

    fn handle_spawn(&mut self, pid: Pid) -> Option<()> {
        if let HandleSpawnVerdict::SetMark { mark, priority } = self.handler.handle_spawn(pid) {
            self.update_map_entry(pid, mark, priority)?;
        }
        #[cfg(feature = "killswitch")]
        self.clear_fresh_set_entry(pid)?;
        Some(())
    }

    fn handle_exec(&mut self, pid: Pid) -> Option<()> {
        match self.handler.handle_exec(pid) {
            HandleExecVerdict::DoNothing => (),
            HandleExecVerdict::RemoveMark => self.clear_map_entry(pid)?,
            HandleExecVerdict::SetMark { mark, priority } => {
                self.update_map_entry(pid, mark, priority)?
            }
        }
        #[cfg(feature = "killswitch")]
        self.clear_fresh_set_entry(pid)?;
        Some(())
    }

    fn handle_exit(&mut self, pid: Pid) -> Option<()> {
        if let HandleExitVerdict::RemoveMark = self.handler.handle_exit(pid) {
            self.clear_map_entry(pid)?;
        }
        Some(())
    }

    #[cfg(feature = "killswitch")]
    fn clear_fresh_set_entry(&self, pid: Pid) -> Option<()> {
        use libbpf_rs::Error;

        match self.maps.fresh_proc_set().delete(&pid.to_ne_bytes()) {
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
        self.maps
            .proc_mark_map()
            .delete(&pid.to_ne_bytes())
            .inspect_err(|err| error!(error = ?err, "Failed to delete `proc_mark_map` entry"))
            .ok()
    }

    fn update_map_entry(&self, pid: Pid, mark: u32, priority: u32) -> Option<()> {
        let mut value = [0u8; 8];
        value[..4].copy_from_slice(&mark.to_ne_bytes());
        value[4..].copy_from_slice(&priority.to_ne_bytes());
        self.maps
            .proc_mark_map()
            .update(&pid.to_ne_bytes(), &value, MapFlags::ANY)
            .inspect_err(|err| error!(error = ?err, "Failed to update `proc_mark_map` entry"))
            .ok()
    }
}
