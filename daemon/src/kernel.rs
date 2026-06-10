use crate::{Maps, bpf};
use anyhow::{Context as _, Result};
use libbpf_rs::Link;
use std::fs::File;

pub(super) struct Kernel<'a>(bpf::KernelSkel<'a>);

impl<'a> Kernel<'a> {
    pub(super) fn new() -> Result<Self> {
        bpf::KernelSkelBuilder::default()
            .open()
            .context("Failed to open eBPF skeleton")?
            .load()
            .context("Failed to load eBPF skeleton")
            .map(Self)
    }

    pub(super) fn setup<'b>(&'b mut self) -> Result<(Programs, Maps<'b>)> {
        let progs = Programs::setup(&mut self.0)?;
        let maps = Maps(self.0.maps());
        Ok((progs, maps))
    }
}

#[allow(dead_code)]
pub(super) struct Programs {
    trace_fork_link: Link,
    trace_exec_link: Link,
    trace_exit_link: Link,
    cgroup: File,
    connect4_link: Link,
    connect6_link: Link,
}

impl Programs {
    fn setup(skel: &mut bpf::KernelSkel) -> Result<Self> {
        use bpf::KernelProgsMut as Progs;
        use std::os::fd::AsRawFd as _;

        let (get_trace_fork, get_trace_exec, get_handle_connect4, get_handle_connect6) = cfg_select! {
            not(feature = "killswitch") => (
                Progs::trace_fork,
                Progs::trace_exec,
                Progs::handle_connect4,
                Progs::handle_connect6,
            ),
            feature = "killswitch" => (
                Progs::trace_fork_ks,
                Progs::trace_exec_ks,
                Progs::handle_connect4_ks,
                Progs::handle_connect6_ks,
            ),
        };
        let mut progs = skel.progs_mut();
        let trace_fork_link = get_trace_fork(&mut progs)
            .attach()
            .context("Failed to attach `fork` handler")?;
        let trace_exec_link = get_trace_exec(&mut progs)
            .attach()
            .context("Failed to attach `exec` handler")?;
        let trace_exit_link = progs
            .trace_exit()
            .attach()
            .context("Failed to attach `exit` handler")?;
        let cgroup = std::fs::OpenOptions::new()
            .read(true)
            .open("/sys/fs/cgroup")
            .context("Failed to open cgroup file")?;
        let connect4_link = get_handle_connect4(&mut progs)
            .attach_cgroup(cgroup.as_raw_fd())
            .context("Failed to attach connect4 handler")?;
        let connect6_link = get_handle_connect6(&mut progs)
            .attach_cgroup(cgroup.as_raw_fd())
            .context("Failed to attach connect6 handler")?;
        Ok(Self {
            trace_fork_link,
            trace_exec_link,
            trace_exit_link,
            cgroup,
            connect4_link,
            connect6_link,
        })
    }
}
