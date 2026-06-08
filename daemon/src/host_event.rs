use crate::bpf;
use libbpf_rs::MapFlags;
use rmp_serde::Deserializer;
use serde::Deserialize;
use std::{
    fs::File,
    io::{Read as _, Write as _},
    net::IpAddr,
};
use tracing::{error, trace_span};

/// TODO: write docs
pub enum AddrVerdict {
    DoNothing,
    ResetMark,
    SetMark { mark: u32, priority: u32 },
}

/// TODO: write docs
pub trait HostResolutionHandler {
    fn handle_resolved(&mut self, host: &str, addr: &IpAddr) -> AddrVerdict;
}

/// TODO: write docs
pub struct StubHostResolutionHandler;

#[allow(unused_variables)]
impl HostResolutionHandler for StubHostResolutionHandler {
    fn handle_resolved(&mut self, host: &str, addr: &IpAddr) -> AddrVerdict {
        AddrVerdict::DoNothing
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct HostEvent {
    pub index: u32,
    hosts: Vec<(String, IpAddr)>,
}

impl HostEvent {
    pub(crate) fn read(rx: &mut File) -> Option<Self> {
        let mut msg_len = [0u8; 4];
        rx.read_exact(&mut msg_len)
            .inspect_err(|error| error!(?error, "Failed to read DNS message length"))
            .ok()?;
        let msg_len = u32::from_ne_bytes(msg_len);
        // Safe because we allocate zeroed slice
        let mut buf = unsafe { Box::new_zeroed_slice(msg_len as usize).assume_init() };
        rx.read_exact(&mut buf)
            .inspect_err(|error| error!(?error, "Failed to read DNS message"))
            .ok()?;
        let mut deserializer = Deserializer::from_read_ref(&buf);
        let index = u32::deserialize(&mut deserializer)
            .inspect_err(|error| error!(?error, "Failed to deserialize `HostEvent::index`"))
            .ok()?;
        let hosts = Vec::deserialize(&mut deserializer)
            .inspect_err(|error| error!(?error, "Failed to deserialize `HostEvent::hosts`"))
            .ok()?;
        Some(Self { index, hosts })
    }
}

pub(crate) struct HostEventHandler<'a, H: ?Sized> {
    pub maps: &'a bpf::KernelMaps<'a>,
    pub handler: &'a mut H,
    pub tx: File,
}

impl<'a, H> HostEventHandler<'a, H>
where
    H: HostResolutionHandler + ?Sized,
{
    pub(crate) fn handle(&mut self, event: HostEvent) -> Option<()> {
        for (host, addr) in event.hosts {
            #[allow(unused_variables, reason = "`span` is RAII guard")]
            let span = trace_span!("host_resolved_event", ?host, ?addr).entered();
            self.handle_item(host, addr)?;
        }
        self.tx
            .write_all(&event.index.to_ne_bytes())
            .inspect_err(|error| error!(?error, "Failed to send response for host event"))
            .ok()
    }

    fn handle_item(&mut self, host: String, addr: IpAddr) -> Option<()> {
        match self.handler.handle_resolved(&host, &addr) {
            AddrVerdict::DoNothing => Some(()),
            AddrVerdict::ResetMark => self.clear_map_entry(addr),
            AddrVerdict::SetMark { mark, priority } => self.update_map_entry(addr, mark, priority),
        }
    }

    fn clear_map_entry(&mut self, addr: IpAddr) -> Option<()> {
        match addr {
            IpAddr::V4(addr) => self
                .maps
                .ipv4_mark_map()
                .delete(&addr.to_bits().to_be_bytes())
                .inspect_err(|error| error!(?error, "Failed to delete `ipv4_mark_map` entry"))
                .ok(),
            IpAddr::V6(addr) => self
                .maps
                .ipv6_mark_map()
                .delete(&addr.to_bits().to_be_bytes())
                .inspect_err(|error| error!(?error, "Failed to delete `ipv6_mark_map` entry"))
                .ok(),
        }
    }

    fn update_map_entry(&mut self, addr: IpAddr, mark: u32, priority: u32) -> Option<()> {
        let mut value = [0u8; 8];
        value[..4].copy_from_slice(&mark.to_ne_bytes());
        value[4..].copy_from_slice(&priority.to_ne_bytes());
        match addr {
            IpAddr::V4(addr) => self
                .maps
                .ipv4_mark_map()
                .update(&addr.to_bits().to_be_bytes(), &value, MapFlags::ANY)
                .inspect_err(|error| error!(?error, "Failed to update `ipv4_mark_map` entry"))
                .ok(),
            IpAddr::V6(addr) => self
                .maps
                .ipv6_mark_map()
                .update(&addr.to_bits().to_be_bytes(), &value, MapFlags::ANY)
                .inspect_err(|error| error!(?error, "Failed to update `ipv6_mark_map` entry"))
                .ok(),
        }
    }
}
