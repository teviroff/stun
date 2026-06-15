use crate::{IpRule, IpRuleMap, Maps, SetMarkRule, raw};
use std::{
    io::{Read, Write},
    net::IpAddr,
};
use tracing::{error, info_span};

/// Represents various rules that can be applied to connections to resolved IP address
///
/// See `IpRule` for details on meaning of particular rules.
pub enum AddrVerdict {
    DoNothing,
    ResetMark,
    SetMark(SetMarkRule),
}

/// Represents objects that can respond to host resolution events
pub trait HostResolutionHandler {
    fn handle_resolved(&mut self, host: &str, addr: &IpAddr) -> AddrVerdict;
}

/// No-op `HostResolutionHandler` provided for convenience
pub struct StubHostResolutionHandler;

#[allow(unused_variables)]
impl HostResolutionHandler for StubHostResolutionHandler {
    fn handle_resolved(&mut self, host: &str, addr: &IpAddr) -> AddrVerdict {
        AddrVerdict::DoNothing
    }
}

impl raw::HostEvent {
    pub(crate) fn read<S: Read + ?Sized>(source: &mut S) -> Option<Self> {
        use rmp_serde::Deserializer;
        use serde::Deserialize;
        use tracing::error;

        let mut msg_len = [0u8; 4];
        source
            .read_exact(&mut msg_len)
            .inspect_err(|error| error!(?error, "Failed to read DNS message length"))
            .ok()?;
        let msg_len = u32::from_ne_bytes(msg_len);
        // Safe because we allocate zeroed slice
        let mut buf = unsafe { Box::new_zeroed_slice(msg_len as usize).assume_init() };
        source
            .read_exact(&mut buf)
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

pub(crate) struct HostEventHandler<'a, H: ?Sized, S> {
    rule_map: IpRuleMap<'a>,
    handler: &'a mut H,
    sink: S,
}

impl<'a, H, S> HostEventHandler<'a, H, S>
where
    H: HostResolutionHandler + ?Sized,
    S: Write,
{
    pub(crate) fn new(maps: &'a Maps<'a>, handler: &'a mut H, sink: S) -> Self {
        Self {
            rule_map: maps.ip_rule_map(),
            handler,
            sink,
        }
    }

    pub(crate) fn handle(&mut self, event: raw::HostEvent) -> Option<()> {
        for (host, addr) in event.hosts {
            let _span = info_span!("host_resolved_event", ?host, ?addr).entered();
            self.handle_item(host, addr)?;
        }
        self.sink
            .write_all(&event.index.to_ne_bytes())
            .inspect_err(|error| error!(?error, "Failed to send response for `HostEvent`"))
            .ok()
    }
}

impl<'a, H, S> HostEventHandler<'a, H, S>
where
    H: HostResolutionHandler + ?Sized,
{
    fn handle_item(&mut self, host: String, addr: IpAddr) -> Option<()> {
        match self.handler.handle_resolved(&host, &addr) {
            AddrVerdict::DoNothing => Some(()),
            AddrVerdict::ResetMark => self.clear_map_entry(addr),
            AddrVerdict::SetMark(rule) => self.update_map_entry(addr, rule),
        }
    }

    fn clear_map_entry(&mut self, addr: IpAddr) -> Option<()> {
        self.rule_map
            .delete_entry(addr)
            .inspect_err(|error| error!(?error, "Failed to delete `IpRuleMap` entry"))
            .ok()
    }

    fn update_map_entry(&mut self, addr: IpAddr, rule: SetMarkRule) -> Option<()> {
        self.rule_map
            .update_entry(addr, IpRule::SetMark(rule))
            .inspect_err(|error| error!(?error, "Failed to update `IpRuleMap` entry"))
            .ok()
    }
}
