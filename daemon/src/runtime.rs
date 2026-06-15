use crate::{
    ConnectReporter, Endpoints, HostResolutionHandler, KillswitchReporter, Maps, ProcessHandler,
    host_event::HostEventHandler,
};
use anyhow::{Context as _, Result, anyhow};
use libbpf_rs::RingBuffer;
#[cfg(feature = "killswitch")]
use std::cell::OnceCell;
use std::{
    fs::File,
    mem::MaybeUninit,
    os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd},
};
use tracing::{error, field, info, info_span, record_all};

pub(super) struct Runtime<'a, H: ?Sized> {
    host_handler: HostEventHandler<'a, H, File>,
    ringbuf: RingBuffer<'a>,
    receiving_pipe: File,
    epoll_fd: OwnedFd,
}

impl<'a, H> Runtime<'a, H>
where
    H: HostResolutionHandler + ?Sized,
{
    pub(super) fn new<P, C, K>(
        maps: &'a Maps<'a>,
        endpoints: Endpoints<'a, P, H, C, K>,
        #[cfg(feature = "killswitch")] shutdown: &'a OnceCell<()>,
    ) -> Result<Self>
    where
        P: ProcessHandler + ?Sized,
        C: ConnectReporter + ?Sized,
        K: KillswitchReporter + ?Sized,
    {
        let Endpoints {
            process_handler,
            host_resolution_handler,
            connect_reporter,
            killswitch_reporter,
        } = endpoints;
        let ringbuf = Self::setup_ringbuf(
            maps,
            process_handler,
            connect_reporter,
            killswitch_reporter,
            #[cfg(feature = "killswitch")]
            shutdown,
        )?;
        let (tx, rx) = Self::setup_pipes()?;
        let epoll_fd = Self::setup_epoll(&rx, &ringbuf).context("Failed to setup epoll")?;
        Ok(Self {
            host_handler: HostEventHandler::new(maps, host_resolution_handler, tx),
            ringbuf,
            receiving_pipe: rx,
            epoll_fd,
        })
    }

    pub(super) fn poll(&mut self) -> Option<()> {
        use crate::raw::HostEvent;

        let mut events = [MaybeUninit::uninit(); 2];
        for event in self.epoll_wait(&mut events)? {
            match event {
                EpollEvent::ReceivingPipe => {
                    #[allow(unused_variables, reason = "`span` is RAII guard")]
                    let span = info_span!("host_event", index = field::Empty).entered();
                    let event = HostEvent::read(&mut self.receiving_pipe)?;
                    record_all!(span, index = event.index);
                    match self.host_handler.handle(event) {
                        #[cfg(feature = "killswitch")]
                        None => return None,
                        _ => (),
                    }
                }
                EpollEvent::RingBuffer => self
                    .ringbuf
                    .consume()
                    .inspect_err(|error| error!(?error, "Failed to consume events from `ringbuf`"))
                    .ok()?,
            }
        }
        Some(())
    }

    fn setup_ringbuf<P, C, K>(
        maps: &'a Maps<'a>,
        process_handler: &'a mut P,
        connect_reporter: &'a mut C,
        killswitch_reporter: &'a mut K,
        #[cfg(feature = "killswitch")] shutdown: &'a OnceCell<()>,
    ) -> Result<RingBuffer<'a>>
    where
        P: ProcessHandler + ?Sized,
        C: ConnectReporter + ?Sized,
        K: KillswitchReporter + ?Sized,
    {
        use crate::proc_event::ProcEventHandler;
        use crate::raw::ProcEvent;
        #[cfg(all(feature = "logging", feature = "killswitch"))]
        use crate::raw::{Ks4Event, Ks6Event};
        use libbpf_rs::RingBufferBuilder;
        #[cfg(feature = "logging")]
        use {
            crate::raw::{Connect4Event, Connect6Event},
            std::cell::UnsafeCell,
        };

        let mut builder = RingBufferBuilder::new();
        let mut proc_handler = ProcEventHandler::new(maps, process_handler);
        builder
            .add(maps.0.process_ring(), move |data| {
                #[allow(unused_variables, reason = "`span` is RAII guard")]
                let span = info_span!(
                    "proc_event",
                    pid = field::Empty,
                    type = field::Empty,
                )
                .entered();
                let raw_event = data as *const _ as *const ProcEvent;
                // Safe because kernel sends only `ProcEvent`s through `process_ring`
                let event = unsafe { *raw_event };
                record_all!(span, pid = event.pid, type = ?event.r#type);
                match proc_handler.handle(event) {
                    #[cfg(feature = "killswitch")]
                    None => {
                        let _ = shutdown.set(());
                        1
                    }
                    _ => 0,
                }
            })
            .context("Failed to register process callback")?;
        cfg_select! {
            feature = "logging" => {
                let connect_reporter: &UnsafeCell<C> = UnsafeCell::from_mut(connect_reporter);
                builder
                    .add(maps.0.connect4_ring(), |data| {
                        #[allow(unused_variables, reason = "`span` is RAII guard")]
                        let span = info_span!("connect4_event", pid = field::Empty).entered();
                        let event = data as *const _ as *const Connect4Event;
                        // Safe because kernel sends only `Connect4Event`s through `connect4_ring`
                        let (pid, addr, port, rule) = Connect4Event::into_parts(unsafe { &*event });
                        record_all!(span, pid);
                        // Safe because kernel event handlers are executed synchronously
                        let reporter = unsafe { &mut *connect_reporter.get() };
                        reporter.report_connect4(pid, addr, port, rule);
                        0
                    })
                    .context("Failed to register IPv4 connection logging callback")?
                    .add(maps.0.connect6_ring(), |data| {
                        #[allow(unused_variables, reason = "`span` is RAII guard")]
                        let span = info_span!("connect6_event", pid = field::Empty).entered();
                        let event = data as *const _ as *const Connect6Event;
                        // Safe because kernel sends only `Connect6Event`s through `connect6_ring`
                        let (pid, addr, port, rule) = Connect6Event::into_parts(unsafe { &*event });
                        record_all!(span, pid);
                        // Safe because kernel event handlers are executed synchronously
                        let reporter = unsafe { &mut *connect_reporter.get() };
                        reporter.report_connect6(pid, addr, port, rule);
                        0
                    })
                    .context("Failed to register IPv6 connection logging callback")?;
            }
            not(feature = "logging") => _ = connect_reporter,
        }
        cfg_select! {
            all(feature = "logging", feature = "killswitch") => {
                let killswitch_reporter: &UnsafeCell<K> = UnsafeCell::from_mut(killswitch_reporter);
                builder
                    .add(maps.0.ks4_ring(), |data| {
                        #[allow(unused_variables, reason = "`span` is RAII guard")]
                        let span = info_span!("ks4_event", pid = field::Empty).entered();
                        let event = data as *const _ as *const Ks4Event;
                        // Safe because kernel sends only `Ks4Event`s through `ks4_ring`
                        let (pid, addr, port) = Ks4Event::into_parts(unsafe { &*event });
                        record_all!(span, pid);
                        // Safe because kernel event handlers are executed synchronously
                        let reporter = unsafe { &mut *killswitch_reporter.get() };
                        reporter.report_ks4(pid, addr, port);
                        0
                    })
                    .context("Failed to register IPv4 killswitch logging callback")?
                    .add(maps.0.ks6_ring(), |data| {
                        #[allow(unused_variables, reason = "`span` is RAII guard")]
                        let span = info_span!("ks6_event", pid = field::Empty).entered();
                        let event = data as *const _ as *const Ks6Event;
                        // Safe because kernel sends only `Ks6Event`s through `ks6_ring`
                        let (pid, addr, port) = Ks6Event::into_parts(unsafe { &*event });
                        record_all!(span, pid);
                        // Safe because kernel event handlers are executed synchronously
                        let reporter = unsafe { &mut *killswitch_reporter.get() };
                        reporter.report_ks6(pid, addr, port);
                        0
                    })
                    .context("Failed to register IPv6 killswitch logging callback")?;
            }
            not(all(feature = "logging", feature = "killswitch")) => _ = killswitch_reporter,
        }
        builder.build().context("Failed to setup eBPF ring buffers")
    }

    fn setup_pipes() -> Result<(File, File)> {
        if !std::fs::exists("/tmp/stun-dns-tx")
            .context("Failed to check receiving pipe existance")?
        {
            unsafe { libc::mkfifo(c"/tmp/stun-dns-tx".as_ptr(), 0o666) };
            info!("Created `stun-dns-tx` pipe");
        }
        if !std::fs::exists("/tmp/stun-dns-rx").context("Failed to check sending pipe existance")? {
            unsafe { libc::mkfifo(c"/tmp/stun-dns-rx".as_ptr(), 0o666) };
            info!("Created `stun-dns-rx` pipe");
        }
        info!("Opening `stun-dns` pipes");
        let source = std::fs::OpenOptions::new()
            .read(true)
            .open("/tmp/stun-dns-tx")
            .context("Failed to open receiving pipe")?;
        let sink = std::fs::OpenOptions::new()
            .write(true)
            .open("/tmp/stun-dns-rx")
            .context("Failed to open sending pipe")?;
        info!("Opened `stun-dns` pipes");
        Ok((sink, source))
    }

    fn setup_epoll(receiving_pipe: &File, ring_buffer: &RingBuffer) -> Result<OwnedFd> {
        let epoll_fd = match unsafe { libc::epoll_create1(0) } {
            -1 => return Err(anyhow!("Failed to create epoll file descriptor")),
            // Safe because epoll file descriptor requires only `close` for cleanup
            fd => unsafe { OwnedFd::from_raw_fd(fd) },
        };
        let mut pipe_event = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: EpollEvent::ReceivingPipe as u64,
        };
        let mut res = unsafe {
            libc::epoll_ctl(
                epoll_fd.as_raw_fd(),
                libc::EPOLL_CTL_ADD,
                receiving_pipe.as_raw_fd(),
                &raw mut pipe_event,
            )
        };
        if res == -1 {
            return Err(anyhow!("Failed to register receiving pipe in epoll"));
        }
        let mut ring_event = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: EpollEvent::RingBuffer as u64,
        };
        res = unsafe {
            libc::epoll_ctl(
                epoll_fd.as_raw_fd(),
                libc::EPOLL_CTL_ADD,
                ring_buffer.epoll_fd(),
                &raw mut ring_event,
            )
        };
        if res == -1 {
            return Err(anyhow!("Failed to register ring buffer in epoll"));
        }
        Ok(epoll_fd)
    }

    fn epoll_wait<'b>(
        &self,
        events: &'b mut [MaybeUninit<EpollEvent>; 2],
    ) -> Option<&'b mut [EpollEvent]> {
        let mut raw_events = [libc::epoll_event { events: 0, u64: 0 }; 2];
        // Safe because `raw_events` has space for 2 events and we specify `maxevents` as 2
        let res =
            unsafe { libc::epoll_wait(self.epoll_fd.as_raw_fd(), raw_events.as_mut_ptr(), 2, -1) };
        let len = match res {
            0 => unreachable!(),
            -1 => match unsafe { *libc::__errno_location() } {
                libc::EINTR => return Some(&mut []),
                errno => {
                    error!(errno, "Failed call to `epoll_wait`");
                    return None;
                }
            },
            len => len as usize,
        };
        for i in 0..len {
            let event = raw_events[i]
                .u64
                .try_into()
                .inspect_err(|value| error!(value, "Failed to cast `u64` to `EpollEvent`"))
                .ok()?;
            events[i].write(event);
        }
        // Safe because we just initialized `events[..len]`
        Some(unsafe { (&mut events[..len]).assume_init_mut() })
    }
}

#[repr(u64)]
#[derive(Clone, Copy, Debug)]
enum EpollEvent {
    ReceivingPipe = 1,
    RingBuffer = 2,
}

impl TryFrom<u64> for EpollEvent {
    type Error = u64;

    fn try_from(value: u64) -> std::result::Result<Self, Self::Error> {
        if value == EpollEvent::ReceivingPipe as u64 || value == EpollEvent::RingBuffer as u64 {
            // Safe because we checked that `value` is a valid discriminant and `repr(u64)`
            return Ok(unsafe { std::mem::transmute(value) });
        }
        Err(value)
    }
}
