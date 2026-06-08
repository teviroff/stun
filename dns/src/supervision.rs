use anyhow::{Context, Result, anyhow};
use hickory_server::proto::rr::{RData, Record};
use serde::{Serialize as _, Serializer as _, ser::SerializeSeq as _};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    ops::{Deref, DerefMut},
    sync::atomic::{self, AtomicBool},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt as _},
    net::unix::pipe,
    sync::{Mutex, MutexGuard, oneshot},
};

pub struct Supervisor {
    requests: BTreeMap<u32, oneshot::Sender<()>>,
    request_index: u32,
    sink: pipe::Sender,
}

static SUPERVISOR: Mutex<Option<Supervisor>> = Mutex::const_new(None);
static SUPERVISOR_CONNECTED: AtomicBool = AtomicBool::new(false);

pub struct Handle(MutexGuard<'static, Option<Supervisor>>);

impl Deref for Handle {
    type Target = Supervisor;

    fn deref(&self) -> &Self::Target {
        self.0
            .as_ref()
            .expect("`Handle` should always contain `Supervisor`")
    }
}

impl DerefMut for Handle {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0
            .as_mut()
            .expect("`Handle` should always contain `Supervisor`")
    }
}

impl Supervisor {
    pub async fn get() -> Option<Handle> {
        if !SUPERVISOR_CONNECTED.load(atomic::Ordering::Acquire) {
            return None;
        }
        Handle::new(SUPERVISOR.lock().await)
    }

    fn new(sink: pipe::Sender) -> Self {
        Self {
            requests: Default::default(),
            request_index: Default::default(),
            sink,
        }
    }

    fn construct_message(answers: &[Record], req_index: u32) -> Result<Option<Vec<u8>>> {
        if !answers
            .iter()
            .any(|ans| matches!(&ans.data, RData::A(_) | RData::AAAA(_)))
        {
            return Ok(None);
        }
        let mut buffer = Vec::new();
        buffer.resize(4, 0u8);
        let mut serializer = rmp_serde::Serializer::new(&mut buffer);
        req_index.serialize(&mut serializer)?;
        let mut seq_serializer = (&mut serializer).serialize_seq(None)?;
        for ans in answers {
            match ans.data {
                RData::A(addr) => {
                    seq_serializer
                        .serialize_element(&(ans.name.to_utf8(), IpAddr::from(addr.0)))?;
                }
                RData::AAAA(addr) => {
                    seq_serializer
                        .serialize_element(&(ans.name.to_utf8(), IpAddr::from(addr.0)))?;
                }
                _ => (),
            }
        }
        seq_serializer.end()?;
        let msg_len: u32 = (buffer.len() - 4)
            .try_into()
            .context("Serialized message is too long")?;
        buffer[..4].copy_from_slice(&msg_len.to_ne_bytes());
        Ok(Some(buffer))
    }
}

impl Handle {
    fn new(mtx: MutexGuard<'static, Option<Supervisor>>) -> Option<Self> {
        match mtx.as_ref() {
            Some(_) => Some(Self(mtx)),
            None => None,
        }
    }

    pub async fn report(mut self, answers: &[Record]) -> Result<()> {
        while self.requests.contains_key(&self.request_index) {
            self.request_index = self.request_index.wrapping_add(1);
        }
        let req_index = self.request_index;
        let Some(msg) = Supervisor::construct_message(answers, req_index)? else {
            return Ok(());
        };
        self.request_index = self.request_index.wrapping_add(1);
        let (tx, rx) = oneshot::channel();
        let None = self.requests.insert(req_index, tx) else {
            unreachable!()
        };
        self.sink
            .write_all(&msg)
            .await
            .or_else(|err| match err.kind() {
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::BrokenPipe => Ok(()),
                _ => Err(err).context("Failed write message to pipe"),
            })?;
        drop(self);
        match tokio::time::timeout(Duration::from_millis(100), rx).await {
            // We don't care if we got notified or supervisor got detached
            Ok(_) => (),
            Err(_) => eprintln!("Supervisor didn't respond in 100ms"),
        }
        Ok(())
    }
}

pub async fn run() -> Result<()> {
    if !std::fs::exists("/tmp/stun-dns-tx")? {
        let res = unsafe { libc::mkfifo(c"/tmp/stun-dns-tx".as_ptr(), 0o644) };
        if res != 0 {
            return Err(anyhow!("Failed to create sending pipe"));
        }
    }
    if !std::fs::exists("/tmp/stun-dns-rx")? {
        let res = unsafe { libc::mkfifo(c"/tmp/stun-dns-rx".as_ptr(), 0o644) };
        if res != 0 {
            return Err(anyhow!("Failed to create receiving pipe"));
        }
    }
    loop {
        let sink = loop {
            match pipe::OpenOptions::new().open_sender("/tmp/stun-dns-tx") {
                Ok(tx) => break tx,
                Err(err) => {
                    if err.raw_os_error() != Some(libc::ENXIO) {
                        return Err(err)
                            .context("Failed to await connection to sending pipe from supervisor");
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut source = pipe::OpenOptions::new()
            .open_receiver("/tmp/stun-dns-rx")
            .context("Failed to await connection to receiving pipe from supervisor")?;
        *SUPERVISOR.lock().await = Some(Supervisor::new(sink));
        SUPERVISOR_CONNECTED.store(true, std::sync::atomic::Ordering::Release);
        'main: loop {
            let mut buf = [0u8; 4];
            match source.read_exact(&mut buf).await {
                Ok(_) => {
                    let mut mtx = SUPERVISOR.lock().await;
                    let supervisor = mtx
                        .as_mut()
                        .expect("`SUPERVISOR` should contain `Some` at this point");
                    let (_, tx) = supervisor
                        .requests
                        .remove_entry(&u32::from_ne_bytes(buf))
                        .expect("Supervisor should send valid request ids");
                    let _ = tx.send(());
                }
                Err(err) => match err.kind() {
                    std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::UnexpectedEof => {
                        SUPERVISOR_CONNECTED.store(false, std::sync::atomic::Ordering::Relaxed);
                        *SUPERVISOR.lock().await = None;
                        break 'main;
                    }
                    _ => return Err(err).context("Failed to read from receiving pipe"),
                },
            }
        }
    }
}
