use crate::supervision::Supervisor;
use anyhow::{Context, Result};
use async_trait::async_trait;
use hickory_resolver::{
    TokioResolver,
    config::{ResolveHosts, ResolverConfig, ResolverOpts},
};
use hickory_server::{
    Server,
    net::runtime::{Time, TokioRuntimeProvider},
    proto::op::{Header, MessageType, Metadata, OpCode, ResponseCode},
    server::{Request, RequestHandler, ResponseHandler, ResponseInfo},
    zone_handler::MessageResponseBuilder,
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

mod supervision;

struct Resolver {
    upstream: TokioResolver,
}

impl Resolver {
    fn new(config: ResolverConfig, opts: ResolverOpts) -> Result<Self> {
        Ok(Self {
            upstream: TokioResolver::builder_with_config(config, TokioRuntimeProvider::new())
                .with_options(opts)
                .build()
                .context("Failed to construct DNS resolver")?,
        })
    }

    fn serv_fail(request: &Request) -> ResponseInfo {
        let mut meta = Metadata::new(
            request.metadata.id,
            MessageType::Response,
            request.metadata.op_code,
        );
        meta.response_code = ResponseCode::ServFail;
        ResponseInfo::from(Header {
            metadata: meta,
            counts: Default::default(),
        })
    }

    async fn send_error<R: ResponseHandler>(
        request: &Request,
        mut response_handler: R,
        code: ResponseCode,
    ) -> ResponseInfo {
        let builder = MessageResponseBuilder::from_message_request(request);
        let mut meta = Metadata::response_from_request(&request.metadata);
        meta.response_code = code;
        meta.recursion_available = true;
        let response = builder.build_no_records(meta);
        response_handler
            .send_response(response)
            .await
            .unwrap_or_else(|err| {
                eprintln!("Failed to send error: {err}");
                Self::serv_fail(request)
            })
    }
}

#[async_trait]
impl RequestHandler for Resolver {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        mut response_handler: R,
    ) -> ResponseInfo {
        assert_eq!(request.metadata.message_type, MessageType::Query);
        if request.metadata.op_code != OpCode::Query {
            eprintln!(
                "Recieved request of unexpected type {}",
                request.metadata.op_code
            );
            return Self::send_error(request, response_handler, ResponseCode::Refused).await;
        }
        let query = request
            .queries
            .queries()
            .first()
            .expect("There should be at least one query in request");
        match self.upstream.lookup(query.name(), query.query_type()).await {
            Ok(lookup) => {
                if let Some(supervisor) = Supervisor::get().await {
                    let _ = supervisor
                        .report(lookup.answers())
                        .await
                        .inspect_err(|err| {
                            eprintln!("Failed to send message to supervisor: {err}")
                        });
                };
                let builder = MessageResponseBuilder::from_message_request(request);
                let mut meta = Metadata::response_from_request(&request.metadata);
                #[cfg(feature = "dnssec")]
                {
                    meta.checking_disabled = false;
                    meta.authentic_data = lookup.message().authentic_data;
                }
                meta.authoritative = false;
                meta.recursion_available = true;
                let response = builder.build(meta, lookup.answers(), [], [], lookup.additionals());
                response_handler
                    .send_response(response)
                    .await
                    .unwrap_or_else(|err| {
                        eprintln!("Failed response: {err}");
                        Self::serv_fail(request)
                    })
            }
            Err(err) => {
                // TODO: this gives wrong error code in too many scenarios, perform error forwarding
                eprintln!("Failed request to upstream DNS: {err}");
                Self::send_error(request, response_handler, ResponseCode::ServFail).await
            }
        }
    }
}

async fn run_server(addr: SocketAddr, resolver: Resolver) -> Result<()> {
    let mut server = Server::new(resolver);
    let udp_socket = tokio::net::UdpSocket::bind(addr).await?;
    let tcp_listener = tokio::net::TcpListener::bind(addr).await?;
    server.register_socket(udp_socket);
    server.register_listener(tcp_listener, Duration::from_secs(5), 2048);
    server.block_until_done().await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let subscriber = tracing_subscriber::FmtSubscriber::builder()
        .with_max_level(tracing::Level::INFO)
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();
    let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53);
    let config = ResolverConfig::https(&hickory_resolver::config::GOOGLE);
    let mut opts = ResolverOpts::default();
    #[cfg(feature = "dnssec")]
    {
        opts.validate = true;
    }
    opts.cache_size = 1024;
    opts.timeout = Duration::from_secs(5);
    opts.use_hosts_file = ResolveHosts::Never;
    let resolver = Resolver::new(config, opts)?;
    tokio::try_join!(run_server(addr, resolver), supervision::run()).map(|_| ())
}
