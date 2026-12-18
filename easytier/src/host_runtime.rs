use std::{
    net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6},
    sync::{Arc, OnceLock},
};

use async_trait::async_trait;
use easytier_core::{
    connectivity::{composite::ConnectorRuntime, transport::ConnectedByteStream},
    host::dns::{DnsQuery, DnsRecordResolver, DnsResolver, DnsSrvRecord},
    socket::{
        SocketContext,
        tcp::{
            TcpConnectOptions, TcpListenOptions, TcpSocketPurpose, VirtualTcpListenerFactory,
            VirtualTcpSocketFactory,
        },
        udp::{PreferredIpv6Source, UdpBindOptions, VirtualUdpSocketFactory},
    },
};

use crate::{
    common::{
        dns::RuntimeDnsResolver,
        netns::NetNS,
        network::{collect_interfaces, collect_local_ip_addrs},
    },
    proto::peer_rpc::GetIpListResponse,
    socket::{
        tcp::{RuntimeTcpListener, RuntimeTcpSocket},
        udp::{RuntimeUdpSocket, RuntimeUdpSocketFactory},
    },
};

/// Process-wide native implementation of the host capabilities consumed by core.
///
/// Instance-specific policy is carried by each request's socket context so a
/// process-wide service never captures one instance's namespace or mark.
#[derive(Debug)]
pub struct NativeHostRuntime {
    udp_sockets: RuntimeUdpSocketFactory,
    dns: RuntimeDnsResolver,
}

static NATIVE_HOST_RUNTIME: OnceLock<Arc<NativeHostRuntime>> = OnceLock::new();

pub fn native_host_runtime() -> Arc<NativeHostRuntime> {
    NATIVE_HOST_RUNTIME
        .get_or_init(|| {
            #[cfg(feature = "mpquic")]
            easytier_core::egress::platform::register_host_mp_platform(Arc::new(
                mp_platform::NativeHostMpPlatform,
            ));
            Arc::new(NativeHostRuntime {
                udp_sockets: RuntimeUdpSocketFactory::new(),
                dns: RuntimeDnsResolver::new(),
            })
        })
        .clone()
}

#[async_trait]
impl VirtualTcpSocketFactory for NativeHostRuntime {
    type Socket = RuntimeTcpSocket;

    async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
        #[cfg(feature = "faketcp")]
        if options.purpose == TcpSocketPurpose::FakeTcp {
            let remote_addr = options.remote_addr;
            let socket_mark = options.bind.context.socket_mark;
            let net_ns = NetNS::from_socket_context(&options.bind.context);
            let socket =
                crate::socket::fake_tcp::connect_socket(remote_addr, socket_mark, net_ns).await?;
            return Ok(RuntimeTcpSocket::from_fake_tcp(socket));
        }

        #[cfg(not(feature = "faketcp"))]
        if options.purpose == TcpSocketPurpose::FakeTcp {
            anyhow::bail!("FakeTCP socket support is disabled")
        }

        crate::socket::tcp::connect_tcp(options)
            .await
            .map_err(anyhow::Error::from)
    }
}

#[async_trait]
impl ConnectorRuntime for NativeHostRuntime {
    async fn connect_byte_stream(
        &self,
        url: &url::Url,
    ) -> anyhow::Result<ConnectedByteStream<RuntimeTcpSocket>> {
        #[cfg(unix)]
        if url.scheme() == "unix" {
            let stream = tokio::net::UnixStream::connect(url.path()).await?;
            let local_url = stream
                .local_addr()
                .ok()
                .and_then(crate::socket::tcp::url_from_unix_socket_addr);
            return Ok(ConnectedByteStream::new(
                RuntimeTcpSocket::from_unix(stream),
                local_url,
                url.clone(),
                Some(url.clone()),
            ));
        }

        anyhow::bail!("unsupported runtime byte stream: {url}")
    }

    async fn local_addr_for_remote(
        &self,
        remote_addr: SocketAddr,
        context: SocketContext,
    ) -> anyhow::Result<SocketAddr> {
        let bind_addr = match remote_addr {
            SocketAddr::V4(_) => {
                SocketAddr::V4(SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 0))
            }
            SocketAddr::V6(_) => {
                SocketAddr::V6(SocketAddrV6::new(std::net::Ipv6Addr::UNSPECIFIED, 0, 0, 0))
            }
        };
        let options = UdpBindOptions::default()
            .with_context(context)
            .with_local_addr(Some(bind_addr));
        let socket = crate::socket::udp::create_udp_socket(&options).await?;
        socket.connect(remote_addr).await?;
        Ok(socket.local_addr()?)
    }

    async fn preferred_ipv6_source(
        &self,
        ip: std::net::Ipv6Addr,
        context: SocketContext,
    ) -> Option<PreferredIpv6Source> {
        collect_interfaces(NetNS::from_socket_context(&context), false)
            .await
            .into_iter()
            .find(|interface| {
                interface
                    .addr
                    .iter()
                    .any(|local| matches!(local.ip(), IpAddr::V6(local_ip) if local_ip == ip))
            })
            .map(|interface| PreferredIpv6Source {
                ip,
                ifindex: interface.index,
            })
    }

    async fn collect_ip_addrs(&self, context: &SocketContext) -> GetIpListResponse {
        collect_local_ip_addrs(NetNS::from_socket_context(context)).await
    }
}

impl NativeHostRuntime {
    pub(crate) fn is_local_ip(&self, ip: &IpAddr, context: &SocketContext) -> bool {
        NetNS::from_socket_context(context)
            .run(|| std::net::UdpSocket::bind(format!("{ip}:0")).is_ok())
    }
}

#[async_trait]
impl VirtualTcpListenerFactory for NativeHostRuntime {
    type Listener = RuntimeTcpListener;

    async fn bind_tcp(&self, options: TcpListenOptions) -> anyhow::Result<Arc<Self::Listener>> {
        Ok(Arc::new(
            crate::socket::tcp::bind_tcp_listener(options).await?,
        ))
    }
}

#[async_trait]
impl VirtualUdpSocketFactory for NativeHostRuntime {
    type Socket = RuntimeUdpSocket;

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        let socket = self.udp_sockets.bind_udp(options).await?;
        #[cfg(target_os = "windows")]
        crate::arch::windows::disable_connection_reset(socket.socket().as_ref())?;
        Ok(socket)
    }
}

#[async_trait]
impl DnsResolver for NativeHostRuntime {
    async fn resolve(&self, query: DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
        self.dns.resolve(query).await
    }
}

#[async_trait]
impl DnsRecordResolver for NativeHostRuntime {
    async fn resolve_txt(&self, query: DnsQuery) -> anyhow::Result<String> {
        self.dns.resolve_txt(query).await
    }

    async fn resolve_srv(&self, query: DnsQuery) -> anyhow::Result<Vec<DnsSrvRecord>> {
        self.dns.resolve_srv(query).await
    }
}

#[cfg(feature = "mpquic")]
mod mp_platform {
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
    };

    use async_trait::async_trait;
    use easytier_core::{
        egress::{
            egress_inventory::{EgressInventory, EgressStableId, InterfaceAddress},
            platform::{
                EnumeratedInterface, HostMpPlatform, InterfaceCounters, InterfaceLinkState,
                NativeRouteLookup, UpgradedFakeTcpCarrier,
            },
        },
        tunnel::TunnelError,
    };

    pub(super) struct NativeHostMpPlatform;

    #[async_trait]
    impl HostMpPlatform for NativeHostMpPlatform {
        fn get_interface_name_by_ip(&self, ip: &IpAddr) -> Option<String> {
            crate::tunnel::common::get_interface_name_by_ip(ip)
        }

        fn get_interface_ipv4_by_name(&self, name: &str) -> Option<Ipv4Addr> {
            crate::tunnel::common::get_interface_ipv4_by_name(name)
        }

        fn enumerate_interfaces(&self) -> Vec<EnumeratedInterface> {
            crate::common::network::enumerate_interfaces()
                .into_iter()
                .map(|iface| {
                    let addresses = iface
                        .addr
                        .iter()
                        .map(|a| match a {
                            network_interface::Addr::V4(v4) => {
                                let prefix_len = v4
                                    .netmask
                                    .map(|m| u32::from(m).count_ones() as u8)
                                    .unwrap_or(32);
                                InterfaceAddress {
                                    ip: IpAddr::V4(v4.ip),
                                    prefix_len,
                                }
                            }
                            network_interface::Addr::V6(v6) => {
                                let prefix_len = v6
                                    .netmask
                                    .map(|m| u128::from(m).count_ones() as u8)
                                    .unwrap_or(128);
                                InterfaceAddress {
                                    ip: IpAddr::V6(v6.ip),
                                    prefix_len,
                                }
                            }
                        })
                        .collect();
                    #[cfg(unix)]
                    let link = {
                        let st = crate::common::ifcfg::interface_link_state_by_name(&iface.name);
                        InterfaceLinkState {
                            up: st.up,
                            running: st.running,
                            loopback: st.loopback,
                            mtu: st.mtu,
                        }
                    };
                    #[cfg(target_os = "windows")]
                    let link = {
                        let st = crate::common::ifcfg::interface_link_state_by_index(iface.index);
                        InterfaceLinkState {
                            up: st.up,
                            running: st.running,
                            loopback: st.loopback,
                            mtu: st.mtu,
                        }
                    };
                    #[cfg(not(any(unix, target_os = "windows")))]
                    let link = InterfaceLinkState {
                        up: true,
                        running: true,
                        loopback: iface.internal,
                        mtu: crate::common::ifcfg::interface_mtu(&iface.name),
                    };
                    EnumeratedInterface {
                        index: iface.index,
                        name: iface.name,
                        addresses,
                        mac_addr: iface.mac_addr,
                        link,
                    }
                })
                .collect()
        }

        fn interface_link_state(&self, name: &str) -> Option<InterfaceLinkState> {
            #[cfg(unix)]
            {
                let st = crate::common::ifcfg::interface_link_state_by_name(name);
                Some(InterfaceLinkState {
                    up: st.up,
                    running: st.running,
                    loopback: st.loopback,
                    mtu: st.mtu,
                })
            }
            #[cfg(not(unix))]
            {
                let _ = name;
                None
            }
        }

        fn interface_mtu(&self, name: &str) -> Option<u32> {
            crate::common::ifcfg::interface_mtu(name)
        }

        fn interface_counters(&self, stable_id: &EgressStableId) -> Option<InterfaceCounters> {
            crate::common::ifcfg::interface_counters(stable_id).map(|c| InterfaceCounters {
                tx_bytes: c.tx_bytes,
                rx_bytes: c.rx_bytes,
            })
        }

        fn native_route_to(
            &self,
            target: IpAddr,
            output_ifindex: Option<u32>,
            _output_luid: Option<u64>,
        ) -> anyhow::Result<NativeRouteLookup> {
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            {
                let res = crate::common::ifcfg::native_route_to(target, output_ifindex)?;
                Ok(NativeRouteLookup {
                    ifindex: Some(res.output_ifindex),
                    luid: None,
                    source_ip: res.source,
                    next_hop: res.gateway,
                    route_metric: res.metric,
                    table_id: res.table,
                })
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                let _ = (target, output_ifindex);
                anyhow::bail!("native route lookup unsupported on this platform")
            }
        }

        #[cfg(target_os = "windows")]
        fn windows_stable_interface_identity(&self, ifindex: u32) -> Result<(u64, String), String> {
            crate::common::ifcfg::windows_stable_interface_identity(ifindex)
        }

        fn setup_udp_socket2(
            &self,
            socket: &socket2::Socket,
            bind_addr: &SocketAddr,
            bind_dev: Option<&str>,
            socket_mark: Option<u32>,
        ) -> std::io::Result<()> {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if let Some(mark) = socket_mark {
                socket.set_mark(mark)?;
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let _ = socket_mark;
            crate::tunnel::common::setup_socket2_ext(
                socket,
                bind_addr,
                bind_dev.map(ToOwned::to_owned),
                false,
                false,
                false,
            )
            .map_err(|e| std::io::Error::other(e.to_string()))
        }

        fn register_egress_inventory(
            &self,
            inventory: &Arc<EgressInventory>,
            net_ns: Option<&str>,
        ) {
            let netns_id = {
                #[cfg(target_os = "linux")]
                {
                    let ns = crate::common::netns::NetNS::new(net_ns.map(ToOwned::to_owned));
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        ns.run(|| {
                            use std::os::unix::fs::MetadataExt;
                            std::fs::metadata("/proc/thread-self/ns/net")
                                .ok()
                                .map(|meta| meta.ino())
                        })
                    }))
                    .ok()
                    .flatten()
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = net_ns;
                    None
                }
            };
            crate::common::network::register_egress_inventory(inventory, netns_id);
        }

        fn supports_faketcp_upgrade(&self) -> bool {
            cfg!(feature = "faketcp")
        }

        async fn upgrade_tcp_stream_to_faketcp(
            &self,
            stream: tokio::net::TcpStream,
        ) -> Result<UpgradedFakeTcpCarrier, TunnelError> {
            #[cfg(feature = "faketcp")]
            {
                let path = crate::socket::fake_tcp::mp_datagram_path_from_tcp_stream(stream)
                    .await
                    .map_err(|e| e.error)?;
                let remote_addr = path.remote_addr();
                let egress_device = path.egress_device().to_owned();
                let commit_path = path.clone();
                let close_path = path.clone();
                Ok(UpgradedFakeTcpCarrier {
                    path,
                    remote_addr,
                    egress_device,
                    commit: Box::new(move || commit_path.commit()),
                    close: Box::new(move || close_path.close()),
                })
            }
            #[cfg(not(feature = "faketcp"))]
            {
                let _ = stream;
                Err(TunnelError::InternalError(
                    "binary was built without faketcp feature".into(),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_host_runtime_is_process_wide() {
        assert!(Arc::ptr_eq(&native_host_runtime(), &native_host_runtime()));
    }

    #[test]
    fn native_local_ip_probe_uses_process_runtime() {
        assert!(native_host_runtime().is_local_ip(
            &IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            &SocketContext::default(),
        ));
    }

    #[tokio::test]
    async fn native_route_probe_uses_remote_address_family() {
        let local_addr = native_host_runtime()
            .local_addr_for_remote(
                SocketAddr::from(([127, 0, 0, 1], 9)),
                SocketContext::default(),
            )
            .await
            .unwrap();

        assert!(local_addr.is_ipv4());
    }
}
