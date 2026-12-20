//! Native host platform seam for MP/SQM/egress operations that depend on
//! platform-specific OS APIs owned by the `easytier` crate (`ifcfg`, `network`,
//! `socket/fake_tcp`, `netns`).
//!
//! `easytier` registers its native implementation once via
//! [`register_host_mp_platform`]. Unit tests inside `easytier-core` fall back
//! to a lightweight default implementation.

use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, OnceLock},
};

use async_trait::async_trait;

use crate::{
    egress::egress_inventory::EgressStableId,
    tunnel::{TunnelError, mpquic::MpDatagramPath},
};

/// Cumulative interface byte counters (from netlink `IFLA_STATS64` or IPHelper).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceCounters {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

impl InterfaceCounters {
    pub fn delta(previous: u64, now: u64) -> u64 {
        if now >= previous {
            now - previous
        } else if previous <= u64::from(u32::MAX) {
            (u64::from(u32::MAX) - previous) + now + 1
        } else {
            0
        }
    }
}

/// Result of a kernel route lookup for egress inventory resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeRouteLookup {
    pub ifindex: Option<u32>,
    pub luid: Option<u64>,
    pub source_ip: Option<IpAddr>,
    pub next_hop: Option<IpAddr>,
    pub route_metric: Option<u32>,
    pub table_id: Option<u32>,
}

/// Platform link state for one interface during egress inventory enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceLinkState {
    pub up: bool,
    pub running: bool,
    pub loopback: bool,
    pub mtu: Option<u32>,
}

/// Platform-neutral snapshot of one enumerated network interface.
#[derive(Debug, Clone)]
pub struct EnumeratedInterface {
    pub index: u32,
    pub name: String,
    pub addresses: Vec<crate::egress::egress_inventory::InterfaceAddress>,
    pub mac_addr: Option<String>,
    pub link: InterfaceLinkState,
}

pub const ROOT_NETNS_NAME: &str = "_root_ns";

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MpNetNs {
    name: Option<String>,
}

pub struct MpNetNsGuard {
    #[cfg(target_os = "linux")]
    old_ns: Option<std::fs::File>,
    // OS-thread `setns` state MUST never migrate across Tokio worker threads:
    // keep the guard `!Send` so the compiler statically rejects holding it
    // across `.await`.
    _not_send: std::marker::PhantomData<*const ()>,
}

#[cfg(target_os = "linux")]
impl Drop for MpNetNsGuard {
    fn drop(&mut self) {
        if let Some(old) = self.old_ns.as_ref() {
            use std::os::fd::AsFd as _;
            let _ = nix::sched::setns(old.as_fd(), nix::sched::CloneFlags::CLONE_NEWNET);
        }
    }
}

impl MpNetNs {
    pub fn new(name: Option<String>) -> Self {
        Self { name }
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn from_namespace(ns: Option<&crate::socket::NetNamespace>) -> Self {
        Self::new(ns.map(|n| n.token().to_owned()))
    }

    pub fn guard(&self) -> MpNetNsGuard {
        #[cfg(target_os = "linux")]
        {
            if let Some(name) = self.name.as_deref() {
                use std::os::fd::AsFd as _;
                let old_ns = std::fs::File::open("/proc/thread-self/ns/net").ok();
                let path = if name == ROOT_NETNS_NAME {
                    "/proc/1/ns/net".to_owned()
                } else {
                    format!("/var/run/netns/{name}")
                };
                let ns_file = std::fs::File::open(&path)
                    .unwrap_or_else(|e| panic!("failed to open netns {path}: {e}"));
                nix::sched::setns(ns_file.as_fd(), nix::sched::CloneFlags::CLONE_NEWNET)
                    .unwrap_or_else(|e| panic!("failed to enter netns {path}: {e}"));
                return MpNetNsGuard {
                    old_ns,
                    _not_send: std::marker::PhantomData,
                };
            }
            MpNetNsGuard {
                old_ns: None,
                _not_send: std::marker::PhantomData,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            MpNetNsGuard {
                _not_send: std::marker::PhantomData,
            }
        }
    }
}

pub fn build_url_from_socket_addr(addr: &str, scheme: &str) -> url::Url {
    if let Ok(sock_addr) = addr.parse::<SocketAddr>() {
        let mut url = url::Url::parse(&format!("{scheme}://0.0.0.0")).unwrap();
        url.set_ip_host(sock_addr.ip()).unwrap();
        url.set_port(Some(sock_addr.port())).unwrap();
        url
    } else {
        url::Url::parse(&format!("{scheme}://{addr}")).unwrap()
    }
}

/// Upgraded FakeTCP carrier produced from an established hole-punched `TcpStream`.
pub struct UpgradedFakeTcpCarrier {
    pub path: Arc<dyn MpDatagramPath>,
    pub remote_addr: SocketAddr,
    pub egress_device: String,
    pub commit: Box<dyn FnOnce() + Send + Sync>,
    pub close: Box<dyn Fn() + Send + Sync>,
}

#[async_trait]
pub trait HostMpPlatform: Send + Sync + 'static {
    fn get_interface_name_by_ip(&self, ip: &IpAddr) -> Option<String> {
        use network_interface::NetworkInterfaceConfig as _;
        let ifaces = network_interface::NetworkInterface::show().ok()?;
        for iface in ifaces {
            if iface.addr.iter().any(|addr| match addr {
                network_interface::Addr::V4(v4) => IpAddr::V4(v4.ip) == *ip,
                network_interface::Addr::V6(v6) => IpAddr::V6(v6.ip) == *ip,
            }) {
                return Some(iface.name);
            }
        }
        None
    }

    fn get_interface_ipv4_by_name(&self, name: &str) -> Option<std::net::Ipv4Addr> {
        let _ = name;
        None
    }

    fn enumerate_interfaces(&self) -> Vec<EnumeratedInterface> {
        use network_interface::NetworkInterfaceConfig as _;
        let Ok(ifaces) = network_interface::NetworkInterface::show() else {
            return Vec::new();
        };
        ifaces
            .into_iter()
            .map(|iface| {
                let addresses = iface
                    .addr
                    .into_iter()
                    .map(|a| match a {
                        network_interface::Addr::V4(v4) => {
                            let prefix_len = v4
                                .netmask
                                .map(|m| u32::from(m).count_ones() as u8)
                                .unwrap_or(32);
                            crate::egress::egress_inventory::InterfaceAddress {
                                ip: IpAddr::V4(v4.ip),
                                prefix_len,
                            }
                        }
                        network_interface::Addr::V6(v6) => {
                            let prefix_len = v6
                                .netmask
                                .map(|m| u128::from(m).count_ones() as u8)
                                .unwrap_or(128);
                            crate::egress::egress_inventory::InterfaceAddress {
                                ip: IpAddr::V6(v6.ip),
                                prefix_len,
                            }
                        }
                    })
                    .collect();
                EnumeratedInterface {
                    index: iface.index,
                    name: iface.name,
                    addresses,
                    mac_addr: iface.mac_addr,
                    link: InterfaceLinkState {
                        up: true,
                        running: true,
                        loopback: iface.internal,
                        mtu: None,
                    },
                }
            })
            .collect()
    }

    fn windows_stable_interface_identity(&self, ifindex: u32) -> Result<(u64, String), String> {
        Err(format!(
            "windows stable interface identity unavailable for ifindex {ifindex}"
        ))
    }

    fn interface_link_state(&self, name: &str) -> Option<InterfaceLinkState> {
        let _ = name;
        None
    }

    fn interface_mtu(&self, name: &str) -> Option<u32> {
        let _ = name;
        None
    }

    fn interface_counters(&self, stable_id: &EgressStableId) -> Option<InterfaceCounters> {
        let _ = stable_id;
        None
    }

    fn native_route_to(
        &self,
        target: IpAddr,
        output_ifindex: Option<u32>,
        output_luid: Option<u64>,
    ) -> anyhow::Result<NativeRouteLookup> {
        let _ = (output_ifindex, output_luid);
        #[cfg(all(test, target_os = "linux"))]
        {
            let mut cmd = std::process::Command::new("ip");
            cmd.args(["-o", "route", "get", &target.to_string()]);
            let out = cmd.output()?;
            if !out.status.success() {
                anyhow::bail!("ip route get {target} failed");
            }
            let text = String::from_utf8_lossy(&out.stdout);
            let tokens: Vec<&str> = text.split_whitespace().collect();
            let mut dev = None;
            let mut source_ip = None;
            let mut next_hop = None;
            let mut table_id = None;
            let mut i = 0;
            while i + 1 < tokens.len() {
                match tokens[i] {
                    "dev" => {
                        dev = Some(tokens[i + 1]);
                        i += 2;
                    }
                    "src" => {
                        source_ip = tokens[i + 1].parse().ok();
                        i += 2;
                    }
                    "via" => {
                        next_hop = tokens[i + 1].parse().ok();
                        i += 2;
                    }
                    "table" => {
                        table_id = tokens[i + 1].parse().ok();
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let ifindex = dev
                .and_then(|name| nix::net::if_::if_nametoindex(name).ok());
            return Ok(NativeRouteLookup {
                ifindex,
                luid: None,
                source_ip,
                next_hop,
                route_metric: None,
                table_id,
            });
        }
        #[cfg(not(all(test, target_os = "linux")))]
        {
            let _ = target;
            anyhow::bail!("native route lookup not registered on HostMpPlatform")
        }
    }

    fn setup_udp_socket2(
        &self,
        socket: &socket2::Socket,
        bind_addr: &SocketAddr,
        bind_dev: Option<&str>,
        socket_mark: Option<u32>,
    ) -> std::io::Result<()> {
        socket.set_nonblocking(true)?;
        if bind_addr.is_ipv6() {
            let _ = socket.set_only_v6(true);
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(dev) = bind_dev {
                socket.bind_device(Some(dev.as_bytes()))?;
            }
            if let Some(mark) = socket_mark {
                socket.set_mark(mark)?;
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (bind_dev, socket_mark);
        socket.bind(&socket2::SockAddr::from(*bind_addr))
    }

    fn run_in_netns(&self, net_ns: Option<&str>, f: Box<dyn FnOnce() + Send>) {
        let _ = net_ns;
        f();
    }

    fn register_egress_inventory(
        &self,
        inventory: &Arc<crate::egress::egress_inventory::EgressInventory>,
        net_ns: Option<&str>,
    ) {
        let _ = (inventory, net_ns);
    }

    /// Upgrade an established hole-punched OS `TcpStream` into a FakeTCP
    /// `MpDatagramPath` carrier (implemented by `easytier::socket::fake_tcp`).
    fn supports_faketcp_upgrade(&self) -> bool {
        cfg!(test)
    }

    async fn upgrade_tcp_stream_to_faketcp(
        &self,
        stream: tokio::net::TcpStream,
    ) -> Result<UpgradedFakeTcpCarrier, TunnelError> {
        let _ = stream;
        Err(TunnelError::InternalError(
            "FakeTCP carrier upgrader is not registered".into(),
        ))
    }
}

struct DefaultHostMpPlatform;
impl HostMpPlatform for DefaultHostMpPlatform {}

static HOST_MP_PLATFORM: OnceLock<Arc<dyn HostMpPlatform>> = OnceLock::new();

pub fn register_host_mp_platform(platform: Arc<dyn HostMpPlatform>) {
    let _ = HOST_MP_PLATFORM.set(platform);
}

pub fn host_mp_platform() -> Arc<dyn HostMpPlatform> {
    HOST_MP_PLATFORM
        .get()
        .cloned()
        .unwrap_or_else(|| Arc::new(DefaultHostMpPlatform))
}

#[cfg(windows)]
pub(crate) fn set_udp_dont_fragment<S: std::os::windows::io::AsRawSocket>(socket: &S) {
    use windows::Win32::Networking::WinSock::{
        IP_DONTFRAGMENT, IPPROTO_IP, IPPROTO_IPV6, IPV6_DONTFRAG, SOCKET, setsockopt,
    };
    let handle = SOCKET(socket.as_raw_socket() as usize);
    let enable: i32 = 1;
    let bytes = enable.to_ne_bytes();
    unsafe {
        let _ = setsockopt(handle, IPPROTO_IP.0, IP_DONTFRAGMENT, Some(&bytes));
        let _ = setsockopt(handle, IPPROTO_IPV6.0, IPV6_DONTFRAG, Some(&bytes));
    }
}

#[cfg(windows)]
pub(crate) fn raise_timer_resolution() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| unsafe {
        let _ = windows::Win32::Media::timeBeginPeriod(1);
    });
}
