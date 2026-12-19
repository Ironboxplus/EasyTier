use bytes::Bytes;
use bytes::BytesMut;
use nix::libc;
use smoltcp::wire::{
    IPV4_HEADER_LEN, IPV6_HEADER_LEN, IpAddress, IpProtocol, Ipv4Packet, Ipv6Packet,
    TCP_HEADER_LEN, TcpPacket, TcpSeqNumber,
};
use std::ffi::CString;
use std::io;
use std::mem;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

use crate::socket::fake_tcp::stack;

const ETH_HDR_LEN: usize = 14;
const ETH_TYPE_OFFSET: u32 = 12;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const IPPROTO_TCP_U32: u32 = 6;

const BPF_LD: u16 = 0x00;
const BPF_LDX: u16 = 0x01;
const BPF_ALU: u16 = 0x04;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;

const BPF_W: u16 = 0x00;
const BPF_H: u16 = 0x08;
const BPF_B: u16 = 0x10;

const BPF_ABS: u16 = 0x20;
const BPF_IND: u16 = 0x40;
const BPF_MSH: u16 = 0xa0;

const BPF_AND: u16 = 0x50;

const BPF_JA: u16 = 0x00;
const BPF_JEQ: u16 = 0x10;
const BPF_JSET: u16 = 0x40;

const BPF_K: u16 = 0x00;

const SOL_PACKET: i32 = 263;
const PACKET_STATISTICS: i32 = 6;
const PACKET_VNET_HDR: i32 = 15;
const VNET_HDR_LEN: usize = 10;
const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 0x01;
const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

const ARPHRD_ETHER: u16 = 1;
const ARPHRD_PPP: u16 = 512;
const ARPHRD_RAWIP: u16 = 519;
const ARPHRD_TUNNEL: u16 = 768;
const ARPHRD_TUNNEL6: u16 = 769;
const ARPHRD_LOOPBACK: u16 = 772;
const ARPHRD_NONE: u16 = 0xFFFE;

const DEFAULT_RCVBUF_BYTES: i32 = 32 * 1024 * 1024;
const IPV4_FRAGMENT_OFFSET_MASK: u32 = 0x1fff;
const BPF_ACCEPT_SNAPLEN: u32 = 0x0004_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkLayer {
    /// 14-byte Ethernet header on AF_PACKET SOCK_RAW (`ARPHRD_ETHER`, `ARPHRD_LOOPBACK`).
    Ethernet,
    /// 0-byte L2 header on AF_PACKET SOCK_RAW (`ARPHRD_NONE`, `ARPHRD_RAWIP` cellular `rmnet_data*`, TUN/PPP).
    RawIp,
}

impl LinkLayer {
    const fn header_len(self) -> usize {
        match self {
            Self::Ethernet => ETH_HDR_LEN,
            Self::RawIp => 0,
        }
    }
}

fn link_layer_from_arphrd(arphrd: u16) -> io::Result<LinkLayer> {
    match arphrd {
        ARPHRD_ETHER | ARPHRD_LOOPBACK => Ok(LinkLayer::Ethernet),
        ARPHRD_NONE | ARPHRD_RAWIP | ARPHRD_TUNNEL | ARPHRD_TUNNEL6 | ARPHRD_PPP => {
            Ok(LinkLayer::RawIp)
        }
        other => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported interface link layer arphrd={other}"),
        )),
    }
}

fn detect_link_layer(fd: i32, interface_name: &str) -> io::Result<LinkLayer> {
    let bytes = interface_name.as_bytes();
    if bytes.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name too long",
        ));
    }
    let mut ifr: libc::ifreq = unsafe { mem::zeroed() };
    for (dst, &src) in ifr.ifr_name.iter_mut().zip(bytes.iter()) {
        *dst = src as libc::c_char;
    }
    let ret = unsafe { libc::ioctl(fd, libc::SIOCGIFHWADDR as _, &mut ifr) };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    let arphrd = unsafe { ifr.ifr_ifru.ifru_hwaddr.sa_family };
    link_layer_from_arphrd(arphrd)
}

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jeq(k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt,
        jf,
        k,
    }
}

fn jset(k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: BPF_JMP | BPF_JSET | BPF_K,
        jt,
        jf,
        k,
    }
}

fn ja(k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: BPF_JMP | BPF_JA,
        jt: 0,
        jf: 0,
        k,
    }
}

#[derive(Clone, Copy)]
struct Label(usize);

struct ConditionalJumpPatch {
    idx: usize,
    t: Label,
    f: Label,
}

struct JaPatch {
    idx: usize,
    target: Label,
}

struct BpfBuilder {
    insns: Vec<libc::sock_filter>,
    labels: Vec<Option<usize>>,
    conditional_jump_patches: Vec<ConditionalJumpPatch>,
    ja_patches: Vec<JaPatch>,
}

impl BpfBuilder {
    fn new() -> Self {
        Self {
            insns: Vec::new(),
            labels: Vec::new(),
            conditional_jump_patches: Vec::new(),
            ja_patches: Vec::new(),
        }
    }

    fn new_label(&mut self) -> Label {
        let idx = self.labels.len();
        self.labels.push(None);
        Label(idx)
    }

    fn set_label(&mut self, label: Label) {
        self.labels[label.0] = Some(self.insns.len());
    }

    fn push(&mut self, insn: libc::sock_filter) {
        self.insns.push(insn);
    }

    fn push_jeq(&mut self, k: u32, t: Label, f: Label) {
        let idx = self.insns.len();
        self.insns.push(jeq(k, 0, 0));
        self.conditional_jump_patches
            .push(ConditionalJumpPatch { idx, t, f });
    }

    fn push_jset(&mut self, k: u32, t: Label, f: Label) {
        let idx = self.insns.len();
        self.insns.push(jset(k, 0, 0));
        self.conditional_jump_patches
            .push(ConditionalJumpPatch { idx, t, f });
    }

    fn push_ja(&mut self, target: Label) {
        let idx = self.insns.len();
        self.insns.push(ja(0));
        self.ja_patches.push(JaPatch { idx, target });
    }

    fn finish(mut self) -> io::Result<Vec<libc::sock_filter>> {
        for patch in self.conditional_jump_patches {
            let ConditionalJumpPatch { idx, t, f } = patch;
            let cur = idx + 1;
            let t_pos =
                self.labels.get(t.0).and_then(|v| *v).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "unresolved label")
                })?;
            let f_pos =
                self.labels.get(f.0).and_then(|v| *v).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "unresolved label")
                })?;

            if t_pos < cur || f_pos < cur {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "backward bpf jump",
                ));
            }

            let jt: u8 = (t_pos - cur)
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bpf jump too far"))?;
            let jf: u8 = (f_pos - cur)
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bpf jump too far"))?;

            self.insns[idx].jt = jt;
            self.insns[idx].jf = jf;
        }

        for patch in self.ja_patches {
            let JaPatch { idx, target } = patch;
            let cur = idx + 1;
            let t_pos =
                self.labels.get(target.0).and_then(|v| *v).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "unresolved label")
                })?;
            if t_pos < cur {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "backward bpf jump",
                ));
            }
            self.insns[idx].k = (t_pos - cur) as u32;
        }

        Ok(self.insns)
    }
}

fn build_tcp_filter(
    link_layer: LinkLayer,
    src_addr: Option<SocketAddr>,
    dst_addr: SocketAddr,
) -> io::Result<Vec<libc::sock_filter>> {
    if let Some(src) = src_addr
        && src.is_ipv4() != dst_addr.is_ipv4()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "src/dst addr family mismatch",
        ));
    }

    let l2 = link_layer.header_len() as u32;
    let mut b = BpfBuilder::new();
    let l_accept = b.new_label();
    let l_reject = b.new_label();

    let l_l3_ok = b.new_label();
    match link_layer {
        LinkLayer::Ethernet => {
            let expected_ethertype = if dst_addr.is_ipv4() {
                u32::from(ETHERTYPE_IPV4)
            } else {
                u32::from(ETHERTYPE_IPV6)
            };
            b.push(stmt(BPF_LD | BPF_H | BPF_ABS, ETH_TYPE_OFFSET));
            b.push_jeq(expected_ethertype, l_l3_ok, l_reject);
        }
        LinkLayer::RawIp => {
            let expected_version = if dst_addr.is_ipv4() { 0x40 } else { 0x60 };
            b.push(stmt(BPF_LD | BPF_B | BPF_ABS, 0));
            b.push(stmt(BPF_ALU | BPF_AND | BPF_K, 0xf0));
            b.push_jeq(expected_version, l_l3_ok, l_reject);
        }
    }
    b.set_label(l_l3_ok);

    if dst_addr.is_ipv4() {
        let l_v4_proto_ok = b.new_label();
        b.push(stmt(BPF_LD | BPF_B | BPF_ABS, l2 + 9));
        b.push_jeq(IPPROTO_TCP_U32, l_v4_proto_ok, l_reject);

        b.set_label(l_v4_proto_ok);
        let l_v4_fragment_ok = b.new_label();
        b.push(stmt(BPF_LD | BPF_H | BPF_ABS, l2 + 6));
        b.push_jset(IPV4_FRAGMENT_OFFSET_MASK, l_reject, l_v4_fragment_ok);

        b.set_label(l_v4_fragment_ok);
        let dst_ip = match dst_addr.ip() {
            IpAddr::V4(ip) => u32::from(ip),
            _ => unreachable!(),
        };
        let l_v4_dstip_ok = b.new_label();
        b.push(stmt(BPF_LD | BPF_W | BPF_ABS, l2 + 16));
        b.push_jeq(dst_ip, l_v4_dstip_ok, l_reject);

        b.set_label(l_v4_dstip_ok);
        if let Some(src) = src_addr {
            let src_ip = match src.ip() {
                IpAddr::V4(ip) => u32::from(ip),
                _ => unreachable!(),
            };
            let l_v4_srcip_ok = b.new_label();
            b.push(stmt(BPF_LD | BPF_W | BPF_ABS, l2 + 12));
            b.push_jeq(src_ip, l_v4_srcip_ok, l_reject);
            b.set_label(l_v4_srcip_ok);
        }

        b.push(stmt(BPF_LDX | BPF_B | BPF_MSH, l2));

        let l_v4_dstport_ok = b.new_label();
        b.push(stmt(BPF_LD | BPF_H | BPF_IND, l2 + 2));
        b.push_jeq(dst_addr.port() as u32, l_v4_dstport_ok, l_reject);

        b.set_label(l_v4_dstport_ok);
        if let Some(src) = src_addr {
            b.push(stmt(BPF_LD | BPF_H | BPF_IND, l2));
            b.push_jeq(src.port() as u32, l_accept, l_reject);
        } else {
            b.push_ja(l_accept);
        }
    } else {
        let l_v6_proto_ok = b.new_label();
        b.push(stmt(BPF_LD | BPF_B | BPF_ABS, l2 + 6));
        b.push_jeq(IPPROTO_TCP_U32, l_v6_proto_ok, l_reject);

        b.set_label(l_v6_proto_ok);
        let dst_ip = match dst_addr.ip() {
            IpAddr::V6(ip) => ip.octets(),
            _ => unreachable!(),
        };
        for (i, chunk) in dst_ip.as_chunks::<4>().0.iter().enumerate() {
            let off = l2 + 24 + (i as u32 * 4);
            let v = u32::from_be_bytes(*chunk);
            let l_v6_dstip_word_ok = b.new_label();
            b.push(stmt(BPF_LD | BPF_W | BPF_ABS, off));
            b.push_jeq(v, l_v6_dstip_word_ok, l_reject);
            b.set_label(l_v6_dstip_word_ok);
        }

        if let Some(src) = src_addr {
            let src_ip = match src.ip() {
                IpAddr::V6(ip) => ip.octets(),
                _ => unreachable!(),
            };
            for (i, chunk) in src_ip.as_chunks::<4>().0.iter().enumerate() {
                let off = l2 + 8 + (i as u32 * 4);
                let v = u32::from_be_bytes(*chunk);
                let l_v6_srcip_word_ok = b.new_label();
                b.push(stmt(BPF_LD | BPF_W | BPF_ABS, off));
                b.push_jeq(v, l_v6_srcip_word_ok, l_reject);
                b.set_label(l_v6_srcip_word_ok);
            }
        }

        let l_v6_dstport_ok = b.new_label();
        b.push(stmt(BPF_LD | BPF_H | BPF_ABS, l2 + 42));
        b.push_jeq(dst_addr.port() as u32, l_v6_dstport_ok, l_reject);

        b.set_label(l_v6_dstport_ok);
        if let Some(src) = src_addr {
            b.push(stmt(BPF_LD | BPF_H | BPF_ABS, l2 + 40));
            b.push_jeq(src.port() as u32, l_accept, l_reject);
        } else {
            b.push_ja(l_accept);
        }
    }

    b.set_label(l_accept);
    b.push(stmt(BPF_RET | BPF_K, BPF_ACCEPT_SNAPLEN));

    b.set_label(l_reject);
    b.push(stmt(BPF_RET | BPF_K, 0));

    b.finish()
}

fn ether_type_for_ip(packet: &[u8]) -> io::Result<u16> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => Ok(ETHERTYPE_IPV4),
        Some(6) => Ok(ETHERTYPE_IPV6),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "packet has no valid IP header",
        )),
    }
}

fn normalize_rx_packet(packet: &[u8], link_addr: &libc::sockaddr_ll) -> io::Result<Vec<u8>> {
    let ether_type = ether_type_for_ip(packet)?;
    let mut frame = vec![0; ETH_HDR_LEN + packet.len()];
    if link_addr.sll_halen == 6 {
        frame[6..12].copy_from_slice(&link_addr.sll_addr[..6]);
    }
    frame[12..14].copy_from_slice(&ether_type.to_be_bytes());
    frame[ETH_HDR_LEN..].copy_from_slice(packet);
    Ok(frame)
}

fn ip_packet_end_in_eth_frame(frame: &[u8]) -> usize {
    let Some(ip) = frame.get(ETH_HDR_LEN..) else {
        return frame.len();
    };
    match ip.first().map(|b| b >> 4) {
        Some(4) => {
            if let Ok(v4) = Ipv4Packet::new_checked(ip) {
                let total = usize::from(v4.total_len());
                if total >= usize::from(v4.header_len()) {
                    return (ETH_HDR_LEN + total).min(frame.len());
                }
            }
            frame.len()
        }
        Some(6) => {
            if let Ok(v6) = Ipv6Packet::new_checked(ip) {
                let payload = usize::from(v6.payload_len());
                if payload > 0 {
                    return (ETH_HDR_LEN + IPV6_HEADER_LEN + payload).min(frame.len());
                }
            }
            frame.len()
        }
        _ => frame.len(),
    }
}

/// Completes a Linux `CHECKSUM_PARTIAL` (`VIRTIO_NET_HDR_F_NEEDS_CSUM`)
/// transport checksum in place. Linux leaves the uninverted 1's-complement
/// pseudo-header sum at `csum_start + csum_offset`; summing every 16-bit word
/// from `csum_start` through the IP packet end (including that field) and
/// inverting yields the final RFC 793 / RFC 1071 checksum.
fn complete_partial_checksum(
    frame: &mut [u8],
    csum_start: usize,
    csum_offset: usize,
) -> io::Result<()> {
    let csum_at = csum_start
        .checked_add(csum_offset)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "checksum offset overflow"))?;
    let csum_end = csum_at
        .checked_add(2)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "checksum offset overflow"))?;
    let end = ip_packet_end_in_eth_frame(frame);
    if csum_end > end {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "checksum offset out of packet bounds",
        ));
    }
    let slice = &frame[csum_start..end];
    let mut sum: u32 = 0;
    let mut chunks = slice.chunks_exact(2);
    for pair in &mut chunks {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let Some(&odd) = chunks.remainder().first() {
        sum += u32::from(odd) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let checksum = !(sum as u16);
    frame[csum_at..csum_end].copy_from_slice(&checksum.to_be_bytes());
    Ok(())
}

// Segment reconstruction adapted from WireGuard/wireguard-go,
// tun/offload_linux.go:gsoSplit (MIT, Copyright (C) 2017-2025 WireGuard LLC).
// Works identically for both 14B Ethernet (`LinkLayer::Ethernet`) and 0B pure
// IP interfaces (`LinkLayer::RawIp`, e.g., TUN / cellular `rmnet_data*`).
fn decode_vnet_packet(
    link_layer: LinkLayer,
    data: &[u8],
    link_addr: &libc::sockaddr_ll,
    mut emit: impl FnMut(Vec<u8>),
) -> io::Result<()> {
    let header = data
        .get(..VNET_HDR_LEN)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short packet offload header"))?;
    let raw_frame = &data[VNET_HDR_LEN..];
    let flags = header[0];
    let gso_type = header[1] & !VIRTIO_NET_HDR_GSO_ECN;
    let gso_size = usize::from(u16::from_ne_bytes([header[4], header[5]]));
    let csum_start = usize::from(u16::from_ne_bytes([header[6], header[7]]));
    let csum_offset = usize::from(u16::from_ne_bytes([header[8], header[9]]));

    let (mut frame, csum_start_eth) = match link_layer {
        LinkLayer::Ethernet => {
            if raw_frame.len() < ETH_HDR_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short ethernet frame",
                ));
            }
            (raw_frame.to_vec(), csum_start)
        }
        LinkLayer::RawIp => {
            let normalized = normalize_rx_packet(raw_frame, link_addr)?;
            (normalized, csum_start.saturating_add(ETH_HDR_LEN))
        }
    };

    if gso_type == VIRTIO_NET_HDR_GSO_NONE {
        if flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
            complete_partial_checksum(&mut frame, csum_start_eth, csum_offset)?;
        }
        emit(frame);
        return Ok(());
    }

    if !matches!(gso_type, VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_TCPV6) || gso_size == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TCP offload metadata",
        ));
    }

    let ip_slice = &frame[ETH_HDR_LEN..];
    let (ip_hdr_len, packet_len, src_ip, dst_ip, v4_ident) = match gso_type {
        VIRTIO_NET_HDR_GSO_TCPV4 => {
            let v4 = Ipv4Packet::new_checked(ip_slice).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid offloaded IPv4 packet")
            })?;
            let hdr_len = usize::from(v4.header_len());
            if hdr_len < IPV4_HEADER_LEN || v4.next_header() != IpProtocol::Tcp {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid offloaded IPv4 TCP header",
                ));
            }
            let total = usize::from(v4.total_len());
            let pkt_len = if total == 0 {
                frame.len()
            } else {
                ETH_HDR_LEN + total
            };
            (
                hdr_len,
                pkt_len,
                IpAddress::Ipv4(v4.src_addr()),
                IpAddress::Ipv4(v4.dst_addr()),
                Some(v4.ident()),
            )
        }
        VIRTIO_NET_HDR_GSO_TCPV6 => {
            let v6 = Ipv6Packet::new_checked(ip_slice).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid offloaded IPv6 packet")
            })?;
            if v6.next_header() != IpProtocol::Tcp {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid offloaded IPv6 TCP header",
                ));
            }
            let payload_len = usize::from(v6.payload_len());
            let pkt_len = if payload_len == 0 {
                frame.len()
            } else {
                ETH_HDR_LEN + IPV6_HEADER_LEN + payload_len
            };
            (
                IPV6_HEADER_LEN,
                pkt_len,
                IpAddress::Ipv6(v6.src_addr()),
                IpAddress::Ipv6(v6.dst_addr()),
                None,
            )
        }
        _ => unreachable!(),
    };

    let tcp_at = ETH_HDR_LEN + ip_hdr_len;
    if packet_len > frame.len() || tcp_at + TCP_HEADER_LEN > packet_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid offloaded TCP boundaries",
        ));
    }
    let tcp = TcpPacket::new_checked(&frame[tcp_at..packet_len]).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "invalid offloaded TCP segment")
    })?;
    let tcp_hdr_len = usize::from(tcp.header_len());
    let payload_at = tcp_at + tcp_hdr_len;
    if tcp_hdr_len < TCP_HEADER_LEN || payload_at >= packet_len || tcp.syn() || tcp.rst() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid offloaded TCP boundaries",
        ));
    }
    let base_seq = tcp.seq_number().0 as u32;
    let payload = &frame[payload_at..packet_len];
    for (index, chunk) in payload.chunks(gso_size).enumerate() {
        let mut packet = Vec::with_capacity(payload_at + chunk.len());
        packet.extend_from_slice(&frame[..payload_at]);
        packet.extend_from_slice(chunk);

        let mut seg_tcp = TcpPacket::new_unchecked(&mut packet[tcp_at..]);
        seg_tcp.set_seq_number(TcpSeqNumber(
            base_seq.wrapping_add((index * gso_size) as u32) as i32,
        ));
        if (index + 1) * gso_size < payload.len() {
            seg_tcp.set_fin(false);
            seg_tcp.set_psh(false);
        }
        if index != 0 {
            seg_tcp.set_cwr(false);
        }
        seg_tcp.fill_checksum(&src_ip, &dst_ip);

        if let Some(base_ident) = v4_ident {
            let ip_len = (packet.len() - ETH_HDR_LEN) as u16;
            let mut seg_ip = Ipv4Packet::new_unchecked(&mut packet[ETH_HDR_LEN..]);
            seg_ip.set_total_len(ip_len);
            seg_ip.set_ident(base_ident.wrapping_add(index as u16));
            seg_ip.fill_checksum();
        } else {
            let ip_payload_len = (packet.len() - ETH_HDR_LEN - IPV6_HEADER_LEN) as u16;
            let mut seg_ip = Ipv6Packet::new_unchecked(&mut packet[ETH_HDR_LEN..]);
            seg_ip.set_payload_len(ip_payload_len);
        }
        emit(packet);
    }
    Ok(())
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PacketSocketStats {
    tp_packets: u32,
    tp_drops: u32,
}

fn set_socket_rcvbuf(fd: i32, desired_bytes: i32) -> io::Result<i32> {
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &desired_bytes as *const _ as *const libc::c_void,
            mem::size_of_val(&desired_bytes) as u32,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut actual: i32 = 0;
    let mut len = mem::size_of_val(&actual) as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &mut actual as *mut _ as *mut libc::c_void,
            &mut len as *mut _,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(actual)
}

fn read_packet_socket_stats(fd: i32) -> io::Result<PacketSocketStats> {
    let mut stats = PacketSocketStats::default();
    let mut len = mem::size_of_val(&stats) as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            fd,
            SOL_PACKET,
            PACKET_STATISTICS,
            &mut stats as *mut _ as *mut libc::c_void,
            &mut len as *mut _,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(stats)
}

pub struct LinuxBpfTun {
    fd: Arc<OwnedFd>,
    ifindex: i32,
    link_layer: LinkLayer,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
    recv_queue: Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
}

impl LinuxBpfTun {
    pub fn new(
        interface_name: &str,
        src_addr: Option<SocketAddr>,
        dst_addr: SocketAddr,
    ) -> io::Result<Self> {
        let c_ifname = CString::new(interface_name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"))?;
        let ifindex = unsafe { libc::if_nametoindex(c_ifname.as_ptr()) as i32 };
        if ifindex <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "interface not found",
            ));
        }

        let protocol = match dst_addr {
            SocketAddr::V4(_) => ETHERTYPE_IPV4,
            SocketAddr::V6(_) => ETHERTYPE_IPV6,
        };
        // Keep SOCK_RAW so PACKET_VNET_HDR is accepted by the kernel (af_packet.c
        // rejects PACKET_VNET_HDR on SOCK_DGRAM with -EINVAL), and parameterize
        // L2 offsets by detected interface link layer (14B Ethernet vs 0B RawIp).
        // Protocol stays 0 until the BPF filter is attached so no unmatched
        // packets enter the socket queue during setup.
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = Arc::new(unsafe { OwnedFd::from_raw_fd(fd) });

        let link_layer = detect_link_layer(fd.as_ref().as_raw_fd(), interface_name)?;

        let vnet_enabled: i32 = 1;
        let vnet_ret = unsafe {
            libc::setsockopt(
                fd.as_ref().as_raw_fd(),
                SOL_PACKET,
                PACKET_VNET_HDR,
                &vnet_enabled as *const _ as *const libc::c_void,
                mem::size_of_val(&vnet_enabled) as u32,
            )
        };
        if vnet_ret != 0 {
            return Err(io::Error::last_os_error());
        }

        let actual_rcvbuf = set_socket_rcvbuf(fd.as_ref().as_raw_fd(), DEFAULT_RCVBUF_BYTES)?;

        let filter = build_tcp_filter(link_layer, src_addr, dst_addr)?;
        let mut prog = libc::sock_fprog {
            len: filter
                .len()
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bpf program too long"))?,
            filter: filter.as_ptr() as *mut libc::sock_filter,
        };
        let opt_ret = unsafe {
            libc::setsockopt(
                fd.as_ref().as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                &mut prog as *mut _ as *mut libc::c_void,
                mem::size_of::<libc::sock_fprog>() as u32,
            )
        };
        if opt_ret != 0 {
            return Err(io::Error::last_os_error());
        }

        let mut addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = protocol.to_be();
        addr.sll_ifindex = ifindex;

        let bind_ret = unsafe {
            libc::bind(
                fd.as_ref().as_raw_fd(),
                &addr as *const _ as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_ll>() as u32,
            )
        };
        if bind_ret != 0 {
            return Err(io::Error::last_os_error());
        }

        let timeout = libc::timeval {
            tv_sec: 0,
            tv_usec: 200_000,
        };
        let _ = unsafe {
            libc::setsockopt(
                fd.as_ref().as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &timeout as *const _ as *const libc::c_void,
                mem::size_of::<libc::timeval>() as u32,
            )
        };

        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = tokio::sync::mpsc::channel(1024);
        let stop_clone = stop.clone();
        let read_fd = fd.as_ref().as_raw_fd();
        let fd_guard = fd.clone();
        let interface_name_for_worker = interface_name.to_string();

        let worker = std::thread::spawn(move || {
            // Keep the packet socket alive until the detached worker actually exits.
            let _fd_guard = fd_guard;
            let mut buf = vec![0u8; VNET_HDR_LEN + 65536 + ETH_HDR_LEN];
            let mut stats_enabled = true;
            let mut total_packets: u64 = 0;
            let mut total_drops: u64 = 0;
            let mut total_bytes: u64 = 0;
            let mut dropped_by_queue_full: u64 = 0;
            let mut last_stats_log = Instant::now();
            while !stop_clone.load(AtomicOrdering::Relaxed) {
                let mut link_addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
                let mut link_addr_len = mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                let n = unsafe {
                    libc::recvfrom(
                        read_fd,
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                        0,
                        &mut link_addr as *mut _ as *mut libc::sockaddr,
                        &mut link_addr_len,
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if matches!(
                        err.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) {
                        continue;
                    }
                    break;
                }
                if n == 0 {
                    continue;
                }
                total_bytes = total_bytes.wrapping_add(n as u64);
                let mut closed = false;
                if let Err(error) =
                    decode_vnet_packet(link_layer, &buf[..n as usize], &link_addr, |data| {
                        if closed {
                            return;
                        }
                        match tx.try_send(data) {
                            Ok(()) => {}
                            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                dropped_by_queue_full = dropped_by_queue_full.wrapping_add(1);
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                closed = true;
                            }
                        }
                    })
                {
                    tracing::warn!(?error, "invalid packet offload metadata, packet dropped");
                }
                if closed {
                    break;
                }

                if last_stats_log.elapsed() >= Duration::from_secs(1) {
                    if stats_enabled {
                        match read_packet_socket_stats(read_fd) {
                            Ok(delta) => {
                                total_packets = total_packets.wrapping_add(delta.tp_packets as u64);
                                total_drops = total_drops.wrapping_add(delta.tp_drops as u64);

                                let denom =
                                    (delta.tp_packets as u64).saturating_add(delta.tp_drops as u64);
                                let drop_rate = if denom == 0 {
                                    0.0
                                } else {
                                    (delta.tp_drops as f64) / (denom as f64)
                                };

                                tracing::debug!(
                                    "{}: delta_packets = {}, delta_drops = {}, delta_drop_rate = {}, total_packets = {}, total_drops = {}, total_bytes = {}, dropped_by_queue_full = {}",
                                    interface_name_for_worker,
                                    delta.tp_packets,
                                    delta.tp_drops,
                                    drop_rate,
                                    total_packets,
                                    total_drops,
                                    total_bytes,
                                    dropped_by_queue_full,
                                );
                            }
                            Err(e) => {
                                stats_enabled = false;
                                tracing::warn!(
                                    ?e,
                                    interface_name_for_worker,
                                    "LinuxBpfTun failed to read PACKET_STATISTICS, stats disabled"
                                );
                            }
                        }
                    } else {
                        tracing::debug!(
                            "{}: total_bytes = {}, dropped_by_queue_full = {}",
                            interface_name_for_worker,
                            total_bytes,
                            dropped_by_queue_full,
                        );
                    }
                    last_stats_log = Instant::now();
                }
            }
        });

        tracing::info!(
            interface_name,
            ifindex,
            ?link_layer,
            desired_rcvbuf = DEFAULT_RCVBUF_BYTES,
            actual_rcvbuf,
            "LinuxBpfTun created with filter {:?}",
            filter
        );

        Ok(Self {
            fd,
            ifindex,
            link_layer,
            stop,
            worker: Some(worker),
            recv_queue: Mutex::new(rx),
        })
    }
}

impl Drop for LinuxBpfTun {
    fn drop(&mut self) {
        self.stop.store(true, AtomicOrdering::Relaxed);
        let _ = unsafe { libc::shutdown(self.fd.as_ref().as_raw_fd(), libc::SHUT_RD) };
        if let Some(worker) = self.worker.take() {
            // Dropping the JoinHandle detaches the worker. The worker holds its own Arc<OwnedFd>
            // clone, so the packet socket stays valid until recv wakes up and the thread exits.
            drop(worker);
        }
    }
}

#[async_trait::async_trait]
impl stack::Tun for LinuxBpfTun {
    async fn recv(&self, packet: &mut BytesMut) -> Result<usize, std::io::Error> {
        let mut rx = self.recv_queue.lock().await;
        match rx.recv().await {
            Some(data) => {
                packet.extend_from_slice(&data);
                Ok(data.len())
            }
            None => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "LinuxBpfTun channel closed",
            )),
        }
    }

    fn try_send(&self, packet: &Bytes) -> Result<(), std::io::Error> {
        if packet.len() < ETH_HDR_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "packet too short",
            ));
        }
        let ip_payload = &packet[ETH_HDR_LEN..];
        let protocol = ether_type_for_ip(ip_payload)?;
        let frame_protocol = u16::from_be_bytes([packet[12], packet[13]]);
        if frame_protocol != protocol {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Ethernet and IP protocol mismatch",
            ));
        }

        let mut addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = protocol.to_be();
        addr.sll_ifindex = self.ifindex;
        let wire_payload: &[u8] = match self.link_layer {
            LinkLayer::Ethernet => {
                addr.sll_halen = 6;
                addr.sll_addr[..6].copy_from_slice(&packet[..6]);
                packet.as_ref()
            }
            LinkLayer::RawIp => ip_payload,
        };

        // PACKET_VNET_HDR also applies to sends. The zero offload header
        // declares the already-checksummed frame as one non-offloaded segment.
        let header = [0u8; VNET_HDR_LEN];
        let mut vectors = [
            libc::iovec {
                iov_base: header.as_ptr() as *mut libc::c_void,
                iov_len: header.len(),
            },
            libc::iovec {
                iov_base: wire_payload.as_ptr() as *mut libc::c_void,
                iov_len: wire_payload.len(),
            },
        ];
        let mut message: libc::msghdr = unsafe { mem::zeroed() };
        message.msg_name = &mut addr as *mut _ as *mut libc::c_void;
        message.msg_namelen = mem::size_of_val(&addr) as u32;
        message.msg_iov = vectors.as_mut_ptr();
        message.msg_iovlen = vectors.len() as _;
        let ret = unsafe { libc::sendmsg(self.fd.as_ref().as_raw_fd(), &message, 0) };
        if ret < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if ret as usize != header.len() + wire_payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial packet socket write",
            ));
        }
        Ok(())
    }

    fn driver_type(&self) -> &'static str {
        "linux_bpf"
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    use crate::socket::fake_tcp::packet::{
        IPPacket, MacAddr, TCP_FLAG_ACK, TCP_FLAG_SYN, build_tcp_packet, parse_ip_packet,
    };
    use crate::socket::fake_tcp::stack::Tun;
    use pnet_datalink as datalink;
    use rand::Rng;
    use serial_test::serial;
    use smoltcp::wire::IpAddress;
    use std::env;
    use std::net::Ipv4Addr;
    use std::process::Command;
    use tokio::time::{Duration, timeout};

    fn is_root() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    fn linux_bpf_integration_enabled(test_name: &str) -> bool {
        if env::var_os("EASYTIER_LINUX_BPF_INTEGRATION").is_none() {
            eprintln!("{test_name}: skipped (EASYTIER_LINUX_BPF_INTEGRATION not set)");
            return false;
        }
        assert!(
            is_root(),
            "{test_name}: EASYTIER_LINUX_BPF_INTEGRATION requires root"
        );
        true
    }

    fn run_ip(args: &[&str]) -> io::Result<()> {
        let output = Command::new("ip").args(args).output()?;
        if output.status.success() {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        )))
    }

    fn test_frame(src_addr: SocketAddr, dst_addr: SocketAddr) -> Bytes {
        build_tcp_packet(
            MacAddr::from_bytes(&[0x02, 0, 0, 0, 0, 1]),
            MacAddr::from_bytes(&[0x02, 0, 0, 0, 0, 2]),
            src_addr,
            dst_addr,
            1,
            0,
            TCP_FLAG_SYN,
            Some(b"test"),
        )
    }

    fn set_ipv4_fragment_offset(packet: &mut [u8], fragment_offset: u16) {
        assert_eq!(packet[0] >> 4, 4);
        let header_len = usize::from(packet[0] & 0x0f) * 4;
        packet[6..8].copy_from_slice(&(fragment_offset & 0x1fff).to_be_bytes());
        packet[10..12].fill(0);

        let mut sum = 0u32;
        for word in packet[..header_len].as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
        }
        while sum > u16::MAX as u32 {
            sum = (sum & u16::MAX as u32) + (sum >> 16);
        }
        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    }

    const TUN_DEV_PATH: &str = "/dev/net/tun";

    struct TestTun {
        name: String,
        fd: OwnedFd,
    }

    impl TestTun {
        fn create() -> io::Result<Self> {
            let name = format!("etlb{}", rand::thread_rng().gen_range(10000..99999));
            let path = CString::new(TUN_DEV_PATH)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid tun path"))?;
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };

            let mut ifr: libc::ifreq = unsafe { mem::zeroed() };
            for (index, byte) in name.bytes().enumerate() {
                ifr.ifr_name[index] = byte as libc::c_char;
            }
            ifr.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;

            let ret = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF, &mut ifr) };
            if ret != 0 {
                return Err(io::Error::last_os_error());
            }
            run_ip(&["link", "set", "dev", &name, "up"])?;
            Ok(Self { name, fd })
        }

        fn write_packet(&self, packet: &[u8]) -> io::Result<()> {
            let ret = unsafe {
                libc::write(
                    self.fd.as_raw_fd(),
                    packet.as_ptr() as *const libc::c_void,
                    packet.len(),
                )
            };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            if ret as usize != packet.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "partial tun packet write",
                ));
            }
            Ok(())
        }

        fn read_matching_packet(&self, expected: &[u8]) -> io::Result<Vec<u8>> {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for matching TUN packet",
                    ));
                }

                let mut pollfd = libc::pollfd {
                    fd: self.fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let timeout_ms = remaining.as_millis().min(i32::MAX as u128) as i32;
                let ready = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
                if ready < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error);
                }
                if ready == 0 {
                    continue;
                }

                let mut packet = vec![0; 65_536];
                let len = unsafe {
                    libc::read(
                        self.fd.as_raw_fd(),
                        packet.as_mut_ptr() as *mut libc::c_void,
                        packet.len(),
                    )
                };
                if len < 0 {
                    return Err(io::Error::last_os_error());
                }
                packet.truncate(len as usize);
                if packet == expected {
                    return Ok(packet);
                }
            }
        }
    }

    impl Drop for TestTun {
        fn drop(&mut self) {
            let _ = run_ip(&["link", "del", "dev", &self.name]);
        }
    }

    struct TestVeth {
        capture_name: String,
        sender_name: String,
        capture_mac: MacAddr,
        sender_mac: MacAddr,
    }

    impl TestVeth {
        fn create() -> io::Result<Self> {
            let suffix = rand::thread_rng().gen_range(10000..99999);
            let capture_name = format!("elbc{suffix}");
            let sender_name = format!("elbs{suffix}");
            // Assign MACs at creation so udev does not replace them after readback.
            run_ip(&[
                "link",
                "add",
                &capture_name,
                "address",
                "02:00:00:00:00:01",
                "type",
                "veth",
                "peer",
                "name",
                &sender_name,
                "address",
                "02:00:00:00:00:02",
            ])?;

            let setup_result = (|| {
                run_ip(&["link", "set", "dev", &capture_name, "up"])?;
                run_ip(&["link", "set", "dev", &sender_name, "up"])?;
                // A single-device GETLINK synchronizes pending linkwatch work,
                // activating the first endpoint's TX queue before any test sends.
                run_ip(&["link", "show", "dev", &capture_name])?;
                let interfaces = datalink::interfaces();
                let find_mac = |name: &str| {
                    interfaces
                        .iter()
                        .find(|interface| interface.name == name)
                        .and_then(|interface| interface.mac)
                        .map(|mac| MacAddr::from_bytes(&mac.octets()))
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::NotFound, "veth MAC address not found")
                        })
                };
                Ok((find_mac(&capture_name)?, find_mac(&sender_name)?))
            })();

            let (capture_mac, sender_mac) = match setup_result {
                Ok(macs) => macs,
                Err(error) => {
                    let _ = run_ip(&["link", "del", "dev", &capture_name]);
                    return Err(error);
                }
            };

            Ok(Self {
                capture_name,
                sender_name,
                capture_mac,
                sender_mac,
            })
        }
    }

    impl Drop for TestVeth {
        fn drop(&mut self) {
            let _ = run_ip(&["link", "del", "dev", &self.capture_name]);
        }
    }

    fn open_datalink_channel(
        interface_name: &str,
    ) -> io::Result<(
        Box<dyn datalink::DataLinkSender>,
        Box<dyn datalink::DataLinkReceiver>,
    )> {
        let interface = datalink::interfaces()
            .into_iter()
            .find(|interface| interface.name == interface_name)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "interface not found"))?;
        let config = datalink::Config {
            read_timeout: Some(Duration::from_millis(100)),
            ..Default::default()
        };
        match datalink::channel(&interface, config).map_err(io::Error::other)? {
            datalink::Channel::Ethernet(sender, receiver) => Ok((sender, receiver)),
            _ => Err(io::Error::other("unsupported datalink channel")),
        }
    }

    #[tokio::test]
    #[serial(linux_bpf_cooked)]
    async fn linux_bpf_tun_receives_ipv4_from_l3_interface() -> io::Result<()> {
        let test_name = "linux_bpf_tun_receives_ipv4_from_l3_interface";
        if !linux_bpf_integration_enabled(test_name) {
            return Ok(());
        }

        let test_tun = TestTun::create()?;
        let src_addr: SocketAddr = "192.0.2.10:12345".parse().unwrap();
        let dst_addr: SocketAddr = "198.51.100.20:23456".parse().unwrap();
        let frame = test_frame(src_addr, dst_addr);
        let tun = LinuxBpfTun::new(&test_tun.name, None, dst_addr)?;

        test_tun.write_packet(&frame[ETH_HDR_LEN..])?;

        let mut received = BytesMut::new();
        let n = timeout(Duration::from_secs(2), tun.recv(&mut received))
            .await
            .expect("timed out waiting for packet")?;
        assert_eq!(n, frame.len());
        assert!(received[..12].iter().all(|byte| *byte == 0));
        assert_eq!(&received[12..14], &frame[12..14]);
        assert_eq!(&received[ETH_HDR_LEN..], &frame[ETH_HDR_LEN..]);

        Ok(())
    }

    #[tokio::test]
    #[serial(linux_bpf_cooked)]
    async fn linux_bpf_tun_sends_ipv4_to_l3_interface() -> io::Result<()> {
        let test_name = "linux_bpf_tun_sends_ipv4_to_l3_interface";
        if !linux_bpf_integration_enabled(test_name) {
            return Ok(());
        }

        let test_tun = TestTun::create()?;
        let src_addr: SocketAddr = "192.0.2.30:34567".parse().unwrap();
        let dst_addr: SocketAddr = "198.51.100.40:45678".parse().unwrap();
        let frame = test_frame(src_addr, dst_addr);
        let tun = LinuxBpfTun::new(&test_tun.name, None, dst_addr)?;

        tun.try_send(&frame)?;

        let packet = test_tun.read_matching_packet(&frame[ETH_HDR_LEN..])?;
        assert_eq!(packet, &frame[ETH_HDR_LEN..]);

        Ok(())
    }

    #[tokio::test]
    #[serial(linux_bpf_cooked)]
    async fn linux_bpf_tun_rejects_non_initial_ipv4_fragment() -> io::Result<()> {
        let test_name = "linux_bpf_tun_rejects_non_initial_ipv4_fragment";
        if !linux_bpf_integration_enabled(test_name) {
            return Ok(());
        }

        let test_tun = TestTun::create()?;
        let src_addr: SocketAddr = "192.0.2.50:12345".parse().unwrap();
        let dst_addr: SocketAddr = "198.51.100.60:23456".parse().unwrap();
        let frame = test_frame(src_addr, dst_addr);
        let tun = LinuxBpfTun::new(&test_tun.name, None, dst_addr)?;

        let mut fragment = frame[ETH_HDR_LEN..].to_vec();
        set_ipv4_fragment_offset(&mut fragment, 1);
        test_tun.write_packet(&fragment)?;

        let mut received = BytesMut::new();
        assert!(
            timeout(Duration::from_millis(400), tun.recv(&mut received))
                .await
                .is_err(),
            "non-initial IPv4 fragment passed the TCP port filter"
        );

        test_tun.write_packet(&frame[ETH_HDR_LEN..])?;
        let mut received = BytesMut::new();
        timeout(Duration::from_secs(2), tun.recv(&mut received))
            .await
            .expect("timed out waiting for unfragmented packet")?;

        Ok(())
    }

    #[tokio::test]
    #[serial(linux_bpf_cooked)]
    async fn linux_bpf_tun_filters_ipv4_tuple_on_l3_interface() -> io::Result<()> {
        let test_name = "linux_bpf_tun_filters_ipv4_tuple_on_l3_interface";
        if !linux_bpf_integration_enabled(test_name) {
            return Ok(());
        }

        let test_tun = TestTun::create()?;
        let src_addr: SocketAddr = "192.0.2.70:12345".parse().unwrap();
        let dst_addr: SocketAddr = "198.51.100.80:23456".parse().unwrap();
        let tun = LinuxBpfTun::new(&test_tun.name, Some(src_addr), dst_addr)?;

        let wrong_src_port = test_frame("192.0.2.70:12346".parse().unwrap(), dst_addr);
        let wrong_src_ip = test_frame("192.0.2.71:12345".parse().unwrap(), dst_addr);
        let wrong_dst_port = test_frame(src_addr, "198.51.100.80:23457".parse().unwrap());
        for frame in [&wrong_src_port, &wrong_src_ip, &wrong_dst_port] {
            test_tun.write_packet(&frame[ETH_HDR_LEN..])?;
        }

        let mut received = BytesMut::new();
        assert!(
            timeout(Duration::from_millis(400), tun.recv(&mut received))
                .await
                .is_err(),
            "packet outside the configured IPv4 tuple passed the filter"
        );

        let matching = test_frame(src_addr, dst_addr);
        test_tun.write_packet(&matching[ETH_HDR_LEN..])?;
        let mut received = BytesMut::new();
        timeout(Duration::from_secs(2), tun.recv(&mut received))
            .await
            .expect("timed out waiting for matching IPv4 packet")?;
        assert_eq!(&received[ETH_HDR_LEN..], &matching[ETH_HDR_LEN..]);

        Ok(())
    }

    #[tokio::test]
    #[serial(linux_bpf_cooked)]
    async fn linux_bpf_tun_receives_ipv6_from_l3_interface() -> io::Result<()> {
        let test_name = "linux_bpf_tun_receives_ipv6_from_l3_interface";
        if !linux_bpf_integration_enabled(test_name) {
            return Ok(());
        }

        let test_tun = TestTun::create()?;
        let src_addr: SocketAddr = "[2001:db8::10]:12345".parse().unwrap();
        let dst_addr: SocketAddr = "[2001:db8::20]:23456".parse().unwrap();
        let frame = test_frame(src_addr, dst_addr);
        let tun = LinuxBpfTun::new(&test_tun.name, None, dst_addr)?;

        test_tun.write_packet(&frame[ETH_HDR_LEN..])?;

        let mut received = BytesMut::new();
        timeout(Duration::from_secs(2), tun.recv(&mut received))
            .await
            .expect("timed out waiting for IPv6 packet")?;
        assert!(received[..12].iter().all(|byte| *byte == 0));
        assert_eq!(&received[12..14], &frame[12..14]);
        assert_eq!(&received[ETH_HDR_LEN..], &frame[ETH_HDR_LEN..]);

        Ok(())
    }

    #[tokio::test]
    #[serial(linux_bpf_cooked)]
    async fn linux_bpf_tun_sends_ipv6_to_l3_interface() -> io::Result<()> {
        let test_name = "linux_bpf_tun_sends_ipv6_to_l3_interface";
        if !linux_bpf_integration_enabled(test_name) {
            return Ok(());
        }

        let test_tun = TestTun::create()?;
        let src_addr: SocketAddr = "[2001:db8::30]:34567".parse().unwrap();
        let dst_addr: SocketAddr = "[2001:db8::40]:45678".parse().unwrap();
        let frame = test_frame(src_addr, dst_addr);
        let tun = LinuxBpfTun::new(&test_tun.name, None, dst_addr)?;

        tun.try_send(&frame)?;

        let packet = test_tun.read_matching_packet(&frame[ETH_HDR_LEN..])?;
        assert_eq!(packet, &frame[ETH_HDR_LEN..]);

        Ok(())
    }

    fn send_raw_frame(interface_name: &str, frame: &[u8]) -> io::Result<()> {
        if frame.len() < ETH_HDR_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "frame too short",
            ));
        }

        let c_ifname = CString::new(interface_name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"))?;
        let ifindex = unsafe { libc::if_nametoindex(c_ifname.as_ptr()) as i32 };
        if ifindex <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "interface not found",
            ));
        }

        let frame_protocol = u16::from_be_bytes([frame[12], frame[13]]);
        let proto = frame_protocol.to_be() as i32;
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, proto) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };

        let mut addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = frame_protocol.to_be();
        addr.sll_ifindex = ifindex;
        addr.sll_halen = 6;
        addr.sll_addr[..6].copy_from_slice(&frame[..6]);

        let ret = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                frame.as_ptr() as *const libc::c_void,
                frame.len(),
                0,
                &addr as *const _ as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_ll>() as u32,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(())
    }

    #[tokio::test]
    #[serial(linux_bpf_cooked)]
    async fn linux_bpf_tun_receives_matching_ipv4_frame() -> io::Result<()> {
        let test_name = "linux_bpf_tun_receives_matching_ipv4_frame";
        if !linux_bpf_integration_enabled(test_name) {
            return Ok(());
        }

        let veth = TestVeth::create()?;
        let src_addr: SocketAddr = "192.0.2.90:12345".parse().unwrap();
        let dst_addr: SocketAddr = "198.51.100.100:23456".parse().unwrap();
        let tun = LinuxBpfTun::new(&veth.capture_name, None, dst_addr)?;
        let frame = build_tcp_packet(
            veth.sender_mac,
            veth.capture_mac,
            src_addr,
            dst_addr,
            1,
            0,
            TCP_FLAG_SYN,
            Some(b"ping"),
        );

        send_raw_frame(&veth.sender_name, &frame)?;

        let mut received = BytesMut::new();
        let n = timeout(Duration::from_secs(2), tun.recv(&mut received))
            .await
            .expect("timed out waiting for Ethernet packet")?;
        assert_eq!(n, frame.len());
        assert_eq!(&received[..6], &frame[..6]);
        assert_eq!(&received[6..12], &frame[6..12]);
        assert_eq!(&received[12..14], &frame[12..14]);
        assert_eq!(&received[ETH_HDR_LEN..], &frame[ETH_HDR_LEN..]);

        Ok(())
    }

    #[tokio::test]
    #[serial(linux_bpf_cooked)]
    async fn linux_bpf_tun_filters_out_non_matching_ipv4_frame() -> io::Result<()> {
        let test_name = "linux_bpf_tun_filters_out_non_matching_ipv4_frame";
        if !linux_bpf_integration_enabled(test_name) {
            return Ok(());
        }

        let veth = TestVeth::create()?;
        let src_addr: SocketAddr = "192.0.2.110:12345".parse().unwrap();
        let dst_addr: SocketAddr = "198.51.100.120:23456".parse().unwrap();
        let non_matching_dst: SocketAddr = "198.51.100.120:23457".parse().unwrap();
        let non_matching = build_tcp_packet(
            veth.sender_mac,
            veth.capture_mac,
            src_addr,
            non_matching_dst,
            1,
            0,
            TCP_FLAG_SYN,
            Some(b"nope"),
        );

        // Non-matching frames must not enter the queue during socket setup.
        let (mut noise_sender, _) = open_datalink_channel(&veth.sender_name)?;
        let sending = AtomicBool::new(true);
        let started = std::sync::Barrier::new(2);
        let tun = std::thread::scope(|scope| {
            let sender = scope.spawn(|| {
                let mut send_noise = || {
                    noise_sender
                        .send_to(&non_matching, None)
                        .ok_or_else(|| io::Error::other("could not send non-matching frame"))?
                };
                let first_send = send_noise();
                started.wait();
                first_send?;
                while sending.load(AtomicOrdering::Relaxed) {
                    send_noise()?;
                }
                Ok::<_, io::Error>(())
            });
            started.wait();
            let tun = LinuxBpfTun::new(&veth.capture_name, None, dst_addr);
            sending.store(false, AtomicOrdering::Relaxed);
            sender.join().unwrap()?;
            tun
        })?;
        send_raw_frame(&veth.sender_name, &non_matching)?;

        let mut received = BytesMut::new();
        let result = timeout(Duration::from_millis(400), tun.recv(&mut received)).await;
        assert!(
            result.is_err(),
            "unexpected receive result: {result:?}, packet: {received:?}"
        );

        let matching = build_tcp_packet(
            veth.sender_mac,
            veth.capture_mac,
            src_addr,
            dst_addr,
            2,
            0,
            TCP_FLAG_SYN,
            Some(b"ok"),
        );
        send_raw_frame(&veth.sender_name, &matching)?;

        let mut received = BytesMut::new();
        let n = timeout(Duration::from_secs(2), tun.recv(&mut received))
            .await
            .expect("timed out waiting for matching Ethernet packet")?;
        assert_eq!(n, matching.len());
        assert_eq!(&received[ETH_HDR_LEN..], &matching[ETH_HDR_LEN..]);

        Ok(())
    }

    #[tokio::test]
    #[serial(linux_bpf_cooked)]
    async fn linux_bpf_tun_sends_ipv4_frame_to_ethernet_interface() -> io::Result<()> {
        let test_name = "linux_bpf_tun_sends_ipv4_frame_to_ethernet_interface";
        if !linux_bpf_integration_enabled(test_name) {
            return Ok(());
        }

        let veth = TestVeth::create()?;
        let (_sender, mut receiver) = open_datalink_channel(&veth.sender_name)?;
        let src_addr: SocketAddr = "192.0.2.130:12345".parse().unwrap();
        let dst_addr: SocketAddr = "198.51.100.140:23456".parse().unwrap();
        let frame = build_tcp_packet(
            veth.capture_mac,
            veth.sender_mac,
            src_addr,
            dst_addr,
            1,
            0,
            TCP_FLAG_SYN,
            Some(b"ethernet send"),
        );
        let tun = LinuxBpfTun::new(&veth.capture_name, None, dst_addr)?;

        tun.try_send(&frame)?;

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match receiver.next() {
                Ok(received)
                    if received.len() >= ETH_HDR_LEN
                        && received[ETH_HDR_LEN..] == frame[ETH_HDR_LEN..] =>
                {
                    assert_eq!(&received[..ETH_HDR_LEN], &frame[..ETH_HDR_LEN]);
                    break;
                }
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                    ) => {}
                Err(error) => return Err(error),
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for Ethernet frame",
                ));
            }
        }

        Ok(())
    }

    fn ipv4_tcp_pseudo_sum(src: Ipv4Addr, dst: Ipv4Addr, tcp_len: u16) -> u16 {
        let s = src.octets();
        let d = dst.octets();
        let mut sum = u32::from(u16::from_be_bytes([s[0], s[1]]))
            + u32::from(u16::from_be_bytes([s[2], s[3]]))
            + u32::from(u16::from_be_bytes([d[0], d[1]]))
            + u32::from(u16::from_be_bytes([d[2], d[3]]))
            + u32::from(6u16)
            + u32::from(tcp_len);
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }

    fn send_loopback_vnet(
        frame: &[u8],
        flags: u8,
        gso_type: u8,
        gso_size: u16,
    ) -> io::Result<()> {
        let frame_protocol = u16::from_be_bytes([frame[12], frame[13]]);
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW,
                frame_protocol.to_be() as i32,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let enabled: i32 = 1;
        if unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                SOL_PACKET,
                15, // PACKET_VNET_HDR
                &enabled as *const _ as *const libc::c_void,
                mem::size_of_val(&enabled) as u32,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut data = vec![0u8; 10];
        data[0] = flags;
        data[1] = gso_type;
        data[2..4].copy_from_slice(&54u16.to_ne_bytes());
        data[4..6].copy_from_slice(&gso_size.to_ne_bytes());
        data[6..8].copy_from_slice(&34u16.to_ne_bytes()); // ETH(14) + IPv4(20)
        data[8..10].copy_from_slice(&16u16.to_ne_bytes()); // TCP checksum offset
        data.extend_from_slice(frame);
        let mut addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = frame_protocol.to_be();
        addr.sll_ifindex = unsafe { libc::if_nametoindex(c"lo".as_ptr()) } as i32;
        addr.sll_halen = 6;
        let sent = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                data.as_ptr() as *const libc::c_void,
                data.len(),
                0,
                &addr as *const _ as *const libc::sockaddr,
                mem::size_of_val(&addr) as u32,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[tokio::test]
    #[serial(linux_bpf_cooked)]
    async fn linux_bpf_tun_preserves_datagrams_in_a_kernel_gso_unit() -> io::Result<()> {
        let test_name = "linux_bpf_tun_preserves_datagrams_in_a_kernel_gso_unit";
        if !linux_bpf_integration_enabled(test_name) {
            return Ok(());
        }

        let port = rand::thread_rng().gen_range(40000..59000);
        let src = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port + 1);
        let dst = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
        let tun = LinuxBpfTun::new("lo", Some(src), dst)?;
        let payload = [vec![0x11; 1455], vec![0x22; 1455]].concat();
        let seq = u32::MAX - 1000;
        let mut frame = build_tcp_packet(
            MacAddr::from_bytes(&[0; 6]),
            MacAddr::from_bytes(&[0; 6]),
            src,
            dst,
            seq,
            7,
            TCP_FLAG_ACK,
            Some(&payload),
        )
        .to_vec();
        let tcp_len = (20 + payload.len()) as u16;
        let pseudo = ipv4_tcp_pseudo_sum(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, tcp_len);
        frame[14 + 20 + 16..14 + 20 + 18].copy_from_slice(&pseudo.to_be_bytes());

        send_loopback_vnet(&frame, 1, 1, 1455)?;
        for (index, expected) in [0x11u8, 0x22u8].into_iter().enumerate() {
            let mut received = BytesMut::new();
            let n = timeout(Duration::from_secs(2), tun.recv(&mut received))
                .await
                .expect("timed out waiting for split GSO segment")?;
            assert_eq!(
                n,
                14 + 20 + 20 + 1455,
                "a coalesced GSO skb must be split into individual FakeTCP datagrams"
            );
            let packet = received.freeze();
            let (_, _, ip, tcp) = parse_ip_packet(&packet).expect("valid split TCP packet");
            let IPPacket::V4(v4) = ip else {
                panic!("expected IPv4");
            };
            assert!(v4.verify_checksum(), "split IPv4 header checksum must be valid");
            assert!(
                tcp.verify_checksum(
                    &IpAddress::Ipv4(Ipv4Addr::LOCALHOST),
                    &IpAddress::Ipv4(Ipv4Addr::LOCALHOST),
                ),
                "split TCP checksum must be valid"
            );
            assert_eq!(tcp.payload(), vec![expected; 1455].as_slice());
            assert_eq!(
                tcp.seq_number().0 as u32,
                seq.wrapping_add(index as u32 * 1455)
            );
        }
        Ok(())
    }

    #[tokio::test]
    #[serial(linux_bpf_cooked)]
    async fn linux_bpf_tun_completes_needs_csum_partial_checksum() -> io::Result<()> {
        let test_name = "linux_bpf_tun_completes_needs_csum_partial_checksum";
        if !linux_bpf_integration_enabled(test_name) {
            return Ok(());
        }

        let port = rand::thread_rng().gen_range(40000..59000);
        let src = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port + 1);
        let dst = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
        let tun = LinuxBpfTun::new("lo", Some(src), dst)?;
        let payload = b"checksum-partial-veth-test-payload";
        let mut frame = build_tcp_packet(
            MacAddr::from_bytes(&[0; 6]),
            MacAddr::from_bytes(&[0; 6]),
            src,
            dst,
            100,
            200,
            TCP_FLAG_ACK,
            Some(payload),
        )
        .to_vec();
        // Replace full TCP checksum with Linux CHECKSUM_PARTIAL (uninverted pseudo-header sum).
        let tcp_len = (20 + payload.len()) as u16;
        let pseudo = ipv4_tcp_pseudo_sum(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, tcp_len);
        frame[14 + 20 + 16..14 + 20 + 18].copy_from_slice(&pseudo.to_be_bytes());

        send_loopback_vnet(&frame, 1, 0, 0)?;
        let mut received = BytesMut::new();
        let n = timeout(Duration::from_secs(2), tun.recv(&mut received))
            .await
            .expect("timed out waiting for NEEDS_CSUM packet")?;
        assert_eq!(n, frame.len());
        let packet = received.freeze();
        let (_, _, ip, tcp) = parse_ip_packet(&packet).expect("valid TCP packet");
        let IPPacket::V4(v4) = ip else {
            panic!("expected IPv4");
        };
        assert!(v4.verify_checksum());
        assert!(
            tcp.verify_checksum(
                &IpAddress::Ipv4(Ipv4Addr::LOCALHOST),
                &IpAddress::Ipv4(Ipv4Addr::LOCALHOST),
            ),
            "VIRTIO_NET_HDR_F_NEEDS_CSUM partial checksum must be completed before delivering to FakeTCP stack"
        );
        assert_eq!(tcp.payload(), payload);
        Ok(())
    }

    fn ipv6_tcp_pseudo_sum(src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr, tcp_len: u32) -> u16 {
        let mut sum: u32 = 0;
        for chunk in src.octets().chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        for chunk in dst.octets().chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        sum += tcp_len >> 16;
        sum += tcp_len & 0xffff;
        sum += 6;
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }

    #[test]
    fn link_layer_from_arphrd_classifies_ethernet_cellular_rawip_and_tun() {
        assert_eq!(link_layer_from_arphrd(ARPHRD_ETHER).unwrap(), LinkLayer::Ethernet);
        assert_eq!(link_layer_from_arphrd(ARPHRD_LOOPBACK).unwrap(), LinkLayer::Ethernet);
        assert_eq!(link_layer_from_arphrd(ARPHRD_NONE).unwrap(), LinkLayer::RawIp);
        assert_eq!(link_layer_from_arphrd(ARPHRD_RAWIP).unwrap(), LinkLayer::RawIp);
        assert_eq!(link_layer_from_arphrd(ARPHRD_TUNNEL).unwrap(), LinkLayer::RawIp);
        assert_eq!(link_layer_from_arphrd(ARPHRD_TUNNEL6).unwrap(), LinkLayer::RawIp);
        assert_eq!(link_layer_from_arphrd(ARPHRD_PPP).unwrap(), LinkLayer::RawIp);
        assert!(link_layer_from_arphrd(9999).is_err());
    }

    #[test]
    fn decode_vnet_packet_splits_ipv4_and_ipv6_gso_for_ethernet_and_raw_ip() {
        use crate::socket::fake_tcp::packet::{TCP_FLAG_CWR, TCP_FLAG_FIN, TCP_FLAG_PSH};
        use std::net::Ipv6Addr;

        let link_addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
        for link_layer in [LinkLayer::Ethernet, LinkLayer::RawIp] {
            for (src, dst, gso_type) in [
                (
                    SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1234),
                    SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 5678),
                    VIRTIO_NET_HDR_GSO_TCPV4,
                ),
                (
                    SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 1234),
                    SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 5678),
                    VIRTIO_NET_HDR_GSO_TCPV6,
                ),
            ] {
                let payload = [vec![0x11; 1000], vec![0x22; 1000], vec![0x33; 37]].concat();
                let seq = u32::MAX - 500;
                let frame = build_tcp_packet(
                    MacAddr::from_bytes(&[0x02, 0, 0, 0, 0, 1]),
                    MacAddr::from_bytes(&[0x02, 0, 0, 0, 0, 2]),
                    src,
                    dst,
                    seq,
                    7,
                    TCP_FLAG_ACK | TCP_FLAG_FIN | TCP_FLAG_PSH | TCP_FLAG_CWR,
                    Some(&payload),
                );
                let wire = match link_layer {
                    LinkLayer::Ethernet => frame.as_ref(),
                    LinkLayer::RawIp => &frame[ETH_HDR_LEN..],
                };
                let mut vnet = vec![0u8; VNET_HDR_LEN + wire.len()];
                vnet[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
                vnet[1] = gso_type;
                vnet[4..6].copy_from_slice(&1000u16.to_ne_bytes());
                vnet[VNET_HDR_LEN..].copy_from_slice(wire);

                let mut emitted = Vec::new();
                decode_vnet_packet(link_layer, &vnet, &link_addr, |seg| emitted.push(seg))
                    .unwrap();
                assert_eq!(emitted.len(), 3);
                for (idx, (seg, expected_payload)) in emitted
                    .iter()
                    .zip([vec![0x11u8; 1000], vec![0x22u8; 1000], vec![0x33u8; 37]])
                    .enumerate()
                {
                    let bytes = Bytes::copy_from_slice(seg);
                    let (_, _, ip, tcp) = parse_ip_packet(&bytes).expect("valid segment");
                    assert_eq!(tcp.payload(), expected_payload.as_slice());
                    assert_eq!(
                        tcp.seq_number().0 as u32,
                        seq.wrapping_add((idx * 1000) as u32)
                    );
                    assert_eq!(tcp.cwr(), idx == 0);
                    assert_eq!(tcp.fin(), idx == 2);
                    assert_eq!(tcp.psh(), idx == 2);
                    match ip {
                        IPPacket::V4(v4) => {
                            assert!(v4.verify_checksum());
                            assert!(tcp.verify_checksum(
                                &IpAddress::Ipv4(v4.src_addr()),
                                &IpAddress::Ipv4(v4.dst_addr()),
                            ));
                        }
                        IPPacket::V6(v6) => {
                            assert!(tcp.verify_checksum(
                                &IpAddress::Ipv6(v6.src_addr()),
                                &IpAddress::Ipv6(v6.dst_addr()),
                            ));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn decode_vnet_packet_completes_needs_csum_for_ethernet_and_raw_ip() {
        use std::net::Ipv6Addr;

        let link_addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
        let payload = b"odd-length-needs-csum-payload!";
        for link_layer in [LinkLayer::Ethernet, LinkLayer::RawIp] {
            for (src, dst, ip_hdr_len) in [
                (
                    SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 12345),
                    SocketAddr::new(Ipv4Addr::new(198, 51, 100, 2).into(), 23456),
                    IPV4_HEADER_LEN,
                ),
                (
                    SocketAddr::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(), 12345),
                    SocketAddr::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).into(), 23456),
                    IPV6_HEADER_LEN,
                ),
            ] {
                let mut frame = build_tcp_packet(
                    MacAddr::from_bytes(&[0x02, 0, 0, 0, 0, 1]),
                    MacAddr::from_bytes(&[0x02, 0, 0, 0, 0, 2]),
                    src,
                    dst,
                    42,
                    99,
                    TCP_FLAG_ACK,
                    Some(payload),
                )
                .to_vec();
                let tcp_len = (TCP_HEADER_LEN + payload.len()) as u16;
                let pseudo = match (src.ip(), dst.ip()) {
                    (IpAddr::V4(s), IpAddr::V4(d)) => ipv4_tcp_pseudo_sum(s, d, tcp_len),
                    (IpAddr::V6(s), IpAddr::V6(d)) => ipv6_tcp_pseudo_sum(s, d, u32::from(tcp_len)),
                    _ => unreachable!(),
                };
                let csum_at_eth = ETH_HDR_LEN + ip_hdr_len + 16;
                frame[csum_at_eth..csum_at_eth + 2].copy_from_slice(&pseudo.to_be_bytes());

                let (wire, csum_start) = match link_layer {
                    LinkLayer::Ethernet => (&frame[..], (ETH_HDR_LEN + ip_hdr_len) as u16),
                    LinkLayer::RawIp => (&frame[ETH_HDR_LEN..], ip_hdr_len as u16),
                };
                let mut vnet = vec![0u8; VNET_HDR_LEN + wire.len()];
                vnet[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
                vnet[1] = VIRTIO_NET_HDR_GSO_NONE;
                vnet[6..8].copy_from_slice(&csum_start.to_ne_bytes());
                vnet[8..10].copy_from_slice(&16u16.to_ne_bytes());
                vnet[VNET_HDR_LEN..].copy_from_slice(wire);

                let mut emitted = Vec::new();
                decode_vnet_packet(link_layer, &vnet, &link_addr, |seg| emitted.push(seg))
                    .unwrap();
                assert_eq!(emitted.len(), 1);
                let bytes = Bytes::copy_from_slice(&emitted[0]);
                let (_, _, ip, tcp) = parse_ip_packet(&bytes).expect("valid packet");
                assert_eq!(tcp.payload(), payload);
                match ip {
                    IPPacket::V4(v4) => {
                        assert!(v4.verify_checksum());
                        assert!(tcp.verify_checksum(
                            &IpAddress::Ipv4(v4.src_addr()),
                            &IpAddress::Ipv4(v4.dst_addr()),
                        ));
                    }
                    IPPacket::V6(v6) => {
                        assert!(tcp.verify_checksum(
                            &IpAddress::Ipv6(v6.src_addr()),
                            &IpAddress::Ipv6(v6.dst_addr()),
                        ));
                    }
                }
            }
        }
    }
}
