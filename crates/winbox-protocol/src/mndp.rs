use crate::error::{Error, Result};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::time::{timeout, Instant};

pub const MNDP_PORT: u16 = 5678;
pub const MNDP_DISCOVERY_QUERY: [u8; 4] = [0, 0, 0, 0];

pub const TLV_MAC: u16 = 1;
pub const TLV_IDENTITY: u16 = 5;
pub const TLV_VERSION: u16 = 7;
pub const TLV_PLATFORM: u16 = 8;
pub const TLV_UPTIME: u16 = 10;
pub const TLV_SOFT_ID: u16 = 11;
pub const TLV_HARDWARE: u16 = 12;
pub const TLV_IPV6_LINK_LOCAL: u16 = 15;
pub const TLV_INTERFACE: u16 = 16;
pub const TLV_IPV4: u16 = 17;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlv {
    pub kind: u16,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MndpDatagram {
    pub header: [u8; 4],
    pub tlvs: Vec<Tlv>,
}

impl MndpDatagram {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 4 {
            return Err(Error::Format("MNDP datagram shorter than 4-byte header".into()));
        }
        let mut header = [0u8; 4];
        header.copy_from_slice(&data[..4]);
        let mut pos = 4usize;
        let mut tlvs = Vec::new();
        while pos < data.len() {
            if data.len() - pos < 4 {
                return Err(Error::UnexpectedEof { needed: 4, remaining: data.len() - pos });
            }
            let kind = u16::from_be_bytes([data[pos], data[pos + 1]]);
            let len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
            pos += 4;
            if data.len() - pos < len {
                return Err(Error::UnexpectedEof { needed: len, remaining: data.len() - pos });
            }
            tlvs.push(Tlv { kind, value: data[pos..pos + len].to_vec() });
            pos += len;
        }
        Ok(Self { header, tlvs })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&self.header);
        for t in &self.tlvs {
            out.extend_from_slice(&t.kind.to_be_bytes());
            out.extend_from_slice(&(t.value.len() as u16).to_be_bytes());
            out.extend_from_slice(&t.value);
        }
        out
    }

    pub fn device_info(&self) -> MndpInfo {
        let mut info = MndpInfo::default();
        for t in &self.tlvs {
            let text = || String::from_utf8_lossy(&t.value).into_owned();
            match t.kind {
                TLV_MAC if t.value.len() >= 6 => {
                    let mut mac = [0u8; 6];
                    mac.copy_from_slice(&t.value[..6]);
                    info.mac = Some(mac);
                }
                TLV_IDENTITY => info.identity = Some(text()),
                TLV_VERSION => info.version = Some(text()),
                TLV_PLATFORM => info.platform = Some(text()),
                TLV_UPTIME if t.value.len() >= 4 => {
                    info.uptime_secs = Some(u32::from_le_bytes([
                        t.value[0], t.value[1], t.value[2], t.value[3],
                    ]));
                }
                TLV_SOFT_ID => info.soft_id = Some(text()),
                TLV_HARDWARE => info.hardware = Some(text()),
                TLV_INTERFACE => info.interface_name = Some(text()),
                TLV_IPV4 if t.value.len() == 4 => {
                    info.ipv4 = Some(Ipv4Addr::new(t.value[0], t.value[1], t.value[2], t.value[3]));
                }
                TLV_IPV6_LINK_LOCAL if t.value.len() == 16 => {
                    let mut b = [0u8; 16];
                    b.copy_from_slice(&t.value[..16]);
                    info.ipv6 = Some(Ipv6Addr::from(b));
                }
                _ => {}
            }
        }
        info
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MndpInfo {
    pub mac: Option<[u8; 6]>,
    pub identity: Option<String>,
    pub version: Option<String>,
    pub platform: Option<String>,
    pub uptime_secs: Option<u32>,
    pub soft_id: Option<String>,
    pub hardware: Option<String>,
    pub interface_name: Option<String>,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

pub async fn discover(
    bind_ip: Ipv4Addr,
    broadcast_target: Ipv4Addr,
    wait: Duration,
) -> Result<Vec<(MndpInfo, SocketAddr)>> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_broadcast(true)?;
    sock.set_nonblocking(true)?;
    let bind_addr = SocketAddr::from((bind_ip, MNDP_PORT));
    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    let udp = tokio::net::UdpSocket::from_std(std_udp)?;

    udp.send_to(&MNDP_DISCOVERY_QUERY, (broadcast_target, MNDP_PORT)).await?;

    let deadline = Instant::now() + wait;
    let mut found: Vec<(MndpInfo, SocketAddr)> = Vec::new();
    let mut buf = vec![0u8; 4096];
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline - now;
        match timeout(rem, udp.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                if from.ip() == bind_ip {
                    continue;
                }
                if let Ok(dg) = MndpDatagram::parse(&buf[..n]) {
                    found.push((dg.device_info(), from));
                }
            }
            Ok(Err(e)) => return Err(Error::Io(e)),
            Err(_) => break,
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mndp_roundtrip_and_observed_fields() {
        let mut dg = MndpDatagram { header: [0x36, 0, 0, 0], tlvs: vec![] };
        dg.tlvs.push(Tlv { kind: TLV_MAC, value: vec![0x00, 0x50, 0x56, 0x24, 0x00, 0x42] });
        dg.tlvs.push(Tlv { kind: TLV_IDENTITY, value: b"CHR".to_vec() });
        dg.tlvs.push(Tlv { kind: TLV_UPTIME, value: 1318u32.to_le_bytes().to_vec() });
        dg.tlvs.push(Tlv { kind: TLV_IPV4, value: vec![192, 168, 23, 129] });
        dg.tlvs.push(Tlv { kind: TLV_INTERFACE, value: b"ether1".to_vec() });

        let bytes = dg.to_bytes();
        let parsed = MndpDatagram::parse(&bytes).unwrap();
        assert_eq!(parsed.to_bytes(), bytes);
        let info = parsed.device_info();
        assert_eq!(info.mac, Some([0x00, 0x50, 0x56, 0x24, 0x00, 0x42]));
        assert_eq!(info.identity.as_deref(), Some("CHR"));
        assert_eq!(info.uptime_secs, Some(1318));
        assert_eq!(info.ipv4, Some(Ipv4Addr::new(192, 168, 23, 129)));
        assert_eq!(info.interface_name.as_deref(), Some("ether1"));
        assert_eq!(MNDP_DISCOVERY_QUERY, [0, 0, 0, 0]);
    }

    #[test]
    fn mndp_truncated_tlv_is_rejected() {
        let mut b = vec![0u8, 1, 0, 0];
        b.extend_from_slice(&[0x00, 0x05, 0x00, 0x08, b'a', b'b']);
        assert!(MndpDatagram::parse(&b).is_err());
    }
}
