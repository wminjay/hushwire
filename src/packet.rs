use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thiserror::Error;

#[derive(Clone, Copy, Debug)]
pub struct Ipv4Packet<'a> {
    bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub struct Ipv6Packet<'a> {
    bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub enum IpPacket<'a> {
    V4(Ipv4Packet<'a>),
    V6(Ipv6Packet<'a>),
}

#[derive(Debug, Error)]
pub enum PacketError {
    #[error("packet is too short for an IP header: {0} bytes")]
    TooShort(usize),
    #[error("packet is not IPv4: version={0}")]
    NotIpv4(u8),
    #[error("packet is not IPv6: version={0}")]
    NotIpv6(u8),
    #[error("packet is not a supported IP version: version={0}")]
    UnsupportedVersion(u8),
    #[error("IPv4 header length exceeds packet length: header={header_len} packet={packet_len}")]
    HeaderTooLong {
        header_len: usize,
        packet_len: usize,
    },
}

impl<'a> IpPacket<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, PacketError> {
        let Some(&first) = bytes.first() else {
            return Err(PacketError::TooShort(0));
        };
        match first >> 4 {
            4 => Ok(Self::V4(Ipv4Packet::parse(bytes)?)),
            6 => Ok(Self::V6(Ipv6Packet::parse(bytes)?)),
            version => Err(PacketError::UnsupportedVersion(version)),
        }
    }

    pub fn version(&self) -> u8 {
        match self {
            Self::V4(_) => 4,
            Self::V6(_) => 6,
        }
    }

    pub fn source(&self) -> IpAddr {
        match self {
            Self::V4(p) => IpAddr::V4(p.source()),
            Self::V6(p) => IpAddr::V6(p.source()),
        }
    }

    pub fn destination(&self) -> IpAddr {
        match self {
            Self::V4(p) => IpAddr::V4(p.destination()),
            Self::V6(p) => IpAddr::V6(p.destination()),
        }
    }

    pub fn protocol(&self) -> u8 {
        match self {
            Self::V4(p) => p.protocol(),
            Self::V6(p) => p.next_header(),
        }
    }
}

impl<'a> Ipv6Packet<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, PacketError> {
        if bytes.len() < 40 {
            return Err(PacketError::TooShort(bytes.len()));
        }
        let version = bytes[0] >> 4;
        if version != 6 {
            return Err(PacketError::NotIpv6(version));
        }
        Ok(Self { bytes })
    }

    pub fn source(&self) -> Ipv6Addr {
        let octets: [u8; 16] = self.bytes[8..24].try_into().expect("16-byte IPv6 source");
        Ipv6Addr::from(octets)
    }

    pub fn destination(&self) -> Ipv6Addr {
        let octets: [u8; 16] = self.bytes[24..40]
            .try_into()
            .expect("16-byte IPv6 destination");
        Ipv6Addr::from(octets)
    }

    pub fn next_header(&self) -> u8 {
        self.bytes[6]
    }
}

impl<'a> Ipv4Packet<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, PacketError> {
        if bytes.len() < 20 {
            return Err(PacketError::TooShort(bytes.len()));
        }

        let version = bytes[0] >> 4;
        if version != 4 {
            return Err(PacketError::NotIpv4(version));
        }

        let header_len = usize::from(bytes[0] & 0x0f) * 4;
        if header_len > bytes.len() {
            return Err(PacketError::HeaderTooLong {
                header_len,
                packet_len: bytes.len(),
            });
        }

        Ok(Self { bytes })
    }

    pub fn source(&self) -> Ipv4Addr {
        Ipv4Addr::new(
            self.bytes[12],
            self.bytes[13],
            self.bytes[14],
            self.bytes[15],
        )
    }

    pub fn destination(&self) -> Ipv4Addr {
        Ipv4Addr::new(
            self.bytes[16],
            self.bytes[17],
            self.bytes[18],
            self.bytes[19],
        )
    }

    pub fn protocol(&self) -> u8 {
        self.bytes[9]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_addresses_and_protocol() {
        let packet = [
            0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x40, 0x00, 64, 6, 0x00, 0x00, 10, 77, 0, 1, 10,
            77, 0, 2,
        ];

        let parsed = Ipv4Packet::parse(&packet).expect("valid IPv4 packet");

        assert_eq!(parsed.source(), Ipv4Addr::new(10, 77, 0, 1));
        assert_eq!(parsed.destination(), Ipv4Addr::new(10, 77, 0, 2));
        assert_eq!(parsed.protocol(), 6);
    }

    #[test]
    fn rejects_non_ipv4_packets() {
        let packet = [
            0x60, 0x00, 0x00, 0x00, 0x00, 0x14, 17, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];

        assert!(matches!(
            Ipv4Packet::parse(&packet),
            Err(PacketError::NotIpv4(6))
        ));
    }

    #[test]
    fn parses_ipv6_packet_via_unified_ip_packet() {
        let mut packet = [0u8; 40];
        packet[0] = 0x60;
        packet[6] = 17; // UDP
        let src: Ipv6Addr = "fd77:6875:7368::2".parse().unwrap();
        let dst: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        packet[8..24].copy_from_slice(&src.octets());
        packet[24..40].copy_from_slice(&dst.octets());

        let parsed = IpPacket::parse(&packet).expect("valid IPv6 packet");
        assert_eq!(parsed.version(), 6);
        assert_eq!(parsed.source(), IpAddr::V6(src));
        assert_eq!(parsed.destination(), IpAddr::V6(dst));
        assert_eq!(parsed.protocol(), 17);
    }
}
