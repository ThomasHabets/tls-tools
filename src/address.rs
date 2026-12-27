use std::io;
use std::net::{SocketAddr, ToSocketAddrs};

/// Optional address family restriction shared by the command-line tools.
#[derive(Clone, Copy, Debug, Default, clap::Args)]
pub struct AddressFamily {
    /// Connect only over IPv4.
    #[arg(short = '4', conflicts_with = "ipv6")]
    ipv4: bool,
    /// Connect only over IPv6.
    #[arg(short = '6')]
    ipv6: bool,
}

impl AddressFamily {
    /// Filter addresses at resolution time, preserving order and DNS timing.
    pub fn filter<T: ToSocketAddrs>(self, endpoint: T) -> impl ToSocketAddrs {
        Filtered(self, endpoint)
    }
}

struct Filtered<T>(AddressFamily, T);

impl<T: ToSocketAddrs> ToSocketAddrs for Filtered<T> {
    type Iter = std::vec::IntoIter<SocketAddr>;

    fn to_socket_addrs(&self) -> io::Result<Self::Iter> {
        let family = self.0;
        let addresses: Vec<_> = self
            .1
            .to_socket_addrs()?
            .filter(|addr| (!family.ipv4 || addr.is_ipv4()) && (!family.ipv6 || addr.is_ipv6()))
            .collect();
        if addresses.is_empty() {
            let message = if family.ipv4 {
                "no IPv4 addresses resolved"
            } else if family.ipv6 {
                "no IPv6 addresses resolved"
            } else {
                "no addresses resolved"
            };
            return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, message));
        }
        Ok(addresses.into_iter())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Args {
        #[command(flatten)]
        family: AddressFamily,
    }

    #[test]
    fn filters_resolved_addresses() {
        let v4 = SocketAddr::from(([127, 0, 0, 1], 443));
        let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 443));
        let both = [v6, v4];
        for (flag, expected, excluded) in [("-4", v4, v6), ("-6", v6, v4)] {
            let family = Args::parse_from(["test", flag]).family;
            assert_eq!(
                family
                    .filter(&both[..])
                    .to_socket_addrs()
                    .unwrap()
                    .collect::<Vec<_>>(),
                [expected]
            );
            assert!(family.filter(excluded).to_socket_addrs().is_err());
        }
        assert_eq!(
            AddressFamily::default()
                .filter(&both[..])
                .to_socket_addrs()
                .unwrap()
                .collect::<Vec<_>>(),
            both
        );
        assert!(Args::try_parse_from(["test", "-4", "-6"]).is_err());
    }
}
