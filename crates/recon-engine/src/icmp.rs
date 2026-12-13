//! Sonde ICMP Echo, sans processus externe et sans socket brut lorsque le
//! système l'autorise.
//!
//! Sur Linux, un socket `SOCK_DGRAM` / `IPPROTO_ICMP` suffit si
//! `net.ipv4.ping_group_range` inclut le groupe du processus. Sur Windows,
//! l'API `IcmpSendEcho` joue le même rôle pour IPv4. Dans les deux cas, un
//! refus du système est rapporté [`IcmpState::Unavailable`] : ce n'est pas
//! une machine silencieuse, c'est une sonde qui n'a pas pu partir.
//!
//! Une réponse prouve que la machine est active. Une absence de réponse ne
//! prouve pas qu'elle est éteinte.

use std::net::IpAddr;
use std::time::Duration;

use recon_core::IcmpState;

/// Émet une requête Echo et attend une réponse, au plus `timeout`.
pub(crate) async fn echo(address: IpAddr, timeout: Duration) -> IcmpState {
    let joined = tokio::task::spawn_blocking(move || probe_blocking(address, timeout)).await;
    match joined {
        Ok(state) => state,
        Err(error) => {
            tracing::debug!(%error, "sonde ICMP interrompue");
            IcmpState::Unavailable
        }
    }
}

fn probe_blocking(address: IpAddr, timeout: Duration) -> IcmpState {
    match address {
        IpAddr::V4(address) => echo_v4(address, timeout),
        IpAddr::V6(address) => echo_v6(address, timeout),
    }
}

#[cfg(unix)]
fn echo_v4(address: std::net::Ipv4Addr, timeout: Duration) -> IcmpState {
    echo_dgram(
        socket2::Domain::IPV4,
        socket2::Protocol::ICMPV4,
        8,
        std::net::SocketAddr::from((address, 0)),
        timeout,
    )
}

#[cfg(unix)]
fn echo_v6(address: std::net::Ipv6Addr, timeout: Duration) -> IcmpState {
    echo_dgram(
        socket2::Domain::IPV6,
        socket2::Protocol::ICMPV6,
        128,
        std::net::SocketAddr::from((address, 0)),
        timeout,
    )
}

#[cfg(unix)]
fn echo_dgram(
    domain: socket2::Domain,
    protocol: socket2::Protocol,
    echo_type: u8,
    destination: std::net::SocketAddr,
    timeout: Duration,
) -> IcmpState {
    use std::io::ErrorKind;

    let socket = match socket2::Socket::new(domain, socket2::Type::DGRAM, Some(protocol)) {
        Ok(socket) => socket,
        Err(error) => {
            tracing::debug!(%error, "socket ICMP refusé");
            return IcmpState::Unavailable;
        }
    };
    if socket.set_read_timeout(Some(timeout)).is_err() {
        return IcmpState::Unavailable;
    }

    // En-tête ICMP (8 octets) suivi des 10 octets du marqueur. Une taille
    // inférieure ferait paniquer `copy_from_slice` lors d'une sonde réelle.
    let mut packet = [0_u8; 18];
    packet[0] = echo_type;
    packet[6] = 0;
    packet[7] = 1;
    packet[8..].copy_from_slice(b"ReconForge");
    let sum = checksum(&packet);
    packet[2..4].copy_from_slice(&sum.to_be_bytes());

    let destination = socket2::SockAddr::from(destination);
    if let Err(error) = socket.send_to(&packet, &destination) {
        return if error.kind() == ErrorKind::PermissionDenied {
            IcmpState::Unavailable
        } else {
            tracing::debug!(%error, "envoi ICMP impossible");
            IcmpState::Unavailable
        };
    }

    // socket2 attend un tampon non initialisé ; seul le nombre d'octets reçus
    // est lu ici, jamais le contenu du tampon.
    let mut buffer = [std::mem::MaybeUninit::<u8>::uninit(); 64];
    match socket.recv(&mut buffer) {
        Ok(size) if size >= 8 => IcmpState::Reply,
        Ok(_) => IcmpState::NoReply,
        Err(error)
            if error.kind() == ErrorKind::TimedOut || error.kind() == ErrorKind::WouldBlock =>
        {
            IcmpState::NoReply
        }
        Err(error) if error.kind() == ErrorKind::PermissionDenied => IcmpState::Unavailable,
        Err(error) => {
            tracing::debug!(%error, "réponse ICMP illisible");
            IcmpState::NoReply
        }
    }
}

/// Somme de contrôle Internet, utilisée par l'en-tête ICMP.
#[cfg(unix)]
fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0_u32;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&remainder) = remainder.first() {
        sum += u32::from(u16::from_be_bytes([remainder, 0]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum & 0xffff).unwrap_or(0)
}

#[cfg(windows)]
fn echo_v4(address: std::net::Ipv4Addr, timeout: Duration) -> IcmpState {
    // `IcmpSendEcho` n'a pas d'équivalent sûr. L'appel est isolé ici : le
    // reste du moteur reste sans bloc `unsafe`. Le lint du crate est `deny`,
    // et non `forbid`, pour que cette fonction puisse porter l'autorisation.
    #[allow(unsafe_code)]
    unsafe {
        windows_echo_v4(address, timeout)
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn IcmpCreateFile() -> *mut core::ffi::c_void;
    fn IcmpCloseHandle(handle: *mut core::ffi::c_void) -> i32;
    fn IcmpSendEcho(
        icmp_handle: *mut core::ffi::c_void,
        destination_address: u32,
        request_data: *const u8,
        request_size: u16,
        request_options: *const u8,
        reply_buffer: *mut u8,
        reply_size: u32,
        timeout: u32,
    ) -> u32;
}

#[cfg(windows)]
#[allow(unsafe_code)]
unsafe extern "system" {
    fn GetLastError() -> u32;
}

#[cfg(windows)]
fn echo_v6(_address: std::net::Ipv6Addr, _timeout: Duration) -> IcmpState {
    // `Icmp6SendEcho2` exige un événement et une adresse source. Tant que ce
    // chemin n'est pas écrit, on dit que la sonde n'est pas disponible plutôt
    // que d'inventer un silence de la cible.
    IcmpState::Unavailable
}

/// # Safety
///
/// `IcmpCreateFile` renvoie un descripteur qu'il faut fermer avec
/// `IcmpCloseHandle`, y compris lorsque l'envoi échoue. Le tampon de réponse
/// fait au moins la taille d'`ICMP_ECHO_REPLY` plus la charge utile. Un
/// descripteur invalide (`INVALID_HANDLE_VALUE`, soit `usize::MAX`) n'est
/// jamais déréférencé.
#[cfg(windows)]
#[allow(unsafe_code)]
unsafe fn windows_echo_v4(address: std::net::Ipv4Addr, timeout: Duration) -> IcmpState {
    use std::ptr;

    let handle = unsafe { IcmpCreateFile() };
    if handle.is_null() || handle.addr() == usize::MAX {
        return IcmpState::Unavailable;
    }

    let payload = b"ReconForge";
    let request_size = u16::try_from(payload.len()).unwrap_or(0);
    let mut reply = vec![0_u8; 128];
    let reply_size = u32::try_from(reply.len()).unwrap_or(0);
    let destination = u32::from_ne_bytes(address.octets());
    let timeout_ms = u32::try_from(timeout.as_millis()).unwrap_or(1_000);

    let replies = unsafe {
        IcmpSendEcho(
            handle,
            destination,
            payload.as_ptr(),
            request_size,
            ptr::null(),
            reply.as_mut_ptr(),
            reply_size,
            timeout_ms,
        )
    };
    unsafe {
        IcmpCloseHandle(handle);
    }

    if replies > 0 {
        return IcmpState::Reply;
    }

    // 5 : accès refusé. 11010 : délai dépassé (`IP_REQ_TIMED_OUT`).
    match unsafe { GetLastError() } {
        5 => IcmpState::Unavailable,
        _ => IcmpState::NoReply,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn checksum_of_a_valid_packet_folds_to_zero() {
        let mut packet = vec![8, 0, 0, 0, 0, 1, 0, 1];
        let sum = checksum(&packet);
        packet[2..4].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(checksum(&packet), 0);
    }

    #[test]
    fn a_loopback_probe_returns_a_definite_state() {
        // Appeler la voie synchrone directement : l'enveloppe `spawn_blocking`
        // traduit une panique en `Unavailable` et masquerait une erreur de
        // construction du paquet ICMP.
        let state = probe_blocking("127.0.0.1".parse().unwrap(), Duration::from_millis(800));
        assert!(matches!(
            state,
            IcmpState::Reply | IcmpState::NoReply | IcmpState::Unavailable
        ));
    }
}
