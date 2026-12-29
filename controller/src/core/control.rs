//! Local supervisor protocol. A PID alone never authorizes an API request.
use crate::Controller;
use std::collections::HashSet;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub const CONTROL: &str = "control.sock";

fn connect(path: &Path) -> io::Result<UnixStream> {
    // Linux AF_UNIX connect is immediate with SOCK_NONBLOCK. In particular,
    // fail a full accept backlog instead of blocking cancel/stop indefinitely.
    let bytes = path.as_os_str().as_encoded_bytes();
    // SAFETY: sockaddr_un is a C struct of integers, initialized in full.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= address.sun_path.len() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    address.sun_family = libc::AF_UNIX as _;
    for (&from, to) in bytes.iter().zip(&mut address.sun_path) {
        *to = from as _;
    }
    // SAFETY: the new descriptor is transferred to exactly one owner. The
    // address stays live and properly aligned for the duration of connect.
    let stream = unsafe {
        let fd = libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let stream = UnixStream::from_raw_fd(fd);
        if libc::connect(
            fd,
            std::ptr::from_ref(&address).cast(),
            size_of_val(&address) as _,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        stream
    };
    stream.set_nonblocking(false)?;
    let timeout = Some(Duration::from_secs(1));
    stream.set_write_timeout(timeout)?;
    stream.set_read_timeout(timeout)?;
    Ok(stream)
}

impl Controller {
    fn message(&self, op: u8) -> Option<u32> {
        let mut stream = connect(&self.store.path(CONTROL)).ok()?;
        stream.write_all(&[op]).ok()?;
        let mut reply = String::new();
        stream.take(24).read_to_string(&mut reply).ok()?;
        reply.parse().ok().filter(|&pid| pid > 0)
    }

    pub fn pid(&self) -> Option<u32> {
        self.message(b'?')
    }
    pub fn halt(&self) {
        self.message(b'x');
    }
    pub fn owns(&self, pid: u32) -> bool {
        let p = self.opts.ports;
        owns_ports(pid, "tcp", &[p.mixed, p.api])
    }
}

/// Match exact loopback address, listen state and inode. A process listening
/// on the same port on another interface does not count.
pub fn owns_ports(pid: u32, protocol: &str, ports: &[u16]) -> bool {
    let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };
    let sockets: HashSet<_> = entries
        .flatten()
        .filter_map(|entry| {
            let link = fs::read_link(entry.path()).ok()?;
            let inode = link.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?;
            Some(inode.to_owned())
        })
        .collect();
    let address = match protocol {
        "tcp6" | "udp6" => "00000000000000000000000001000000",
        "tcp" | "udp" => "0100007F",
        _ => return false,
    };
    let state = if protocol.starts_with("udp") {
        "07"
    } else {
        "0A"
    };
    let Ok(table) = fs::read_to_string(format!("/proc/net/{protocol}")) else {
        return false;
    };
    let mut want: HashSet<_> = ports
        .iter()
        .map(|port| format!("{address}:{port:04X}"))
        .collect();
    for row in table.lines() {
        let mut fields = row.split_ascii_whitespace();
        let Some(addr) = fields.nth(1) else { continue };
        if fields.nth(1) == Some(state) && fields.nth(5).is_some_and(|n| sockets.contains(n)) {
            want.remove(addr);
            if want.is_empty() {
                return true;
            }
        }
    }
    want.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::TestDir;
    use std::net::{TcpListener, UdpSocket};
    use std::os::unix::net::UnixListener;

    #[test]
    fn exact_owner_and_address() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let any = TcpListener::bind("0.0.0.0:0")?;
        let dns = UdpSocket::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let pid = std::process::id();
        assert!(owns_ports(pid, "tcp", &[port]));
        assert!(!owns_ports(pid, "tcp", &[port, any.local_addr()?.port()]));
        assert!(!owns_ports(0, "tcp", &[port]));
        assert!(owns_ports(pid, "udp", &[dns.local_addr()?.port()]));
        Ok(())
    }

    #[test]
    fn only_decimal_child_pid() -> io::Result<()> {
        let dir = TestDir::new();
        let controller = Controller::new(dir.store.clone(), "ctl".into());
        let listener = UnixListener::bind(controller.store.path(CONTROL))?;
        let worker = std::thread::spawn(move || {
            for reply in ["0", "-1", "12\n", "1234"] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                assert_eq!(&byte, b"?");
                stream.write_all(reply.as_bytes()).unwrap();
            }
        });
        for _ in 0..3 {
            assert_eq!(controller.pid(), None);
        }
        assert_eq!(controller.pid(), Some(1234));
        worker.join().unwrap();
        Ok(())
    }
}
