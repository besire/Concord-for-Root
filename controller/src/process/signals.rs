//! A signal handler can only set a flag and wake poll. Keeping those actions
//! separate means a full pipe never loses stop or child-exit notifications.
//! There is one thread in this dedicated role and no other signal consumer.
use std::io::{self, PipeReader, PipeWriter, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

static WRITER: AtomicI32 = AtomicI32::new(-1);
static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn wake(sig: libc::c_int) {
    // SAFETY: libc's thread-local errno pointer is valid for this thread.
    // write is async-signal-safe and the private writer is nonblocking.
    unsafe {
        #[cfg(target_os = "android")]
        let errno = libc::__errno();
        #[cfg(target_os = "linux")]
        let errno = libc::__errno_location();
        let saved = *errno;
        if sig != libc::SIGCHLD {
            STOP.store(true, Ordering::Relaxed);
        }
        let fd = WRITER.load(Ordering::Relaxed);
        if fd >= 0 {
            libc::write(fd, (&1u8 as *const u8).cast(), 1);
        }
        *errno = saved;
    }
}

const SIGNALS: [libc::c_int; 3] = [libc::SIGCHLD, libc::SIGTERM, libc::SIGINT];

pub(super) struct Signals {
    read: PipeReader,
    _write: PipeWriter,
    previous: Vec<libc::sigaction>,
}

impl Signals {
    /// Install only in a just-execed supervisor, before starting children.
    pub(super) fn install() -> io::Result<Self> {
        let (read, write) = io::pipe()?;
        let fd = write.as_raw_fd();
        // SAFETY: the fd is owned here and FD_CLOEXEC is independent of
        // O_NONBLOCK. sigaction is fully initialized before registration.
        unsafe {
            if libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = wake as *const () as usize;
            action.sa_flags = libc::SA_NOCLDSTOP | libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);
            for sig in SIGNALS {
                libc::sigaddset(&mut action.sa_mask, sig);
            }
            let mut signals = Self {
                read,
                _write: write,
                previous: Vec::with_capacity(3),
            };
            STOP.store(false, Ordering::Relaxed);
            WRITER.store(fd, Ordering::Relaxed);
            for sig in SIGNALS {
                let mut old = std::mem::zeroed();
                if libc::sigaction(sig, &action, &mut old) < 0 {
                    return Err(io::Error::last_os_error());
                }
                signals.previous.push(old);
            }
            if libc::sigprocmask(libc::SIG_UNBLOCK, &action.sa_mask, std::ptr::null_mut()) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(signals)
        }
    }
    pub(super) fn fd(&self) -> RawFd {
        self.read.as_raw_fd()
    }
    pub(super) fn consume(&mut self) -> io::Result<bool> {
        if self.read.read(&mut [0; 256])? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(STOP.load(Ordering::Relaxed))
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        WRITER.store(-1, Ordering::Relaxed);
        for (sig, old) in SIGNALS.into_iter().zip(&self.previous) {
            // SAFETY: old was returned by sigaction for exactly this signal.
            unsafe {
                libc::sigaction(sig, old, std::ptr::null_mut());
            }
        }
    }
}
