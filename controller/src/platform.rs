//! Bounded invocations for profile validation and the network executor.
//! Drain both output pipes while feeding restore's stdin, including on Android
//! where spawning extra threads for each firewall operation is expensive.
use std::fs::{File, TryLockError};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::process::{Child, Command, Output, Stdio};
use std::sync::RwLock;
use std::time::{Duration, Instant};

// CLOEXEC takes effect only at exec. A concurrent launch can briefly hold
// another thread's *last* flock descriptor after that thread closed it.
// Synchronize only inside this process, never across controller roles. The
// handoff ends before waiting for readiness, child I/O or process exit.
static LAUNCH: RwLock<()> = RwLock::new(());

pub(crate) fn spawn(command: &mut Command) -> io::Result<Child> {
    let _launch = LAUNCH.read().unwrap_or_else(|e| e.into_inner());
    // On the pinned Linux stdlib posix_spawn may wake its parent before
    // close-on-exec has finished. A pre-exec hook selects std's fork path
    // with an exec-error pipe. Android service launches already have hooks.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: the hook deliberately performs no operations after fork.
        unsafe {
            command.pre_exec(|| Ok(()));
        }
    }
    command.spawn()
}

pub(crate) fn try_lock(file: &File) -> Result<(), TryLockError> {
    match file.try_lock() {
        Err(TryLockError::WouldBlock) => {
            // Do not wait for the lock owner. Exclude our fork-to-exec
            // windows while rechecking whether an owner is still present.
            let stable = LAUNCH.write().unwrap_or_else(|e| e.into_inner());
            let result = file.try_lock();
            drop(stable);
            // A Linux host embedding the controller may also posix_spawn
            // on another thread without going through spawn() above. Its
            // transient copy lasts until exec. One bounded recheck only
            // in a multithreaded host. A real owner or lingering copy must
            // still fail closed. No spin, shared unlock or idle timer.
            #[cfg(target_os = "linux")]
            if matches!(result, Err(TryLockError::WouldBlock))
                && std::fs::read_dir("/proc/self/task")
                    .is_ok_and(|mut tasks| tasks.nth(1).is_some())
            {
                std::thread::sleep(Duration::from_millis(10));
                return file.try_lock();
            }
            result
        }
        result => result,
    }
}

pub fn poll(fd: RawFd, events: i16) -> libc::pollfd {
    libc::pollfd {
        fd,
        events,
        revents: 0,
    }
}

pub fn wait(fds: &mut [libc::pollfd], timeout: Option<Duration>) -> io::Result<bool> {
    let start = Instant::now();
    loop {
        let ms = timeout.map_or(-1, |limit| {
            limit
                .saturating_sub(start.elapsed())
                .as_millis()
                .min(i32::MAX as u128) as i32
        });
        // SAFETY: poll only writes revents within this exclusively borrowed slice.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, ms) };
        if n >= 0 {
            return Ok(n > 0);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

fn communicate(child: &mut Child, mut input: &[u8], until: Instant) -> io::Result<Output> {
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let mut pipes = [
        poll(stdout.as_raw_fd(), libc::POLLIN),
        poll(stderr.as_raw_fd(), libc::POLLIN),
        poll(-1, libc::POLLOUT),
    ];
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut buf = [0; 16 * 1024];
    loop {
        let left = until
            .checked_duration_since(Instant::now())
            .ok_or(io::ErrorKind::TimedOut)?;
        if input.is_empty() {
            stdin = None;
        }
        pipes[2].fd = stdin.as_ref().map_or(-1, AsRawFd::as_raw_fd);
        if pipes.iter().all(|p| p.fd < 0) {
            if let Some(status) = child.try_wait()? {
                return Ok(Output {
                    status,
                    stdout: out,
                    stderr: err,
                });
            }
            std::thread::sleep(left.min(Duration::from_millis(1)));
            continue;
        }
        wait(&mut pipes, Some(left))?;
        for (i, (stream, dest)) in [
            (&mut stdout as &mut dyn Read, &mut out),
            (&mut stderr as &mut dyn Read, &mut err),
        ]
        .into_iter()
        .enumerate()
        {
            if pipes[i].revents != 0 {
                match stream.read(&mut buf) {
                    Ok(0) => pipes[i].fd = -1,
                    Ok(n) => dest.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
                    Err(e) => return Err(e),
                }
            }
        }
        if pipes[2].revents != 0
            && let Some(stream) = &mut stdin
        {
            // Keep blocking writes at or below PIPE_BUF after POLLOUT.
            match stream.write(&input[..input.len().min(4096)]) {
                Ok(n) => input = &input[n..],
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => stdin = None,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
                Err(e) => return Err(e),
            }
        }
    }
}

pub fn run(command: &mut Command, input: &[u8], timeout: Duration) -> io::Result<Output> {
    let until = Instant::now() + timeout;
    let mut child = spawn(
        command
            .stdin(if input.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )?;
    let result = communicate(&mut child, input, until);
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(test)]
mod launch_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_subprocess_io_and_timeout() -> io::Result<()> {
        let input = vec![b'a'; 1024 * 1024];
        let out = run(
            Command::new("sh").args(["-c", "printf diagnostic >&2; cat; exit 7"]),
            &input,
            Duration::from_secs(3),
        )?;
        assert_eq!(out.status.code(), Some(7));
        assert_eq!(out.stdout, input);
        assert_eq!(out.stderr, b"diagnostic");
        let e = run(
            Command::new("sleep").arg("5"),
            b"",
            Duration::from_millis(15),
        )
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        Ok(())
    }
}
