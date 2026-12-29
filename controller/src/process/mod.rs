//! Process primitives. The single-threaded supervisor creates and reaps both
//! children. No runtime, shell or restart timer is involved in steady state.
use crate::{Controller, platform, recovery::SUPERVISOR_LOCK, store::Store};
use std::fs::File;
use std::io::{self, PipeWriter, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

#[cfg(any(target_os = "android", test))]
fn cgroup_mount_points(mounts: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for line in mounts.lines() {
        let mut fields = line.split_ascii_whitespace();
        let (_, Some(mount), Some(fstype)) = (fields.next(), fields.next(), fields.next()) else {
            continue;
        };
        if matches!(fstype, "cgroup" | "cgroup2") && !out.contains(&mount) {
            out.push(mount);
        }
    }
    out
}

/// Escape the invoking Android manager app's cgroup v2 freezer and v1
/// memory/cpu/blkio/cpuset throttling hierarchies before spawning daemon
/// children, so backgrounding the manager never freezes Concord or guardian.
#[cfg(target_os = "android")]
pub(super) fn detach_cgroups() {
    let pid = format!("{}\n", std::process::id());
    if let Ok(mounts) = std::fs::read_to_string("/proc/mounts") {
        for mount in cgroup_mount_points(&mounts) {
            if std::fs::write(std::path::Path::new(mount).join("cgroup.procs"), &pid).is_err() {
                eprintln!("warn: cannot move to {mount}");
            }
        }
    }
    if std::fs::read_to_string("/proc/self/cgroup").is_ok_and(|s| s.contains("/apps/uid_")) {
        eprintln!("warn: supervisor remains in app freezer");
    }
    if let Ok(text) = std::fs::read_to_string("/proc/self/oom_score_adj")
        && text.trim().parse::<i32>().is_ok_and(|score| score > 0)
    {
        let _ = std::fs::write("/proc/self/oom_score_adj", "0\n");
    }
}

#[cfg(not(target_os = "android"))]
pub(super) fn detach_cgroups() {}

fn silent(ctl: &Controller, role: &str) -> Command {
    let mut cmd = Command::new(&ctl.exe);
    cmd.current_dir(&ctl.store.root)
        .arg(role)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

fn session() -> io::Result<()> {
    // SAFETY: no pointers, asynchronous-signal-safe after fork.
    if unsafe { libc::setsid() } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn spawn_supervisor(ctl: &Controller) -> io::Result<Child> {
    let mut cmd = silent(ctl, "supervise");
    // SAFETY: the hook only calls setsid.
    unsafe {
        cmd.pre_exec(session);
    }
    platform::spawn(&mut cmd)
}

pub fn spawn_core(ctl: &Controller) -> io::Result<Child> {
    let mut cmd = Command::new(&ctl.core);
    cmd.current_dir(&ctl.store.root)
        .args(["run", "-c", "startup.yaml", "-d", "runtime"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let parent = std::process::id() as libc::pid_t;
    // SAFETY: the child uses only raw syscalls and captured integers. Check
    // for parent death before prctl could arm its signal, too. The thread
    // that spawns Concord remains alive until wait has reaped it.
    unsafe {
        cmd.pre_exec(move || {
            #[cfg(target_os = "android")]
            if libc::setgroups(1, &3005) != 0 || libc::setgid(3005) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
    platform::spawn(&mut cmd)
}

fn duplicate(fd: &impl AsRawFd) -> io::Result<File> {
    // Keep both sources above fd 4 so the two dup2 calls cannot collide.
    // SAFETY: fcntl returns a new owned descriptor on success.
    unsafe {
        let copy = libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 5);
        if copy < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(File::from_raw_fd(copy))
    }
}

/// PRoot translates open but older variants miss statx for a virtual path.
/// Fall back to an open directory anchor in that case. The returned file
/// must live for this invocation and stay clear of the guardian protocol.
#[cfg(target_os = "linux")]
pub fn host_root(exe: &std::path::Path) -> (Store, Option<File>) {
    if let Some(base) = exe.parent()
        && !base.is_dir()
        && let Ok(dir) = File::open(base).and_then(|fd| duplicate(&fd))
    {
        let path = format!("/proc/self/fd/{}/test-state", dir.as_raw_fd());
        return (Store::new(path), Some(dir));
    }
    (Store::new(exe.with_file_name("test-state")), None)
}

pub struct Guardian {
    pipe: PipeWriter,
    child: Child,
}

impl Guardian {
    pub fn arm(ctl: &Controller, lock: &File) -> io::Result<Self> {
        let (input, pipe) = io::pipe()?;
        let (mut reply, ack) = io::pipe()?;
        let mut cmd = silent(ctl, "guardian");
        cmd.stdin(input);
        let generation = duplicate(lock)?;
        let acknowledgement = duplicate(&ack)?;
        drop(ack);
        // SAFETY: the pre-exec callback owns both source descriptors and uses
        // only setsid and dup2. Only fd 3 and fd 4 survive exec in addition
        // to the standard streams. The supervisor keeps the sole writer.
        unsafe {
            cmd.pre_exec(move || {
                session()?;
                if libc::dup2(generation.as_raw_fd(), 3) < 0
                    || libc::dup2(acknowledgement.as_raw_fd(), 4) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = platform::spawn(&mut cmd)?;
        drop(cmd);
        let mut fds = [platform::poll(reply.as_raw_fd(), libc::POLLIN)];
        let mut byte = [0];
        if !platform::wait(&mut fds, Some(Duration::from_secs(3))).unwrap_or(false)
            || reply.read_exact(&mut byte).is_err()
            || byte[0] != b'!'
        {
            let _ = child.kill();
            drop(pipe);
            let _ = child.wait();
            return Err(io::Error::other("恢复进程握手失败"));
        }
        Ok(Self { pipe, child })
    }

    pub fn exited(&mut self) -> bool {
        !matches!(self.child.try_wait(), Ok(None))
    }

    pub fn finish(mut self, reason: u8) {
        let _ = self.pipe.write_all(&[reason]);
        drop(self.pipe);
        if reason == b'x' {
            let _ = self.child.wait();
        }
    }
}

/// Only used at the start of the guardian role before opening other files.
/// An ordinary invocation of "ctl guardian" has neither inherited descriptor.
pub fn receive(store: &Store) -> Option<(File, u8)> {
    // SAFETY: fcntl validates the descriptor before it becomes owned. Do not
    // accept a same-named file from an older installation or another inode.
    let lock = unsafe {
        if libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
            return None;
        }
        File::from_raw_fd(3)
    };
    let got = lock.metadata().ok()?;
    let want = store.path(SUPERVISOR_LOCK).metadata().ok()?;
    if (got.dev(), got.ino()) != (want.dev(), want.ino()) {
        return None;
    }
    // SAFETY: the parent transfers ownership of fd 4 through exec. If the
    // reader disappeared, EPIPE still leads to the independent cleanup path.
    unsafe {
        if libc::fcntl(4, libc::F_GETFD) >= 0 {
            let mut ack = File::from_raw_fd(4);
            let _ = ack.write_all(b"!");
        }
    }
    let mut reason = [0];
    let _ = io::stdin().read_exact(&mut reason);
    (reason[0] != b'x').then_some((lock, reason[0]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::TestDir;
    #[test]
    fn correct_generation_survives_duplicate_and_child_failure() -> anyhow::Result<()> {
        let dir = TestDir::new();
        let lock = dir.store.lock(SUPERVISOR_LOCK)?;
        let spare = duplicate(&lock)?;
        assert!(spare.as_raw_fd() >= 5);
        assert_eq!(lock.metadata()?.ino(), spare.metadata()?.ino());
        let ctl = Controller::new(dir.store.clone(), "/bin/false".into());
        assert!(Guardian::arm(&ctl, &lock).is_err());
        drop(lock);
        assert!(dir.store.try_lock(SUPERVISOR_LOCK)?.is_none());
        drop(spare);
        assert!(dir.store.try_lock(SUPERVISOR_LOCK)?.is_some());
        Ok(())
    }

    #[test]
    fn cgroup_mounts_extracts_all_v1_and_v2_hierarchies() {
        let mounts = "\
tmpfs /dev tmpfs rw 0 0
none /dev/blkio cgroup rw,blkio 0 0
none /sys/fs/cgroup cgroup2 rw,memory_recursiveprot 0 0
none /dev/cpuctl cgroup rw,cpu 0 0
none /dev/cpuset cgroup rw,cpuset 0 0
none /dev/memcg cgroup rw,memory 0 0
none /sys/fs/cgroup cgroup2 rw 0 0
";
        assert_eq!(
            cgroup_mount_points(mounts),
            [
                "/dev/blkio",
                "/sys/fs/cgroup",
                "/dev/cpuctl",
                "/dev/cpuset",
                "/dev/memcg"
            ]
        );
    }
}
mod monitor;
mod signals;
