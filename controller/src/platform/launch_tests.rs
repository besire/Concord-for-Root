use super::*;
use crate::{recovery::SUPERVISOR_LOCK, store::TestDir};
use std::os::unix::process::CommandExt;
use std::sync::mpsc;
use std::thread;

#[test]
fn wait_for_concurrent_exec_before_deciding_a_generation_is_alive() -> anyhow::Result<()> {
    let dir = TestDir::new();
    let store = &dir.store;
    let owner = store.lock(SUPERVISOR_LOCK)?;
    let (mut arrived, signal) = io::pipe()?;
    let (release, mut resume) = io::pipe()?;
    let mut command = Command::new("/bin/true");
    // Pause an unrelated child after fork. It still has the old descriptor,
    // although the parent will drop its last copy while the child is here.
    // SAFETY: only poll, read and write on private pipes before exec. The
    // timeout also bounds cleanup if the test parent aborts mid-protocol.
    unsafe {
        command.pre_exec(move || {
            let mut byte = 1u8;
            let mut wait = poll(release.as_raw_fd(), libc::POLLIN);
            if libc::write(signal.as_raw_fd(), (&raw const byte).cast(), 1) != 1
                || libc::poll(&mut wait, 1, 3000) != 1
                || libc::read(release.as_raw_fd(), (&raw mut byte).cast(), 1) != 1
            {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            Ok(())
        });
    }
    let child = thread::spawn(move || spawn(&mut command)?.wait());
    arrived.read_exact(&mut [0])?;
    drop(owner);
    assert!(matches!(
        store.lock_file(SUPERVISOR_LOCK)?.try_lock(),
        Err(TryLockError::WouldBlock)
    ));
    thread::scope(|scope| -> anyhow::Result<()> {
        let (send, recv) = mpsc::sync_channel(1);
        scope.spawn(move || {
            send.send(store.try_lock(SUPERVISOR_LOCK)).unwrap();
        });
        assert!(matches!(
            recv.recv_timeout(Duration::from_millis(30)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        resume.write_all(&[1])?;
        assert!(recv.recv_timeout(Duration::from_secs(3))??.is_some());
        Ok(())
    })?;
    assert!(child.join().unwrap()?.success());
    Ok(())
}
