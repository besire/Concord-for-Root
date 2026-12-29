//! One executable, also used for the two detached service roles.
use concord_control::{Controller, wire::json_bytes};
use serde_json::json;
use std::{
    env,
    io::{self, Write},
    process::ExitCode,
};

fn main() -> ExitCode {
    // SAFETY: set the process-wide mask before opening files or forking.
    unsafe {
        libc::umask(0o077);
    }
    let Ok(exe) = env::current_exe() else {
        return ExitCode::from(2);
    };
    let mut args = env::args_os().skip(1);
    let Some(action) = args.next() else {
        return ExitCode::from(2);
    };
    let action = action.to_string_lossy();
    let key = args.next();
    if args.next().is_some() || key.is_some() && !matches!(action.as_ref(), "watch" | "unwatch") {
        return ExitCode::from(2);
    }
    #[cfg(target_os = "android")]
    let store = concord_control::store::Store::new("/data/adb/concord_root");
    #[cfg(target_os = "linux")]
    let (store, _anchor) = concord_control::process::host_root(&exe);
    let mut ctl = Controller::new(store, exe);
    let result = match ctl.store.init() {
        Err(e) => Err(e),
        Ok(()) => {
            if let Some(key) = key {
                return ExitCode::from(
                    ctl.watch(&key.to_string_lossy(), action == "unwatch")
                        .is_err() as u8,
                );
            }
            match action.as_ref() {
                "supervise" => {
                    let _ = ctl.supervise();
                    return ExitCode::SUCCESS;
                }
                "guardian" => {
                    let _ = ctl.guard_supervisor();
                    return ExitCode::SUCCESS;
                }
                _ => ctl.run(&action, io::stdin().lock()),
            }
        }
    };
    let code = ExitCode::from(result.is_err() as u8);
    let reply = result.unwrap_or_else(|e| json!({"error":e.to_string()}));
    let mut line = json_bytes(&reply);
    line.push(b'\n');
    let _ = io::stdout().lock().write_all(&line);
    code
}
