use super::*;
use crate::store::TestDir;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

struct Origin {
    process: Child,
    base: String,
    tls: Arc<ClientConfig>,
    _directory: TestDir,
}

impl Origin {
    fn start() -> Result<Self> {
        let directory = TestDir::new();
        let mut process = Command::new("python3")
            .args(["-B", "../tools/subscription_fixture.py"])
            .arg(&directory.store.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut base = String::new();
        BufReader::new(process.stdout.as_mut().unwrap()).read_line(&mut base)?;
        if !base.starts_with("https://127.0.0.1:") {
            let _ = process.kill();
            anyhow::bail!("TLS origin failed to start: {}", process.wait()?);
        }
        let mut roots = RootCertStore::empty();
        add_file(&mut roots, &directory.store.path("ca.pem"));
        let tls = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        Ok(Self {
            process,
            base: base.trim().into(),
            tls,
            _directory: directory,
        })
    }

    fn read(&self, path: &str) -> Result<Vec<u8>> {
        let url = parse(&format!("{}{path}", self.base), None)?;
        let until = Instant::now() + Duration::from_secs(20);
        Ok(download(url, "", until, self.tls.clone())?.0)
    }
}

impl Drop for Origin {
    fn drop(&mut self) {
        drop(self.process.stdin.take());
        let result = self.process.wait();
        if !std::thread::panicking() {
            assert!(result.unwrap().success());
        }
    }
}

#[test]
fn local_https() -> Result<()> {
    let origin = Origin::start()?;
    assert_eq!(
        fetch(&format!("{}/ok", origin.base), "")
            .unwrap_err()
            .to_string(),
        CERT_FAILED
    );
    let url = parse(&origin.base, None)?;
    assert_eq!(
        download(url, "", Instant::now(), origin.tls.clone())
            .unwrap_err()
            .to_string(),
        CONNECT_FAILED
    );
    for path in ["/redirect", "/ok"] {
        assert_eq!(origin.read(path)?, b"valid data");
    }
    for path in ["/loop", "/downgrade", "/large", "/missing"] {
        let error = origin.read(&format!("{path}?key=dummy-token")).unwrap_err();
        assert!(!error.to_string().contains("dummy-token"));
    }
    Ok(())
}
mod lifecycle;
