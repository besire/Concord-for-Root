//! HTTPS subscriptions and user-requested site checks. All TLS errors are
//! translated at the boundary. Host names and URLs can contain private data.
mod schedule;

use crate::{
    MAX_INPUT,
    http::{self, Response, Socket},
    uri::{self, Usage},
};
use anyhow::{Result, anyhow, ensure};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use url::{Position, Url};

const DNS_FAILED: &str = "订阅域名解析失败，请检查地址拼写或更换 DNS";
const CONNECT_FAILED: &str = "订阅连接失败或超时，请切换网络或更换代理节点后重试";
const CERT_FAILED: &str = "订阅证书验证失败，请检查系统时间，时间正确时请联系订阅提供方";
const FAILED: &str = "下载失败，请检查网络或导入本地文件";
const BAD_URL: &str = "请输入有效的 HTTPS 订阅地址";
const TOO_BIG: &str = "下载不完整或超过 2 MiB";

// The frozen clients use the first readable CA bundle plus every configured
// CA directory. A nonempty override replaces only its own list. In particular,
// /system may already expose the platform's active (mounted) trust store.
const BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];
const DIRECTORIES: &[&str] = &[
    "/etc/ssl/certs",
    "/etc/pki/tls/certs",
    #[cfg(target_os = "android")]
    "/system/etc/security/cacerts",
    #[cfg(target_os = "android")]
    "/data/misc/keychain/certs-added",
];

fn add_pem(roots: &mut RootCertStore, data: &[u8]) {
    roots.add_parsable_certificates(CertificateDer::pem_slice_iter(data).flatten());
}

fn add_file(roots: &mut RootCertStore, path: &Path) {
    if let Ok(data) = fs::read(path) {
        add_pem(roots, &data);
    }
}

fn add_directory(roots: &mut RootCertStore, directory: &Path) {
    let Ok(files) = fs::read_dir(directory) else {
        return;
    };
    for entry in files.flatten() {
        let path = entry.path();
        // Don't parse a directory's own certificates again via their hash links.
        if entry.file_type().is_ok_and(|t| t.is_symlink())
            && fs::read_link(&path).is_ok_and(|target| target.parent() == Some(Path::new("")))
        {
            continue;
        }
        if path.is_file() {
            add_file(roots, &path);
        }
    }
}

pub fn trust() -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    let setting = |name| std::env::var_os(name).filter(|s| !s.is_empty());
    let bundle = match setting("SSL_CERT_FILE") {
        Some(path) => fs::read(path).ok(),
        None => BUNDLES.iter().find_map(|path| fs::read(path).ok()),
    };
    if let Some(data) = bundle {
        add_pem(&mut roots, &data);
    }
    if let Some(dirs) = setting("SSL_CERT_DIR") {
        for dir in std::env::split_paths(&dirs) {
            add_directory(&mut roots, &dir);
        }
    } else {
        for dir in DIRECTORIES {
            add_directory(&mut roots, Path::new(dir));
        }
    }
    ensure!(!roots.is_empty(), CERT_FAILED);
    Ok(Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

fn hostname(url: &Url) -> Result<&str> {
    Ok(url
        .host_str()
        .ok_or_else(|| anyhow!(BAD_URL))?
        .trim_matches(['[', ']']))
}

pub fn get(
    socket: Socket,
    url: &Url,
    agent: &str,
    tls: Arc<ClientConfig>,
) -> Result<Response<'static>> {
    let server_name = ServerName::try_from(hostname(url)?.to_owned())?;
    let connection = ClientConnection::new(tls, server_name)?;
    let host = &url[Position::BeforeHost..Position::AfterPort];
    let path = &url[Position::BeforePath..Position::AfterQuery];
    http::exchange(
        StreamOwned::new(connection, socket),
        "GET",
        host,
        path,
        &[("Connection", "close"), ("User-Agent", agent)],
        &[],
    )
}

fn parse(link: &str, base: Option<&Url>) -> Result<Url> {
    let link = link.trim();
    let usage = if base.is_some() {
        Usage::Redirect
    } else {
        Usage::Subscription
    };
    ensure!(uri::valid(link, usage), BAD_URL);
    // Preserve a literal path backslash as data rather than letting the URL
    // parser turn it into a path separator. The authority was checked above.
    let boundary = link.find(['?', '#']).unwrap_or(link.len());
    let encoded;
    let link = if link[..boundary].contains('\\') {
        encoded = link[..boundary].replace('\\', "%5C") + &link[boundary..];
        &encoded
    } else {
        link
    };
    let url = Url::options()
        .base_url(base)
        .parse(link)
        .map_err(|_| anyhow!(FAILED))?;
    ensure!(
        url.scheme() == "https"
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none(),
        BAD_URL
    );
    Ok(url)
}

pub fn fetch(link: &str, agent: &str) -> Result<(Vec<u8>, String)> {
    let url = parse(link, None)?;
    let until = Instant::now() + Duration::from_secs(20);
    download(url, agent, until, trust()?)
}

fn download(
    url: Url,
    agent: &str,
    until: Instant,
    tls: Arc<ClientConfig>,
) -> Result<(Vec<u8>, String)> {
    download_using(url, agent, until, tls, Socket::resolve)
}

pub(crate) fn via_current(
    ctl: &crate::Controller,
    pid: u32,
    link: &str,
    agent: &str,
) -> Result<(Vec<u8>, String)> {
    let url = parse(link, None)?;
    let until = Instant::now() + Duration::from_secs(20);
    let roots = trust()?;
    download_using(url, agent, until, roots, |host, port, end| {
        ctl.subscription_socket(pid, host, port, end)
    })
}

fn download_using(
    mut url: Url,
    agent: &str,
    until: Instant,
    tls: Arc<ClientConfig>,
    connect: impl Fn(&str, u16, Instant) -> Result<Socket>,
) -> Result<(Vec<u8>, String)> {
    let agent = if agent.is_empty() {
        "Clash.Meta"
    } else {
        agent
    };
    for hop in 0..=4 {
        let exchange = || {
            let socket = connect(hostname(&url)?, url.port().unwrap_or(443), until)?;
            get(socket, &url, agent, tls.clone())
        };
        let response = exchange().map_err(|error| {
            if let Some(e) = error.downcast_ref::<io::Error>() {
                if e.kind() == io::ErrorKind::NotFound {
                    return anyhow!(DNS_FAILED);
                }
                if matches!(
                    e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()),
                    Some(
                        rustls::Error::InvalidCertificate(_)
                            | rustls::Error::NoCertificatesPresented
                    )
                ) {
                    return anyhow!(CERT_FAILED);
                }
            }
            anyhow!(CONNECT_FAILED)
        })?;
        if matches!(response.status, 301 | 302 | 303 | 307 | 308)
            && let Some(to) = &response.location
            && !to.is_empty()
        {
            ensure!(hop < 4, FAILED);
            url = parse(to, Some(&url)).map_err(|_| anyhow!(FAILED))?;
            continue;
        }
        ensure!(response.status == 200, "订阅服务器返回 {}", response.status);
        let mut data = Vec::new();
        response
            .body
            .take((MAX_INPUT + 1) as u64)
            .read_to_end(&mut data)
            .map_err(|e| match e.kind() {
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => anyhow!(CONNECT_FAILED),
                _ => anyhow!(TOO_BIG),
            })?;
        ensure!(data.len() <= MAX_INPUT, TOO_BIG);
        return Ok((data, response.quota));
    }
    Err(anyhow!(FAILED))
}

#[cfg(test)]
mod schemes {
    use super::*;
    #[test]
    fn download_scheme() {
        for s in [
            "http://localhost",
            "file:///etc/passwd",
            "https://",
            "https://user@example.invalid/",
            "https://@example.invalid/",
            "https:///example.invalid/path",
        ] {
            let error = fetch(s, "").unwrap_err().to_string();
            assert_eq!(error, BAD_URL);
            assert!(!error.contains(s));
        }
        let url = parse("https://127.0.0.1:3443/a/x", None).unwrap();
        assert_eq!(
            parse("../b", Some(&url)).unwrap().as_str(),
            "https://127.0.0.1:3443/b"
        );
        assert!(parse("//user@test.invalid", Some(&url)).is_err());
        assert!(parse("http://example.invalid", Some(&url)).is_err());
    }
}

#[cfg(test)]
mod tests;
