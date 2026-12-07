use std::time::{Duration, SystemTime};

use reqwest::{header, Client, Response, StatusCode, Url};
use tokio::{
    sync::{watch, Mutex},
    time::{sleep_until, Instant},
};

use super::nvd::{Window, PAGE_SIZE};
use crate::contracts::CommandErrorCode as Error;

const MAX_BODY: usize = 8 * 1024 * 1024;
const MAX_NVD_BODY: usize = 32 * 1024 * 1024;
const MAX_RETRY_DELAY: Duration = Duration::from_secs(15);
const NVD_INTERVAL: Duration = Duration::from_secs(6);

pub(crate) enum FeedEndpoint<'a> {
    CisaKev,
    Nvd {
        window: &'a Window,
        offset: u32,
        key: Option<&'a header::HeaderValue>,
    },
}

impl FeedEndpoint<'_> {
    fn url(&self) -> Result<Url, Error> {
        let url = match self {
            Self::CisaKev => "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            Self::Nvd { .. } => "https://services.nvd.nist.gov/rest/json/cves/2.0",
        };
        let mut url = Url::parse(url).map_err(|_| Error::Unavailable)?;
        if let Self::Nvd { window, offset, .. } = self {
            let (start, end) = window.request_dates()?;
            url.query_pairs_mut()
                .append_pair("lastModStartDate", &start)
                .append_pair("lastModEndDate", &end)
                .append_pair("startIndex", &offset.to_string())
                .append_pair("resultsPerPage", &PAGE_SIZE.to_string());
        }
        Ok(url)
    }
}

pub(crate) enum FeedResponse {
    NotModified,
    Snapshot {
        etag: Option<String>,
        bytes: Vec<u8>,
    },
}

pub(crate) struct FeedHttp(Client, NvdLimiter);

#[derive(Default)]
struct NvdLimiter(Mutex<Option<Instant>>);

impl NvdLimiter {
    async fn wait(&self) -> Result<(), Error> {
        loop {
            let mut next = self.0.lock().await;
            let now = Instant::now();
            let Some(instant) = next.filter(|deadline| *deadline > now) else {
                *next = Some(now + NVD_INTERVAL);
                return Ok(());
            };
            if instant - now > MAX_RETRY_DELAY {
                return Err(Error::FeedRateLimited);
            }
            drop(next);
            sleep_until(instant).await;
        }
    }

    async fn defer(&self, delay: Duration) {
        let mut next = self.0.lock().await;
        let now = Instant::now();
        let until = now
            .checked_add(delay)
            .unwrap_or(now + Duration::from_secs(86_400));
        *next = Some(next.map_or(until, |current| current.max(until)));
    }
}

impl FeedHttp {
    pub fn new() -> Result<Self, Error> {
        Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(20))
            .user_agent("VulnPulse/0.1 (catalog feeds)")
            .build()
            .map(|client| Self(client, NvdLimiter::default()))
            .map_err(|_| Error::Unavailable)
    }

    pub async fn get(
        &self,
        endpoint: FeedEndpoint<'_>,
        etag: Option<&str>,
        mut enabled: watch::Receiver<bool>,
        mut cancel: watch::Receiver<bool>,
    ) -> Result<FeedResponse, Error> {
        if !*enabled.borrow() || enabled.has_changed().unwrap_or(true) {
            return Err(Error::NetworkDisabled);
        }
        if *cancel.borrow() {
            return Err(Error::ImportCancelled);
        }
        let url = endpoint.url()?;
        let nvd = matches!(endpoint, FeedEndpoint::Nvd { .. });
        let key = match endpoint {
            FeedEndpoint::Nvd { key, .. } => key,
            FeedEndpoint::CisaKev => None,
        };
        tokio::select! {
            biased;
            _ = enabled.changed() => Err(Error::NetworkDisabled),
            _ = cancel.changed() => Err(Error::ImportCancelled),
            response = self.download(url.as_str(), etag, nvd, key) => response,
        }
    }

    async fn download(
        &self,
        url: &str,
        etag: Option<&str>,
        nvd: bool,
        key: Option<&header::HeaderValue>,
    ) -> Result<FeedResponse, Error> {
        for attempt in 0..3 {
            if nvd {
                self.1.wait().await?;
            }
            let mut request = self.0.get(url).header(header::ACCEPT, "application/json");
            if let Some(key) = key {
                request = request.header("apikey", key.clone());
            }
            if let Some(etag) = etag {
                request = request.header(header::IF_NONE_MATCH, etag);
            }
            let response = request.send().await.map_err(transport)?;
            match response.status() {
                StatusCode::OK => {
                    return read_body(response, if nvd { MAX_NVD_BODY } else { MAX_BODY }).await
                }
                StatusCode::NOT_MODIFIED if etag.is_some() => return Ok(FeedResponse::NotModified),
                status if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() => {
                    let error = if status == StatusCode::TOO_MANY_REQUESTS {
                        Error::FeedRateLimited
                    } else {
                        Error::FeedUnavailable
                    };
                    let delay = retry_delay(response.headers(), SystemTime::now())
                        .unwrap_or(Duration::from_secs(1 << attempt));
                    if nvd && status == StatusCode::TOO_MANY_REQUESTS {
                        self.1.defer(delay).await;
                    }
                    if attempt == 2 || delay > MAX_RETRY_DELAY {
                        return Err(error);
                    }
                    drop(response);
                    tokio::time::sleep(delay).await;
                }
                _ => return Err(Error::FeedUnavailable),
            }
        }
        Err(Error::FeedUnavailable)
    }
}

async fn read_body(mut response: Response, limit: usize) -> Result<FeedResponse, Error> {
    if response
        .content_length()
        .is_some_and(|len| len > limit as u64)
    {
        return Err(Error::FeedLimit);
    }
    let etag = response
        .headers()
        .get(header::ETAG)
        .and_then(|value| value.to_str().ok())
        .filter(|value| {
            value.len() <= 256
                && (value.starts_with('"') || value.starts_with("W/\""))
                && value.ends_with('"')
        })
        .map(str::to_owned);
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(transport)? {
        if chunk.len() > limit - bytes.len() {
            return Err(Error::FeedLimit);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(FeedResponse::Snapshot { etag, bytes })
}

fn transport(error: reqwest::Error) -> Error {
    if error.is_timeout() {
        Error::FeedTimeout
    } else {
        Error::FeedUnavailable
    }
}

fn retry_delay(headers: &header::HeaderMap, now: SystemTime) -> Option<Duration> {
    let value = headers.get(header::RETRY_AFTER)?.to_str().ok()?;
    value
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
        .or_else(|| {
            let time = httpdate::parse_http_date(value).ok()?;
            Some(time.duration_since(now).unwrap_or_default())
        })
}

#[cfg(test)]
mod tests {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        thread,
    };

    use super::*;

    fn serve(responses: &[&'static str]) -> (String, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let responses = responses.to_vec();
        let server = thread::spawn(move || {
            responses
                .into_iter()
                .map(|response| {
                    let (mut socket, _) = listener.accept().unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    let mut reader = BufReader::new(&socket);
                    let mut request = String::new();
                    loop {
                        let mut line = String::new();
                        let read = reader.read_line(&mut line).unwrap();
                        if read == 0 || line == "\r\n" {
                            break;
                        }
                        request.push_str(&line);
                    }
                    socket.write_all(response.as_bytes()).unwrap();
                    request
                })
                .collect()
        });
        (format!("http://{address}/fixture"), server)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn offline_or_cancelled_gate_prevents_request() {
        let client = FeedHttp::new().unwrap();
        let (network, offline) = watch::channel(false);
        let (cancel, signal) = watch::channel(false);
        assert_eq!(
            client
                .get(FeedEndpoint::CisaKev, None, offline, signal)
                .await
                .err(),
            Some(Error::NetworkDisabled)
        );
        network.send_replace(true);
        cancel.send_replace(true);
        assert_eq!(
            client
                .get(
                    FeedEndpoint::CisaKev,
                    None,
                    network.subscribe(),
                    cancel.subscribe()
                )
                .await
                .err(),
            Some(Error::ImportCancelled)
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn retries_429_and_accepts_304_only_with_a_cursor() {
        let (url, server) = serve(&[
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n",
        ]);
        let client = FeedHttp(
            Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(3))
                .build()
                .unwrap(),
            NvdLimiter::default(),
        );
        assert!(matches!(
            client
                .download(&url, Some("\"fixture\""), false, None)
                .await,
            Ok(FeedResponse::NotModified)
        ));
        assert_eq!(
            client.download(&url, None, false, None).await.err(),
            Some(Error::FeedUnavailable)
        );
        let requests = server.join().unwrap();
        assert_eq!(
            requests
                .iter()
                .filter(|value| value.contains("if-none-match: \"fixture\""))
                .count(),
            2
        );
        let mut headers = header::HeaderMap::new();
        headers.insert(
            header::RETRY_AFTER,
            "Thu, 01 Jan 1970 00:00:02 GMT".parse().unwrap(),
        );
        assert_eq!(
            retry_delay(&headers, SystemTime::UNIX_EPOCH),
            Some(Duration::from_secs(2))
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sends_the_nvd_key_as_a_header_and_keeps_other_requests_public() {
        const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let (url, server) = serve(&[OK, OK]);
        let client = FeedHttp(
            Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(3))
                .build()
                .unwrap(),
            NvdLimiter::default(),
        );
        let mut key = header::HeaderValue::from_static("fixture-nvd-key");
        key.set_sensitive(true);
        client.download(&url, None, true, Some(&key)).await.unwrap();
        client.download(&url, None, false, None).await.unwrap();
        let requests = server.join().unwrap();
        assert_eq!(requests[0].lines().next(), Some("GET /fixture HTTP/1.1"));
        assert!(requests[0].contains("apikey: fixture-nvd-key\r\n"));
        assert!(!requests[1].contains("apikey"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn limits_chunked_body_even_without_content_length() {
        let (url, server) = serve(&[
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nbody\r\n0\r\n\r\n",
        ]);
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        assert_eq!(
            read_body(client.get(url).send().await.unwrap(), 3)
                .await
                .err(),
            Some(Error::FeedLimit)
        );
        server.join().unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_request_timeout_returns_a_structured_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/fixture", listener.local_addr().unwrap());
        let client = FeedHttp(
            Client::builder()
                .no_proxy()
                .timeout(Duration::from_millis(200))
                .build()
                .unwrap(),
            NvdLimiter::default(),
        );
        assert_eq!(
            client.download(&url, None, false, None).await.err(),
            Some(Error::FeedTimeout)
        );
    }
}
