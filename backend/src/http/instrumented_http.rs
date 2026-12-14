//! Reqwest client that records outbound HTTP traffic to `ip_traffic_stats`.

use std::sync::Arc;

use reqwest::Client;
use url::Url;

use crate::services::ip_traffic::IpTrafficService;

#[derive(Clone)]
pub struct InstrumentedHttpClient {
    inner: Client,
    traffic: Arc<IpTrafficService>,
}

impl InstrumentedHttpClient {
    pub fn new(traffic: Arc<IpTrafficService>) -> Self {
        Self {
            inner: Client::new(),
            traffic,
        }
    }

    pub fn get(&self, url: impl AsRef<str>) -> InstrumentedRequest {
        InstrumentedRequest {
            inner: self.inner.get(url.as_ref().to_string()),
            traffic: Arc::clone(&self.traffic),
            url: url.as_ref().to_string(),
            method_bytes: 0u64,
        }
    }
}

pub struct InstrumentedRequest {
    inner: reqwest::RequestBuilder,
    traffic: Arc<IpTrafficService>,
    url: String,
    method_bytes: u64,
}

impl InstrumentedRequest {
    pub async fn send(self) -> Result<reqwest::Response, reqwest::Error> {
        let peer = peer_key_from_url(&self.url);
        let resp = self.inner.send().await?;
        let response_bytes = resp.content_length().unwrap_or(0);
        self.traffic.spawn_record_external_outbound(
            peer,
            self.method_bytes,
            response_bytes,
        );
        Ok(resp)
    }

    pub async fn json<T: serde::de::DeserializeOwned>(self) -> Result<T, reqwest::Error> {
        let peer = peer_key_from_url(&self.url);
        let resp = self.inner.send().await?;
        let response_bytes = resp.content_length().unwrap_or(0);
        self.traffic.spawn_record_external_outbound(
            peer,
            self.method_bytes,
            response_bytes,
        );
        resp.json().await
    }
}

fn peer_key_from_url(url: &str) -> String {
    Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "unknown".to_string())
}
