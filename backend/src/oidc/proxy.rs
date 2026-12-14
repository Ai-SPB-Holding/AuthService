use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::http::instrumented_http::InstrumentedHttpClient;
use crate::services::errors::AppError;
use crate::services::ip_traffic::IpTrafficService;

#[derive(Clone)]
pub struct OidcProxy {
    client: InstrumentedHttpClient,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
}

impl OidcProxy {
    pub fn new(traffic: Arc<IpTrafficService>) -> Self {
        Self {
            client: InstrumentedHttpClient::new(traffic),
        }
    }

    pub async fn fetch_metadata(&self, metadata_url: &str) -> Result<OidcMetadata, AppError> {
        self.client
            .get(metadata_url)
            .json::<OidcMetadata>()
            .await
            .map_err(|e| AppError::Internal(format!("oidc metadata fetch failed: {e}")))
    }
}
