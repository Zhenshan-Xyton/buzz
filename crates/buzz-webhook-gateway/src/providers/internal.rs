//! Internal services sign the raw webhook body with a v1 HMAC.
use super::{
    hmac_signature, valid_delivery_id, ProviderAdapter, SecretPolicy, Verified, VerifyError,
};
use crate::store::Provider;
use axum::http::HeaderMap;
use chrono::{DateTime, Duration, Utc};

const SIGNATURE_HEADER: &str = "x-internal-signature";
const EVENT_ID_FIELD: &str = "event_id";

/// Internal services identify a delivery by its top-level `event_id`.
pub struct InternalProvider;

impl ProviderAdapter for InternalProvider {
    fn provider(&self) -> Provider {
        Provider::Internal
    }

    fn secret_policy(&self) -> SecretPolicy {
        SecretPolicy::Optional
    }

    fn verify(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        secrets: &[Vec<u8>],
        _now: DateTime<Utc>,
        _tolerance: Duration,
    ) -> Result<Verified, VerifyError> {
        hmac_signature::verify(SIGNATURE_HEADER, headers, body, secrets)?;
        let payload: serde_json::Value =
            serde_json::from_slice(body).map_err(|_| VerifyError::UnsupportedEvent)?;
        let delivery_id = payload
            .get(EVENT_ID_FIELD)
            .and_then(|v| v.as_str())
            .filter(|id| valid_delivery_id(id))
            .ok_or(VerifyError::UnsupportedEvent)?;
        Ok(Verified {
            delivery_id: delivery_id.to_owned(),
            event_type: "webhook".to_owned(),
        })
    }
}
