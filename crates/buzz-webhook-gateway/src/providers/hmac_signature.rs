//! Verification for comma-separated v1 HMAC-SHA256 signatures over the raw body.
use super::{any_secret_signs, header_str, VerifyError};
use axum::http::HeaderMap;

const MAX_SIGNATURES: usize = 8;

fn signatures(header: &str) -> Result<Vec<Vec<u8>>, VerifyError> {
    let mut out = Vec::new();
    for part in header.split(',') {
        let hex_digest = part
            .trim()
            .strip_prefix("v1=")
            .ok_or(VerifyError::MalformedHeaders)?;
        let digest = hex::decode(hex_digest).map_err(|_| VerifyError::MalformedHeaders)?;
        if digest.len() != 32 {
            return Err(VerifyError::MalformedHeaders);
        }
        out.push(digest);
        if out.len() > MAX_SIGNATURES {
            return Err(VerifyError::MalformedHeaders);
        }
    }
    if out.is_empty() {
        return Err(VerifyError::MalformedHeaders);
    }
    Ok(out)
}

pub(super) fn verify(
    signature_header: &str,
    headers: &HeaderMap,
    body: &[u8],
    secrets: &[Vec<u8>],
) -> Result<(), VerifyError> {
    let header = header_str(headers, signature_header).ok_or(VerifyError::MissingSignature)?;
    let signatures = signatures(header)?;
    if !signatures
        .iter()
        .any(|signature| any_secret_signs(secrets, body, signature))
    {
        return Err(VerifyError::BadSignature);
    }
    Ok(())
}
