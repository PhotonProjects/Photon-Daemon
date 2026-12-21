//! API error type.
//!
//! Errors are rendered as `{"error": "<message>"}`, the body Wings sends and the
//! Panel shows to users. Messages of 4xx errors are meant to be read by users;
//! the details of internal errors are only logged.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::filesystem::FsError;
use crate::server::PowerError;

/// Error returned by API handlers, rendered as `{"error": "..."}`.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self { status, message: message.into() }
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }

    pub fn unprocessable(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    /// Internal error: the details are logged, a generic message is returned.
    /// The error id in the message lets an administrator find the log entry.
    pub fn internal(e: impl std::fmt::Display) -> Self {
        let id = uuid::Uuid::new_v4();
        tracing::error!(error = %e, error_id = %id, "unexpected error while handling a request");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("An unexpected error was encountered while processing this request (error id {id})."),
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(serde_json::json!({ "error": self.message }))).into_response()
    }
}

/// Filesystem errors keep their own status (404, 409, 403...); unexpected I/O
/// errors become internal errors, whose details are logged and not returned.
impl From<FsError> for ApiError {
    fn from(e: FsError) -> Self {
        let status = StatusCode::from_u16(e.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        if status == StatusCode::INTERNAL_SERVER_ERROR {
            return ApiError::internal(e);
        }
        ApiError::new(status, e.to_string())
    }
}

impl From<PowerError> for ApiError {
    fn from(e: PowerError) -> Self {
        match e {
            PowerError::Locked | PowerError::Busy(_) | PowerError::Aborted => ApiError::conflict(e.to_string()),
            PowerError::Suspended | PowerError::DiskSpace => ApiError::bad_request(e.to_string()),
            PowerError::Other(e) => ApiError::internal(format!("{e:#}")),
        }
    }
}

/// Recognises known errors inside an `anyhow` chain (with or without added
/// context): filesystem errors keep their status, and a 404 from the Panel
/// (e.g. a server deleted there) is passed on as a 404. Anything else is an
/// internal error.
impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        if let Some(fs) = e.downcast_ref::<FsError>() {
            let status = StatusCode::from_u16(fs.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            if status != StatusCode::INTERNAL_SERVER_ERROR {
                return ApiError::new(status, fs.to_string());
            }
        }
        if let Some(r) = e.downcast_ref::<crate::remote::RemoteError>()
            && r.is_not_found()
        {
            return ApiError::not_found("The requested resource does not exist on the panel.");
        }
        ApiError::internal(format!("{e:#}"))
    }
}

pub type ApiResult<T> = Result<T, ApiError>;
