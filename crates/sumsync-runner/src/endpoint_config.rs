//! Non-secret endpoint configuration persistence and URI parsing (`local://...`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sumsync_model::SymlinkPolicy;
use sumsync_storage::{LocalEndpoint, StorageEndpoint};

use crate::error::RunnerError;

/// Non-secret endpoint descriptor stored in `jobs.left_endpoint_json` / `jobs.right_endpoint_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EndpointConfig {
    /// Local filesystem directory endpoint.
    Local {
        /// Root directory path on the local host.
        path: PathBuf,
    },
}

impl EndpointConfig {
    /// Creates a local filesystem [`EndpointConfig`].
    pub fn local(path: impl Into<PathBuf>) -> Self {
        Self::Local { path: path.into() }
    }

    /// Parses an endpoint URI such as `local:///home/user/Docs`, `local:///C:/Data`,
    /// `local://C:\Data`, or a bare local path.
    ///
    /// Rejects non-local URI schemes (e.g., `onedrive://`, `sftp://`, `s3://`) clearly.
    pub fn parse_uri(uri: &str) -> Result<Self, RunnerError> {
        let trimmed = uri.trim();
        if trimmed.is_empty() {
            return Err(RunnerError::InvalidEndpointUri {
                uri: uri.to_owned(),
                reason: "endpoint URI must not be empty".to_owned(),
            });
        }

        if let Some((scheme, rest)) = trimmed.split_once("://") {
            if scheme.eq_ignore_ascii_case("local") {
                let raw_path = normalize_local_uri_body(rest);
                if raw_path.is_empty() {
                    return Err(RunnerError::InvalidEndpointUri {
                        uri: uri.to_owned(),
                        reason: "local:// URI is missing a filesystem path".to_owned(),
                    });
                }
                return Ok(Self::Local {
                    path: PathBuf::from(raw_path),
                });
            }
            return Err(RunnerError::UnsupportedEndpoint(format!("{scheme}://")));
        }

        Ok(Self::Local {
            path: PathBuf::from(trimmed),
        })
    }

    /// Serializes this non-secret endpoint configuration to JSON for `sumsync-state`.
    pub fn to_json(&self) -> Result<String, RunnerError> {
        Ok(serde_json::to_string(self)?)
    }

    /// Deserializes an [`EndpointConfig`] from `jobs.{left,right}_endpoint_json`.
    pub fn from_json(json: &str) -> Result<Self, RunnerError> {
        Ok(serde_json::from_str(json)?)
    }

    /// Returns a human-readable URI representation (e.g. `local:///path/to/dir`).
    pub fn display_uri(&self) -> String {
        match self {
            Self::Local { path } => {
                let text = path.to_string_lossy();
                let bytes = text.as_bytes();
                let is_win_drive =
                    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
                if text.starts_with('/') {
                    format!("local://{text}")
                } else if is_win_drive {
                    format!("local:///{text}")
                } else {
                    format!("local://{text}")
                }
            }
        }
    }

    /// Returns the local root path if this is a [`Self::Local`] endpoint.
    pub fn local_path(&self) -> Option<&Path> {
        match self {
            Self::Local { path } => Some(path.as_path()),
        }
    }

    /// Instantiates a live [`StorageEndpoint`] bound to `job_id` and `symlink_policy`.
    pub fn build_endpoint(
        &self,
        endpoint_id: &str,
        job_id: &str,
        symlink_policy: SymlinkPolicy,
    ) -> Result<Arc<dyn StorageEndpoint>, RunnerError> {
        match self {
            Self::Local { path } => {
                let ep = LocalEndpoint::new(endpoint_id, path)?
                    .with_job_id(job_id)
                    .with_symlink_policy(symlink_policy);
                Ok(Arc::new(ep))
            }
        }
    }
}

/// Normalizes the remainder after `local://`:
/// - `local:///home/user/Docs` -> `/home/user/Docs`
/// - `local:///C:/Users/Docs` -> `C:/Users/Docs`
/// - `local://C:\Users\Docs` -> `C:\Users\Docs`
fn normalize_local_uri_body(rest: &str) -> &str {
    let bytes = rest.as_bytes();
    if bytes.len() >= 3 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() && bytes[2] == b':' {
        &rest[1..]
    } else {
        rest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_posix_and_windows_local_uris() {
        let posix = EndpointConfig::parse_uri("local:///home/user/Docs").unwrap();
        assert_eq!(posix, EndpointConfig::local("/home/user/Docs"));

        let win_slash = EndpointConfig::parse_uri("local:///C:/Users/Docs").unwrap();
        assert_eq!(win_slash, EndpointConfig::local("C:/Users/Docs"));

        let win_bare = EndpointConfig::parse_uri("local://D:\\Backups\\Docs").unwrap();
        assert_eq!(win_bare, EndpointConfig::local("D:\\Backups\\Docs"));

        let raw = EndpointConfig::parse_uri("./relative/folder").unwrap();
        assert_eq!(raw, EndpointConfig::local("./relative/folder"));
    }

    #[test]
    fn rejects_unsupported_remote_schemes_and_empty_uris() {
        assert!(matches!(
            EndpointConfig::parse_uri("onedrive://home/Docs"),
            Err(RunnerError::UnsupportedEndpoint(_))
        ));
        assert!(matches!(
            EndpointConfig::parse_uri("local://"),
            Err(RunnerError::InvalidEndpointUri { .. })
        ));
        assert!(matches!(
            EndpointConfig::parse_uri("   "),
            Err(RunnerError::InvalidEndpointUri { .. })
        ));
    }
}
