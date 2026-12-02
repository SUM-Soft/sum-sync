//! Endpoint capability descriptors shared between `sumsync-storage` and `sumsync-engine`.

use serde::{Deserialize, Serialize};

use crate::types::HashAlgorithm;

/// Declarative capability profile of a storage endpoint.
///
/// Consumed by the pure planner (`sumsync-engine`) for comparison tolerance,
/// rename eligibility, case-collision detection, and filename validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct EndpointCapabilities {
    pub case_sensitive: bool,
    pub supports_server_side_move: bool,
    pub supports_dir_move: bool,
    /// `false` on case-insensitive backends requiring a 2-step temporary rename for case-only changes.
    pub supports_case_only_rename: bool,
    pub supports_delta_scan: bool,
    pub preserves_mtime: bool,
    /// Timestamp granularity in milliseconds (`2000` for FAT32, `1000` for SFTP/OneDrive, `1` for ext4/NTFS).
    pub mtime_granularity_ms: u64,
    pub supports_atomic_rename: bool,
    pub supports_symlinks: bool,
    pub preferred_hash: Option<HashAlgorithm>,
    /// Algorithms this endpoint can compute via `compute_hash`.
    pub supported_hashes: Vec<HashAlgorithm>,
    pub max_path_len: Option<usize>,
    pub max_component_len: Option<usize>,
    pub disallowed_chars: String,
    pub forbids_trailing_space_or_dot: bool,
    pub forbids_windows_reserved_names: bool,
    /// OneDrive/SharePoint extra reserved names (`.lock`, `desktop.ini`, `_vti_`).
    pub forbids_onedrive_reserved_names: bool,
}

impl EndpointCapabilities {
    /// Preset for local Linux `ext4` / POSIX filesystems.
    pub fn linux_ext4() -> Self {
        Self {
            case_sensitive: true,
            supports_server_side_move: true,
            supports_dir_move: true,
            supports_case_only_rename: true,
            supports_delta_scan: false,
            preserves_mtime: true,
            mtime_granularity_ms: 1,
            supports_atomic_rename: true,
            supports_symlinks: true,
            preferred_hash: Some(HashAlgorithm::Blake3),
            supported_hashes: vec![
                HashAlgorithm::Blake3,
                HashAlgorithm::QuickXor,
                HashAlgorithm::Sha256,
            ],
            max_path_len: None,
            max_component_len: Some(255),
            disallowed_chars: String::new(),
            forbids_trailing_space_or_dot: false,
            forbids_windows_reserved_names: false,
            forbids_onedrive_reserved_names: false,
        }
    }

    /// Preset for local Windows `NTFS` filesystems (with `\\?\` extended-length paths).
    pub fn windows_ntfs() -> Self {
        Self {
            case_sensitive: false,
            supports_server_side_move: true,
            supports_dir_move: true,
            supports_case_only_rename: false,
            supports_delta_scan: false,
            preserves_mtime: true,
            mtime_granularity_ms: 1,
            supports_atomic_rename: true,
            supports_symlinks: true,
            preferred_hash: Some(HashAlgorithm::Blake3),
            supported_hashes: vec![
                HashAlgorithm::Blake3,
                HashAlgorithm::QuickXor,
                HashAlgorithm::Sha256,
            ],
            max_path_len: Some(32_767),
            max_component_len: Some(255),
            disallowed_chars: "\"*:<>?/\\|".to_owned(),
            forbids_trailing_space_or_dot: true,
            forbids_windows_reserved_names: true,
            forbids_onedrive_reserved_names: false,
        }
    }

    /// Preset for `FAT32` / `exFAT` removable USB drives (2-second mtime granularity, no symlinks).
    pub fn fat32_usb() -> Self {
        Self {
            case_sensitive: false,
            supports_server_side_move: true,
            supports_dir_move: true,
            supports_case_only_rename: false,
            supports_delta_scan: false,
            preserves_mtime: true,
            mtime_granularity_ms: 2_000,
            supports_atomic_rename: true,
            supports_symlinks: false,
            preferred_hash: Some(HashAlgorithm::Blake3),
            supported_hashes: vec![
                HashAlgorithm::Blake3,
                HashAlgorithm::QuickXor,
                HashAlgorithm::Sha256,
            ],
            max_path_len: Some(260),
            max_component_len: Some(255),
            disallowed_chars: "\"*:<>?/\\|".to_owned(),
            forbids_trailing_space_or_dot: true,
            forbids_windows_reserved_names: true,
            forbids_onedrive_reserved_names: false,
        }
    }

    /// Preset for Microsoft OneDrive Personal / OneDrive for Business / SharePoint.
    pub fn onedrive_business() -> Self {
        Self {
            case_sensitive: false,
            supports_server_side_move: true,
            supports_dir_move: true,
            supports_case_only_rename: false,
            supports_delta_scan: true,
            preserves_mtime: true,
            mtime_granularity_ms: 1_000,
            supports_atomic_rename: true,
            supports_symlinks: false,
            preferred_hash: Some(HashAlgorithm::QuickXor),
            supported_hashes: vec![HashAlgorithm::QuickXor],
            max_path_len: Some(400),
            max_component_len: Some(255),
            disallowed_chars: "\"*:<>?/\\|".to_owned(),
            forbids_trailing_space_or_dot: true,
            forbids_windows_reserved_names: true,
            forbids_onedrive_reserved_names: true,
        }
    }

    /// Preset for SMB2/3 NAS shares.
    pub fn smb_nas() -> Self {
        Self {
            case_sensitive: false,
            supports_server_side_move: true,
            supports_dir_move: true,
            supports_case_only_rename: false,
            supports_delta_scan: false,
            preserves_mtime: true,
            mtime_granularity_ms: 1_000,
            supports_atomic_rename: true,
            supports_symlinks: false,
            preferred_hash: None,
            supported_hashes: Vec::new(),
            max_path_len: Some(4_096),
            max_component_len: Some(255),
            disallowed_chars: "\"*:<>?/\\|".to_owned(),
            forbids_trailing_space_or_dot: true,
            forbids_windows_reserved_names: true,
            forbids_onedrive_reserved_names: false,
        }
    }

    /// Preset for non-atomic WebDAV / legacy SFTP servers without atomic replace support.
    pub fn non_atomic_webdav() -> Self {
        Self {
            case_sensitive: true,
            supports_server_side_move: true,
            supports_dir_move: true,
            supports_case_only_rename: true,
            supports_delta_scan: false,
            preserves_mtime: false,
            mtime_granularity_ms: 1_000,
            supports_atomic_rename: false,
            supports_symlinks: false,
            preferred_hash: None,
            supported_hashes: Vec::new(),
            max_path_len: Some(1_024),
            max_component_len: Some(255),
            disallowed_chars: String::new(),
            forbids_trailing_space_or_dot: false,
            forbids_windows_reserved_names: false,
            forbids_onedrive_reserved_names: false,
        }
    }

    /// Selects a common content-hash algorithm supported by both endpoints, if one exists.
    ///
    /// Prefers `QuickXor` whenever either side prefers it (e.g. OneDrive paired with Local),
    /// then `Blake3`, then the first algorithm present in both `supported_hashes` lists.
    pub fn common_hash_algorithm(&self, other: &Self) -> Option<HashAlgorithm> {
        let both_support = |alg: HashAlgorithm| {
            self.supported_hashes.contains(&alg) && other.supported_hashes.contains(&alg)
        };

        if (self.preferred_hash == Some(HashAlgorithm::QuickXor)
            || other.preferred_hash == Some(HashAlgorithm::QuickXor))
            && both_support(HashAlgorithm::QuickXor)
        {
            return Some(HashAlgorithm::QuickXor);
        }

        if both_support(HashAlgorithm::Blake3) {
            return Some(HashAlgorithm::Blake3);
        }

        self.supported_hashes
            .iter()
            .copied()
            .find(|&alg| other.supported_hashes.contains(&alg))
    }
}
