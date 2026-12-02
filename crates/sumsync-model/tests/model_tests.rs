use std::collections::{BTreeMap, HashSet};

use sumsync_model::{
    AuditOutcome, BaselineEntry, CompareMethod, CompareOutcome, ConfigError, ConflictKind,
    ConflictPolicy, ContentHash, DecisionReason, EndpointCapabilities, EndpointSnapshot, EntryKind,
    FileEntry, FilterDecision, FilterError, FilterRules, HashAlgorithm, HashError, JobConfig,
    JournalStatus, PathError, PlanIssue, RelPath, SafetyPolicy, SafetyViolation, ScanIssue, Side,
    SymlinkPolicy, SyncMode, VerifyPolicy, VersioningPolicy,
};

#[test]
fn relpath_rejects_invalid_inputs() {
    assert_eq!(RelPath::new(""), Err(PathError::Empty));
    assert_eq!(RelPath::new("/"), Err(PathError::LeadingOrTrailingSlash));
    assert_eq!(
        RelPath::new("/leading/path"),
        Err(PathError::LeadingOrTrailingSlash)
    );
    assert_eq!(
        RelPath::new("trailing/slash/"),
        Err(PathError::LeadingOrTrailingSlash)
    );
    assert_eq!(RelPath::new("a//b"), Err(PathError::EmptySegment));
    assert_eq!(RelPath::new("a///b"), Err(PathError::EmptySegment));
    assert_eq!(RelPath::new("."), Err(PathError::DotSegment));
    assert_eq!(RelPath::new(".."), Err(PathError::DotSegment));
    assert_eq!(RelPath::new("./a"), Err(PathError::DotSegment));
    assert_eq!(RelPath::new("../secret.txt"), Err(PathError::DotSegment));
    assert_eq!(RelPath::new("a/./b"), Err(PathError::DotSegment));
    assert_eq!(RelPath::new("a/../b"), Err(PathError::DotSegment));
    assert_eq!(RelPath::new("a/.."), Err(PathError::DotSegment));
    assert_eq!(RelPath::new("a\0b"), Err(PathError::NulByte));
    assert_eq!(RelPath::new("dir/file\0.txt"), Err(PathError::NulByte));
}

#[test]
fn relpath_accepts_valid_names_and_handles_backslashes_explicitly() {
    assert_eq!(RelPath::new(".gitignore").unwrap().as_str(), ".gitignore");
    assert_eq!(RelPath::new("..hidden").unwrap().as_str(), "..hidden");
    assert_eq!(
        RelPath::new("a.b/c..d.txt").unwrap().as_str(),
        "a.b/c..d.txt"
    );

    // Strict constructor preserves literal '\' (legal on Linux ext4; caught by remote validators).
    let posix_literal = RelPath::new(r"weird\name.txt").unwrap();
    assert_eq!(posix_literal.depth(), 1);
    assert_eq!(posix_literal.file_name(), r"weird\name.txt");

    // Explicit Windows/SMB separator converter splits '\' into '/'.
    let from_win = RelPath::from_slash_or_backslash(r"Docs\Work\Report.pdf").unwrap();
    assert_eq!(from_win.as_str(), "Docs/Work/Report.pdf");
    assert_eq!(from_win.depth(), 3);
}

#[test]
fn relpath_from_segments_validates_every_segment() {
    let p = RelPath::from_segments(["docs", "2026", "notes.md"]).unwrap();
    assert_eq!(p.as_str(), "docs/2026/notes.md");

    let empty: [&str; 0] = [];
    assert_eq!(RelPath::from_segments(empty), Err(PathError::Empty));
    assert_eq!(
        RelPath::from_segments(["a", "", "b"]),
        Err(PathError::EmptySegment)
    );
    assert_eq!(
        RelPath::from_segments(["a", "..", "b"]),
        Err(PathError::DotSegment)
    );
    assert_eq!(
        RelPath::from_segments(["a", "b\0c"]),
        Err(PathError::NulByte)
    );
    assert!(matches!(
        RelPath::from_segments(["a", "b/c"]),
        Err(PathError::InvalidSegment { .. })
    ));
}

#[test]
fn relpath_normalizes_unicode_to_nfc_consistently() {
    let nfd = RelPath::new("Cafe\u{0301}/Re\u{0301}sume\u{0301}.pdf").unwrap();
    let nfc = RelPath::new("Caf\u{00e9}/R\u{00e9}sum\u{00e9}.pdf").unwrap();

    assert_eq!(nfd, nfc);
    assert_eq!(nfd.as_str(), "Caf\u{00e9}/R\u{00e9}sum\u{00e9}.pdf");

    let mut set = HashSet::new();
    set.insert(nfd);
    assert!(set.contains(&nfc));

    // Serde deserialization must validate and NFC-normalize untrusted input.
    let from_json: RelPath = serde_json::from_str("\"Cafe\\u0301/file.txt\"").unwrap();
    assert_eq!(from_json.as_str(), "Caf\u{00e9}/file.txt");

    assert!(serde_json::from_str::<RelPath>("\"../escape\"").is_err());
    assert!(serde_json::from_str::<RelPath>("\"/absolute\"").is_err());
    assert!(serde_json::from_str::<RelPath>("\"\"").is_err());
}

#[test]
fn relpath_unicode_case_folding_and_case_only_renames() {
    let upper = RelPath::new("Readme.md").unwrap();
    let lower = RelPath::new("readme.md").unwrap();
    assert_eq!(upper.case_folded(), lower.case_folded());
    assert!(upper.is_case_only_rename_of(&lower));
    assert!(!upper.is_case_only_rename_of(&upper));

    // Accented Latin across NFC/NFD + case
    let cafe_upper = RelPath::new("CAF\u{00c9}/DOC.TXT").unwrap();
    let cafe_nfd = RelPath::new("Cafe\u{0301}/doc.txt").unwrap();
    assert_eq!(cafe_upper.case_folded(), cafe_nfd.case_folded());
    assert!(cafe_upper.is_case_only_rename_of(&cafe_nfd));

    // German sharp S (ß / ẞ / SS)
    let strasse_eszett = RelPath::new("Stra\u{00df}e.txt").unwrap();
    let strasse_cap_eszett = RelPath::new("STRA\u{1e9e}E.txt").unwrap();
    let strasse_ss = RelPath::new("STRASSE.txt").unwrap();
    assert_eq!(strasse_eszett.case_folded(), "strasse.txt");
    assert_eq!(strasse_cap_eszett.case_folded(), "strasse.txt");
    assert_eq!(strasse_ss.case_folded(), "strasse.txt");

    // Greek final sigma (ς -> σ) vs capital sigma (Σ -> σ)
    let greek_upper = RelPath::new("\u{038c}\u{0394}\u{039f}\u{03a3}.txt").unwrap(); // ΌΔΟΣ
    let greek_lower = RelPath::new("\u{03cc}\u{03b4}\u{03bf}\u{03c2}.txt").unwrap(); // όδος
    assert_eq!(greek_upper.case_folded(), greek_lower.case_folded());

    // Ligatures, micro sign, Kelvin sign, long s, Cyrillic
    assert_eq!(
        RelPath::new("\u{fb01}le.txt").unwrap().case_folded(),
        "file.txt"
    );
    assert_eq!(
        RelPath::new("\u{00b5}m/\u{212a}/\u{017f}")
            .unwrap()
            .case_folded(),
        "\u{03bc}m/k/s"
    );
    let cyr_mixed = RelPath::new("Привет/Файл.txt").unwrap();
    let cyr_upper = RelPath::new("ПРИВЕТ/ФАЙЛ.TXT").unwrap();
    assert_eq!(cyr_mixed.case_folded(), cyr_upper.case_folded());

    // Case-folding is idempotent
    for sample in [
        &upper,
        &cafe_upper,
        &strasse_eszett,
        &greek_upper,
        &cyr_upper,
    ] {
        let once = sample.case_folded();
        let twice = RelPath::new(&once).unwrap().case_folded();
        assert_eq!(once, twice);
    }
}

#[test]
fn relpath_structural_helpers_enforce_segment_boundaries() {
    let p = RelPath::new("a/b/c.tar.gz").unwrap();
    assert_eq!(p.depth(), 3);
    assert_eq!(p.file_name(), "c.tar.gz");
    assert_eq!(p.stem_and_extension(), ("c.tar", Some("gz")));
    assert_eq!(p.parent(), Some(RelPath::new("a/b").unwrap()));
    assert_eq!(
        p.ancestors(),
        vec![RelPath::new("a").unwrap(), RelPath::new("a/b").unwrap()]
    );

    let root_file = RelPath::new("Makefile").unwrap();
    assert_eq!(root_file.depth(), 1);
    assert_eq!(root_file.parent(), None);
    assert_eq!(root_file.ancestors(), Vec::<RelPath>::new());
    assert_eq!(root_file.stem_and_extension(), ("Makefile", None));

    assert_eq!(
        RelPath::new(".gitignore").unwrap().stem_and_extension(),
        (".gitignore", None)
    );
    assert_eq!(
        RelPath::new(".env.local").unwrap().stem_and_extension(),
        (".env", Some("local"))
    );
    assert_eq!(
        RelPath::new("trailing.").unwrap().stem_and_extension(),
        ("trailing.", None)
    );

    let dir_a = RelPath::new("a").unwrap();
    let dir_ab = RelPath::new("a/b").unwrap();
    let sibling = RelPath::new("ab/c").unwrap();

    assert!(p.is_descendant_of(&dir_a));
    assert!(p.is_descendant_of(&dir_ab));
    assert!(!p.is_descendant_of(&p));
    assert!(!sibling.is_descendant_of(&dir_a));

    assert_eq!(
        p.strip_prefix(&dir_a),
        Some(RelPath::new("b/c.tar.gz").unwrap())
    );
    assert_eq!(p.strip_prefix(&p), None);
    assert_eq!(sibling.strip_prefix(&dir_a), None);

    let joined = dir_a.join("b/c.tar.gz").unwrap();
    assert_eq!(joined, p);
    assert_eq!(dir_a.join("../escape"), Err(PathError::DotSegment));
}

#[test]
fn content_hash_validates_algorithm_encodings() {
    let valid_hex = "a".repeat(64);
    assert!(ContentHash::new(HashAlgorithm::Blake3, valid_hex.clone()).is_ok());
    assert!(ContentHash::new(HashAlgorithm::Sha256, valid_hex).is_ok());

    assert!(matches!(
        ContentHash::new(HashAlgorithm::Blake3, "A".repeat(64)),
        Err(HashError::InvalidFormat {
            alg: HashAlgorithm::Blake3,
            ..
        })
    ));
    assert!(matches!(
        ContentHash::new(HashAlgorithm::Sha256, "deadbeef"),
        Err(HashError::InvalidFormat {
            alg: HashAlgorithm::Sha256,
            ..
        })
    ));

    // Microsoft official QuickXorHash empty-input vector
    assert!(ContentHash::new(HashAlgorithm::QuickXor, "AAAAAAAAAAAAAAAAAAAAAAAAAAA=").is_ok());
    assert!(matches!(
        ContentHash::new(HashAlgorithm::QuickXor, "short="),
        Err(HashError::InvalidFormat {
            alg: HashAlgorithm::QuickXor,
            ..
        })
    ));
    assert!(matches!(
        ContentHash::new(HashAlgorithm::QuickXor, "AAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        Err(HashError::InvalidFormat {
            alg: HashAlgorithm::QuickXor,
            ..
        })
    ));
}

#[test]
fn endpoint_capabilities_select_common_hash_algorithm() {
    let linux = EndpointCapabilities::linux_ext4();
    let win = EndpointCapabilities::windows_ntfs();
    let od = EndpointCapabilities::onedrive_business();
    let smb = EndpointCapabilities::smb_nas();
    let dav = EndpointCapabilities::non_atomic_webdav();

    assert_eq!(
        linux.common_hash_algorithm(&od),
        Some(HashAlgorithm::QuickXor)
    );
    assert_eq!(
        od.common_hash_algorithm(&win),
        Some(HashAlgorithm::QuickXor)
    );
    assert_eq!(
        linux.common_hash_algorithm(&win),
        Some(HashAlgorithm::Blake3)
    );
    assert_eq!(linux.common_hash_algorithm(&smb), None);
    assert_eq!(od.common_hash_algorithm(&dav), None);

    let json = serde_json::to_string(&od).unwrap();
    let decoded: EndpointCapabilities = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, od);
}

#[test]
fn filter_rules_enforce_non_overridable_system_exclusions_and_user_rules() {
    let rules = FilterRules {
        include_globs: vec!["**/*.rs".to_owned(), "**/.sumsync-versions/**".to_owned()],
        exclude_globs: vec!["**/target/**".to_owned(), "**/*.log".to_owned()],
        min_size: Some(10),
        max_size: Some(1_000),
    };
    let compiled = rules.compile(Some(".custom-trash")).unwrap();

    // System exclusions ALWAYS win, even if explicitly listed in include_globs.
    assert_eq!(
        compiled.evaluate(
            &RelPath::new(".sumsync-versions/2026-12-02_10-00-00_r1/op1/lib.rs").unwrap(),
            EntryKind::File,
            Some(100),
        ),
        FilterDecision::ExcludedBySystemRule
    );
    assert_eq!(
        compiled.evaluate(
            &RelPath::new("sub/.custom-trash/old.rs").unwrap(),
            EntryKind::File,
            Some(100),
        ),
        FilterDecision::ExcludedBySystemRule
    );
    for tmp in [
        "dir/.sumsync.tmp.abc",
        ".sumsync.case.123",
        "a/b/.sumsync.swap.xyz",
    ] {
        assert_eq!(
            compiled.evaluate(&RelPath::new(tmp).unwrap(), EntryKind::File, Some(50)),
            FilterDecision::ExcludedBySystemRule
        );
    }

    // User excludes
    assert_eq!(
        compiled.evaluate(
            &RelPath::new("crates/target/debug/out.rs").unwrap(),
            EntryKind::File,
            Some(100),
        ),
        FilterDecision::ExcludedByUserFilter
    );
    assert_eq!(
        compiled.evaluate(
            &RelPath::new("app.log").unwrap(),
            EntryKind::File,
            Some(100),
        ),
        FilterDecision::ExcludedByUserFilter
    );

    // Matching file within size range -> Included
    assert_eq!(
        compiled.evaluate(
            &RelPath::new("src/main.rs").unwrap(),
            EntryKind::File,
            Some(250),
        ),
        FilterDecision::Included
    );

    // Non-matching include glob or out-of-range size -> Excluded
    assert_eq!(
        compiled.evaluate(
            &RelPath::new("src/readme.md").unwrap(),
            EntryKind::File,
            Some(250),
        ),
        FilterDecision::ExcludedByUserFilter
    );
    assert_eq!(
        compiled.evaluate(
            &RelPath::new("src/tiny.rs").unwrap(),
            EntryKind::File,
            Some(5),
        ),
        FilterDecision::ExcludedByUserFilter
    );
    assert_eq!(
        compiled.evaluate(
            &RelPath::new("src/huge.rs").unwrap(),
            EntryKind::File,
            Some(5_000),
        ),
        FilterDecision::ExcludedByUserFilter
    );

    // Directories are NOT dropped by include_globs or size bounds (unless explicitly excluded)
    assert_eq!(
        compiled.evaluate(&RelPath::new("src").unwrap(), EntryKind::Directory, None),
        FilterDecision::Included
    );
    assert_eq!(
        compiled.evaluate(
            &RelPath::new("crates/target/debug").unwrap(),
            EntryKind::Directory,
            None,
        ),
        FilterDecision::ExcludedByUserFilter
    );
}

#[test]
fn job_config_validation_catches_bad_policies() {
    let default_cfg = JobConfig::default();
    assert!(default_cfg.validate().is_ok());
    assert_eq!(default_cfg.mode, SyncMode::TwoWay);
    assert_eq!(default_cfg.compare_method, CompareMethod::TimeAndSize);
    assert_eq!(default_cfg.conflict_policy, ConflictPolicy::MarkForReview);
    assert_eq!(default_cfg.symlink_policy, SymlinkPolicy::Skip);
    assert_eq!(default_cfg.verify_policy, VerifyPolicy::StreamHash);
    assert!(!default_cfg.safety.allow_unattended_deletes);
    assert!(default_cfg.safety.block_if_root_empty);

    // Bad trash folder name
    let bad_trash = JobConfig {
        versioning: VersioningPolicy::MoveToTrashFolder {
            folder_name: "../escape".to_owned(),
            retention_days: 30,
        },
        ..JobConfig::default()
    };
    assert!(matches!(
        bad_trash.validate(),
        Err(ConfigError::InvalidTrashFolderName(_))
    ));

    // Zero retention days
    let zero_retention = JobConfig {
        versioning: VersioningPolicy::MoveToTrashFolder {
            folder_name: ".versions".to_owned(),
            retention_days: 0,
        },
        ..JobConfig::default()
    };
    assert!(matches!(
        zero_retention.validate(),
        Err(ConfigError::InvalidRetentionDays)
    ));

    // Invalid delete percent
    for pct in [0.0, -1.0, 100.5, f32::NAN, f32::INFINITY] {
        let bad_safety = JobConfig {
            safety: SafetyPolicy {
                max_delete_percent: Some(pct),
                ..SafetyPolicy::default()
            },
            ..JobConfig::default()
        };
        assert!(matches!(
            bad_safety.validate(),
            Err(ConfigError::InvalidDeletePercent(_))
        ));
    }

    // Invalid size range
    let bad_sizes = JobConfig {
        filters: FilterRules {
            min_size: Some(100),
            max_size: Some(50),
            ..FilterRules::default()
        },
        ..JobConfig::default()
    };
    assert!(matches!(
        bad_sizes.validate(),
        Err(ConfigError::Filter(FilterError::InvalidSizeRange { .. }))
    ));

    // Invalid glob pattern
    let bad_glob = JobConfig {
        filters: FilterRules {
            exclude_globs: vec!["[unclosed".to_owned()],
            ..FilterRules::default()
        },
        ..JobConfig::default()
    };
    assert!(matches!(
        bad_glob.validate(),
        Err(ConfigError::Filter(FilterError::InvalidGlob { .. }))
    ));
}

#[test]
fn domain_and_audit_types_roundtrip_json_cleanly() {
    assert_eq!(Side::Left.other(), Side::Right);
    assert_eq!(Side::Right.other(), Side::Left);

    let path = RelPath::new("docs/spec.md").unwrap();
    let hash = ContentHash::new(HashAlgorithm::Blake3, "0".repeat(64)).unwrap();

    let entry = FileEntry {
        path: path.clone(),
        kind: EntryKind::File,
        size: 1234,
        mtime_ms: 1_764_691_200_000,
        file_id: Some("dev1:ino42".to_owned()),
        etag: Some("etag-v1".to_owned()),
        ctag: Some("ctag-v1".to_owned()),
        hash: Some(hash.clone()),
        symlink_target: None,
        unix_mode: Some(0o644),
    };

    let baseline = BaselineEntry {
        path: path.clone(),
        kind: EntryKind::File,
        size: 1234,
        left_file_id: Some("dev1:ino42".to_owned()),
        right_file_id: Some("od-item-99".to_owned()),
        left_mtime_ms: 1_764_691_200_000,
        right_mtime_ms: 1_764_691_200_000,
        left_etag: Some("etag-l".to_owned()),
        right_etag: Some("etag-r".to_owned()),
        left_ctag: None,
        right_ctag: Some("ctag-r".to_owned()),
        hash: Some(hash),
        synced_at_ms: 1_764_691_201_000,
    };
    assert_eq!(baseline.file_id_on(Side::Left), Some("dev1:ino42"));
    assert_eq!(baseline.file_id_on(Side::Right), Some("od-item-99"));
    assert_eq!(baseline.etag_on(Side::Right), Some("etag-r"));
    assert_eq!(baseline.ctag_on(Side::Right), Some("ctag-r"));
    assert_eq!(baseline.ctag_on(Side::Left), None);

    let mut entries = BTreeMap::new();
    entries.insert(path.clone(), entry);
    let snap = EndpointSnapshot {
        entries,
        issues: vec![ScanIssue::PermissionDenied {
            path: RelPath::new("Private").unwrap(),
            is_directory: true,
            message: "access denied".to_owned(),
        }],
    };

    let snap_roundtrip: EndpointSnapshot =
        serde_json::from_str(&serde_json::to_string(&snap).unwrap()).unwrap();
    assert_eq!(snap_roundtrip, snap);

    let cmp_roundtrip: CompareOutcome = serde_json::from_str(
        &serde_json::to_string(&CompareOutcome::NeedsCommonHash {
            target_alg: HashAlgorithm::QuickXor,
        })
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        cmp_roundtrip,
        CompareOutcome::NeedsCommonHash {
            target_alg: HashAlgorithm::QuickXor
        }
    );

    let reason = DecisionReason::ConflictDetected(ConflictKind::TypeMismatch {
        left_kind: EntryKind::File,
        right_kind: EntryKind::Directory,
    });
    let reason_rt: DecisionReason =
        serde_json::from_str(&serde_json::to_string(&reason).unwrap()).unwrap();
    assert_eq!(reason_rt, reason);

    let issue = PlanIssue::SubtreeScanIncomplete {
        side: Side::Left,
        barrier_path: RelPath::new("Private").unwrap(),
        affected_path: RelPath::new("Private/secret.txt").unwrap(),
        message: "permission denied".to_owned(),
    };
    let issue_rt: PlanIssue =
        serde_json::from_str(&serde_json::to_string(&issue).unwrap()).unwrap();
    assert_eq!(issue_rt, issue);

    let violation = SafetyViolation::PossibleUnmountedRoot {
        empty_side: Side::Right,
        baseline_count: 150,
    };
    let viol_rt: SafetyViolation =
        serde_json::from_str(&serde_json::to_string(&violation).unwrap()).unwrap();
    assert_eq!(viol_rt, violation);

    assert_eq!(
        serde_json::to_string(&JournalStatus::ReconcileRequired).unwrap(),
        "\"reconcile_required\""
    );
    assert_eq!(
        serde_json::to_string(&AuditOutcome::Blocked).unwrap(),
        "\"blocked\""
    );
}
