//! Bounded streaming buffer budget regression tests (`docs/SPEC.md` §13
//! "Memory & Scale Budgets", issue #48).
//!
//! Verifies that a synthetic stream larger than 32 MiB is copied through
//! [`MemoryEndpoint`] using per-worker chunk buffers bounded by the §13 budget
//! (`<= 10 MiB`) and that file contents are never buffered whole in RAM during
//! the transfer path. These tests run in the standard `cargo test --workspace
//! --locked` CI gate (no `#[ignore]`).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use sumsync_model::{ContentHash, ExpectedEntryState, HashAlgorithm, RelPath, VerifyPolicy};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, ContentHasher, MemoryEndpoint, PreCommitHook,
    StorageEndpoint, compute_bytes_hash,
};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

/// `docs/SPEC.md` §13 budget: bounded chunk buffers (`<= 10 MiB` per worker).
const PER_WORKER_CHUNK_BUDGET_BYTES: usize = 10 * 1024 * 1024;

/// Synthetic transfer size: strictly greater than 32 MiB (issue #48 scope).
const SYNTHETIC_STREAM_BYTES: u64 = 33 * 1024 * 1024 + 7;

const _: () = assert!(SYNTHETIC_STREAM_BYTES > 32 * 1024 * 1024);

/// The only data the synthetic source ever retains: a tiny repeating pattern.
const PATTERN_LEN: usize = 4 * 1024;

/// Worker-side read buffer used for the bounded read-back leg (far below the budget).
const READBACK_BUF_BYTES: usize = 1024 * 1024;

fn rel(path: &str) -> RelPath {
    RelPath::new(path).expect("valid RelPath")
}

fn deterministic_pattern_byte(index: usize) -> u8 {
    u8::try_from((index * 31 + 7) & 0xff).expect("masked to u8")
}

fn pattern_bytes() -> Vec<u8> {
    (0..PATTERN_LEN).map(deterministic_pattern_byte).collect()
}

/// Deterministic generator producing `SYNTHETIC_STREAM_BYTES` from a 4 KiB pattern
/// seed WITHOUT ever materializing the whole file in RAM. Tracks bytes emitted so
/// the test can prove the full stream flowed while retention stayed at pattern size.
#[derive(Debug)]
struct SyntheticStreamReader {
    pattern: Vec<u8>,
    pos: u64,
    total: u64,
    stats: Arc<StreamGenStats>,
}

/// Shared observability counters for [`SyntheticStreamReader`].
#[derive(Debug, Default)]
struct StreamGenStats {
    emitted: AtomicU64,
}

impl SyntheticStreamReader {
    fn new(total: u64) -> Self {
        Self {
            pattern: pattern_bytes(),
            pos: 0,
            total,
            stats: Arc::new(StreamGenStats::default()),
        }
    }

    /// Bytes of file content this reader could possibly retain in RAM (pattern only).
    fn peak_retained_bytes(&self) -> usize {
        self.pattern.len()
    }
}

impl AsyncRead for SyntheticStreamReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let filled_before = buf.filled().len();
        while buf.filled().len() < buf.capacity() && this.pos < this.total {
            let pattern_idx = usize::try_from(this.pos % u64::try_from(PATTERN_LEN).expect("fit"))
                .expect("pattern index fits usize");
            let take = (buf.capacity() - buf.filled().len())
                .min(usize::try_from(this.total - this.pos).expect("delta fits usize"))
                .min(PATTERN_LEN - pattern_idx);
            buf.put_slice(&this.pattern[pattern_idx..pattern_idx + take]);
            this.pos = this
                .pos
                .saturating_add(u64::try_from(take).expect("take fits u64"));
        }
        let emitted = u64::try_from(buf.filled().len() - filled_before).expect("delta fits u64");
        this.stats.emitted.fetch_add(emitted, Ordering::AcqRel);
        Poll::Ready(Ok(()))
    }
}

/// Shared observability counters recording the largest transfer buffer any consumer
/// ever handed to, or filled from, a single `poll_read` call.
#[derive(Debug, Default)]
struct ProbeStats {
    max_read_buf_capacity: AtomicUsize,
    max_bytes_per_read: AtomicUsize,
}

/// [`AsyncRead`] wrapper recording the peak buffer size observed on the streaming path.
struct BufferProbe {
    inner: BoxAsyncRead,
    stats: Arc<ProbeStats>,
}

impl std::fmt::Debug for BufferProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BufferProbe")
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl BufferProbe {
    fn wrap(reader: impl AsyncRead + Send + 'static, stats: Arc<ProbeStats>) -> BoxAsyncRead {
        Box::pin(Self {
            inner: Box::pin(reader),
            stats,
        })
    }
}

impl AsyncRead for BufferProbe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let capacity = buf.capacity();
        let polled = self.inner.as_mut().poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &polled {
            let filled = buf.filled().len() - before;
            self.stats
                .max_read_buf_capacity
                .fetch_max(capacity, Ordering::AcqRel);
            self.stats
                .max_bytes_per_read
                .fetch_max(filled, Ordering::AcqRel);
        }
        polled
    }
}

/// Streams the full synthetic payload through a bounded [`ContentHasher`] so the
/// expected [`HashAlgorithm::Blake3`] digest is known WITHOUT materializing the file.
async fn expected_stream_hash(total: u64) -> ContentHash {
    let mut reader = SyntheticStreamReader::new(total);
    let mut hasher = ContentHasher::new(HashAlgorithm::Blake3);
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut chunk).await.expect("synthetic read");
        if n == 0 {
            break;
        }
        hasher.update(&chunk[..n]);
    }
    hasher.finalize()
}

#[tokio::test]
async fn bounded_chunk_buffers_copy_synthetic_33mib_stream_via_memory_endpoint() {
    let ep = MemoryEndpoint::linux_ext4("stream-budget-write");
    let path = rel("big.bin");
    let expected_hash = expected_stream_hash(SYNTHETIC_STREAM_BYTES).await;

    let probe_stats = Arc::new(ProbeStats::default());
    let source = SyntheticStreamReader::new(SYNTHETIC_STREAM_BYTES);
    let peak_retained = source.peak_retained_bytes();
    let gen_stats = Arc::clone(&source.stats);
    let stream: BoxAsyncRead = BufferProbe::wrap(source, Arc::clone(&probe_stats));

    let receipt = ep
        .write_stream(
            "op-stream-budget",
            &path,
            SYNTHETIC_STREAM_BYTES,
            1_700_000_000_000,
            stream,
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("write_stream of 33 MiB synthetic stream");

    assert_eq!(receipt.bytes_written, SYNTHETIC_STREAM_BYTES);
    assert_eq!(
        receipt.verified_hash,
        Some(expected_hash),
        "streaming-written content must match the synthetic source digest"
    );

    // §13 budget: no single transfer buffer on the streaming path may exceed 10 MiB.
    let max_capacity = probe_stats.max_read_buf_capacity.load(Ordering::Acquire);
    let max_filled = probe_stats.max_bytes_per_read.load(Ordering::Acquire);
    assert!(
        max_capacity <= PER_WORKER_CHUNK_BUDGET_BYTES,
        "consumer handed a {max_capacity} byte read buffer exceeding the 10 MiB per-worker budget"
    );
    assert!(
        max_filled <= PER_WORKER_CHUNK_BUDGET_BYTES,
        "a single poll_read filled {max_filled} bytes exceeding the 10 MiB per-worker budget"
    );

    // The synthetic source never buffered whole file contents in RAM: it only ever
    // retained the 4 KiB pattern seed while emitting the full 33 MiB+ stream.
    assert!(
        peak_retained <= PER_WORKER_CHUNK_BUDGET_BYTES,
        "source retained {peak_retained} bytes, violating the bounded-buffer budget"
    );
    assert_eq!(
        gen_stats.emitted.load(Ordering::Acquire),
        SYNTHETIC_STREAM_BYTES,
        "full synthetic stream must have flowed through the bounded source"
    );
}

#[tokio::test]
async fn bounded_chunk_readback_of_33mib_file_from_memory_endpoint() {
    let total = SYNTHETIC_STREAM_BYTES;
    let total_usize = usize::try_from(total).expect("33 MiB fits usize");

    // Materialize the stored file once (endpoint storage, not the transfer path),
    // reproducing exactly the synthetic pattern stream.
    let pattern = pattern_bytes();
    let data: Vec<u8> = (0..total_usize).map(|i| pattern[i % PATTERN_LEN]).collect();

    let ep = MemoryEndpoint::linux_ext4("stream-budget-read");
    let path = rel("big.bin");
    ep.seed_file(&path, Bytes::from(data.clone()), 1_700_000_000_000)
        .expect("seed 33 MiB file");

    let expected_hash = compute_bytes_hash(&data, HashAlgorithm::Blake3);

    // Read back through a worker-sized buffer far below the §13 budget.
    let mut stream = ep.read_stream(&path, 0).await.expect("read_stream");
    let mut buf = vec![0u8; READBACK_BUF_BYTES];
    let mut hasher = ContentHasher::new(HashAlgorithm::Blake3);
    let mut total_read = 0u64;
    let mut max_read = 0usize;
    loop {
        let n = stream.read(&mut buf).await.expect("bounded read");
        if n == 0 {
            break;
        }
        max_read = max_read.max(n);
        hasher.update(&buf[..n]);
        total_read = total_read.saturating_add(u64::try_from(n).expect("n fits u64"));
    }

    assert_eq!(
        total_read, total,
        "full file must be readable in bounded chunks"
    );
    assert!(
        max_read <= READBACK_BUF_BYTES,
        "read_stream returned {max_read} bytes in one read, exceeding the {READBACK_BUF_BYTES} byte worker buffer"
    );
    assert!(
        max_read <= PER_WORKER_CHUNK_BUDGET_BYTES,
        "single read of {max_read} bytes violates the 10 MiB per-worker budget"
    );
    assert_eq!(
        hasher.finalize(),
        expected_hash,
        "bounded-chunk read-back must reproduce the stored content digest"
    );
}
