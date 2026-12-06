//! Structured [`ExecutionEvent`] emission helpers shared across `sumsync-runner`, CLI, and tests.

use std::fmt;
use std::sync::Arc;

use sumsync_model::ExecutionEvent;
use tokio::sync::mpsc;

/// Thread-safe callback receiving structured [`ExecutionEvent`]s during planning and sync runs.
pub type EventCallback = Arc<dyn Fn(ExecutionEvent) + Send + Sync>;

/// Lightweight, cloneable dispatcher for structured [`ExecutionEvent`] streams.
#[derive(Clone, Default)]
pub struct EventEmitter {
    callback: Option<EventCallback>,
}

impl EventEmitter {
    /// Creates a no-op emitter that discards all events.
    pub fn noop() -> Self {
        Self { callback: None }
    }

    /// Creates an emitter backed by an arbitrary callback closure.
    pub fn from_callback<F>(f: F) -> Self
    where
        F: Fn(ExecutionEvent) + Send + Sync + 'static,
    {
        Self {
            callback: Some(Arc::new(f)),
        }
    }

    /// Creates an emitter forwarding all events into an unbounded `tokio::sync::mpsc` channel.
    pub fn from_channel(tx: mpsc::UnboundedSender<ExecutionEvent>) -> Self {
        Self::from_callback(move |event| {
            let _ = tx.send(event);
        })
    }

    /// Emits an [`ExecutionEvent`] to the attached sink, if any.
    pub fn emit(&self, event: ExecutionEvent) {
        if let Some(ref cb) = self.callback {
            cb(event);
        }
    }
}

impl fmt::Debug for EventEmitter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventEmitter")
            .field("attached", &self.callback.is_some())
            .finish()
    }
}
