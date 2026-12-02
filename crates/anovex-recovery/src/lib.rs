//! Recovery engine: one place for failure accounting, exponential backoff, circuit breaking,
//! action execution and verification. Modules never retry on their own.

pub mod action;
pub mod engine;

pub use action::{FailureKind, RecoveryAction, RecoveryHandler, StaticHandler};
pub use engine::{RecoveryConfig, RecoveryEngine, RecoveryEvent, RecoveryOutcome, RecoveryStats};
