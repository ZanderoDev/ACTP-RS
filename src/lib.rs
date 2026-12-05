pub mod broker;
pub mod cas;
pub mod error;
pub mod extensions;
pub mod ifc;
pub mod ir;
pub mod mcp;

pub use broker::{ACTPBroker, RunOptions, RunOutcome, ToolSpec};
pub use cas::{scrub_secrets, CASHeap, CasCollection, SQLiteCASBackend};
pub use error::{ACTPError, ACTPResult};
pub use extensions::{canonicalize_text, AutoGate, AutoGateDecision, SGIEIndex, TieredQExtract, ToolDoc};
pub use ifc::{ApprovalToken, IFCLabel, IntegrityLevel, ReaderSet, RiskLevel};
pub use ir::{compile_plan, safe_template_render, validate_safe_regex};
pub use mcp::McpStdioAdapter;
