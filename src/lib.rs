pub mod broker;
pub mod cas;
pub mod error;
pub mod extensions;
pub mod gateway;
pub mod ifc;
pub mod ir;
pub mod mcp;

pub use broker::{ACTPBroker, RunOptions, RunOutcome, ToolSpec, ValueGuard, ValueGuardOp};
pub use cas::{scrub_secrets, CASHeap, CasCollection, SQLiteCASBackend};
pub use error::{ACTPError, ACTPResult};
pub use extensions::{canonicalize_text, AutoGate, AutoGateDecision, SGIEIndex, TieredQExtract, ToolDoc};
pub use gateway::{GatewayRegistry, GatewayState, KeyRing, PrincipalContext, TokenManager};
pub use ifc::{ApprovalToken, IFCLabel, IntegrityLevel, ReaderSet, RiskLevel};
pub use ir::{compile_plan, safe_template_render, validate_safe_regex};
pub use mcp::McpStdioAdapter;
