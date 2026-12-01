use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ACTPError {
    pub code: String,
    pub message: String,
    pub stage: String,
}

impl ACTPError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            stage: "runtime".to_string(),
        }
    }

    pub fn compile(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            stage: "compile".to_string(),
        }
    }

    pub fn preflight(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            stage: "preflight".to_string(),
        }
    }
}

impl fmt::Display for ACTPError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}:{}] {}", self.stage, self.code, self.message)
    }
}

impl std::error::Error for ACTPError {}

pub type ACTPResult<T> = Result<T, ACTPError>;
