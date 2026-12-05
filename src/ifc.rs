use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum IntegrityLevel {
    /// User prompt or cryptographically authenticated internal source.
    Trusted = 0,
    /// Output of entropy-bounded q_extract: free of instruction injection,
    /// but scalar value provenance is external (allowed in LowWrite, blocked in HighRisk).
    SanitizedStructural = 1,
    /// Raw external / unverified data (blocked from LowWrite and HighRisk).
    Untrusted = 2,
}

impl IntegrityLevel {
    /// 3-Tier Biba integrity meet: lower integrity (higher ordinal) dominates.
    pub fn join(self, other: Self) -> Self {
        if self >= other { self } else { other }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskLevel {
    ReadOnly,
    LowWrite,
    HighRisk,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReaderSet {
    /// Readable by everyone (`*`).
    Public,
    /// Readable only by the intersection of named principals.
    Restricted(BTreeSet<String>),
}

impl ReaderSet {
    pub fn public() -> Self {
        Self::Public
    }

    pub fn restricted<I, S>(principals: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::Restricted(principals.into_iter().map(Into::into).collect())
    }

    /// Decentralized confidentiality join: intersection of allowed readers.
    pub fn join(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Public, r) | (r, Self::Public) => r.clone(),
            (Self::Restricted(a), Self::Restricted(b)) => {
                Self::Restricted(a.intersection(b).cloned().collect())
            }
        }
    }

    pub fn allows(&self, principal: &str) -> bool {
        match self {
            Self::Public => true,
            Self::Restricted(set) => set.contains(principal),
        }
    }

    pub fn is_restricted(&self) -> bool {
        matches!(self, Self::Restricted(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IFCLabel {
    pub integrity: IntegrityLevel,
    pub readers: ReaderSet,
}

impl IFCLabel {
    pub fn trusted_public() -> Self {
        Self {
            integrity: IntegrityLevel::Trusted,
            readers: ReaderSet::Public,
        }
    }

    pub fn untrusted_public() -> Self {
        Self {
            integrity: IntegrityLevel::Untrusted,
            readers: ReaderSet::Public,
        }
    }

    pub fn join(&self, other: &Self) -> Self {
        Self {
            integrity: self.integrity.join(other.integrity),
            readers: self.readers.join(&other.readers),
        }
    }
}

/// Cryptographically bound single-use approval token for HighRisk tools.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalToken {
    pub tool_name: String,
    pub plan_hash: String,
    pub nonce: String,
    pub expires_at: u64,
    pub mac_hex: String,
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl ApprovalToken {
    pub fn mint(
        secret: &[u8],
        session_id: &str,
        tool_name: &str,
        plan_hash: &str,
        nonce: &str,
        ttl_secs: u64,
    ) -> Self {
        let expires_at = now_unix_secs() + ttl_secs;
        let mac_hex = Self::compute_mac(secret, session_id, tool_name, plan_hash, nonce, expires_at);
        Self {
            tool_name: tool_name.to_string(),
            plan_hash: plan_hash.to_string(),
            nonce: nonce.to_string(),
            expires_at,
            mac_hex,
        }
    }

    pub fn compute_mac(
        secret: &[u8],
        session_id: &str,
        tool_name: &str,
        plan_hash: &str,
        nonce: &str,
        expires_at: u64,
    ) -> String {
        let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC key");
        mac.update(b"ACTP-APPROVAL-V1|");
        mac.update(session_id.as_bytes());
        mac.update(b"|");
        mac.update(tool_name.as_bytes());
        mac.update(b"|");
        mac.update(plan_hash.as_bytes());
        mac.update(b"|");
        mac.update(nonce.as_bytes());
        mac.update(b"|");
        mac.update(expires_at.to_string().as_bytes());
        let bytes = mac.finalize().into_bytes();
        // 128-bit MAC (16 bytes -> 32 hex chars)
        hex::encode(&bytes[..16])
    }

    pub fn verify(&self, secret: &[u8], session_id: &str, expected_tool: &str, expected_plan_hash: &str) -> bool {
        if self.tool_name != expected_tool || self.plan_hash != expected_plan_hash {
            return false;
        }
        if now_unix_secs() > self.expires_at {
            return false;
        }
        let expected = Self::compute_mac(
            secret,
            session_id,
            &self.tool_name,
            &self.plan_hash,
            &self.nonce,
            self.expires_at,
        );
        constant_time_eq(self.mac_hex.as_bytes(), expected.as_bytes())
    }
}
