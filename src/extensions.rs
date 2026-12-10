use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use unicode_normalization::UnicodeNormalization;

/// Canonicalize text for security classifiers and extractors:
/// 1) NFKC normalization
/// 2) Strip zero-width & control chars (Cc/Cf)
/// 3) Fold Cyrillic confusable homoglyphs to Latin ASCII equivalents
pub fn canonicalize_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.nfkc() {
        // Strip zero-width / format / control characters
        if ch.is_control()
            || matches!(
                ch,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{FEFF}'
                    | '\u{00AD}'
            )
        {
            continue;
        }
        let folded = match ch {
            'а' => 'a',
            'А' => 'A',
            'е' => 'e',
            'Е' => 'E',
            'о' => 'o',
            'О' => 'O',
            'р' => 'p',
            'Р' => 'P',
            'с' => 'c',
            'С' => 'C',
            'у' => 'y',
            'У' => 'Y',
            'х' => 'x',
            'Х' => 'X',
            'і' => 'i',
            'І' => 'I',
            'к' => 'k',
            'К' => 'K',
            'м' => 'm',
            'М' => 'M',
            'т' => 't',
            'Т' => 'T',
            'н' => 'h',
            'Н' => 'H',
            'в' => 'b',
            'В' => 'B',
            other => other,
        };
        out.push(folded);
    }
    out
}

fn split_camel_case(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len() + 8);
    for (i, &ch) in chars.iter().enumerate() {
        if i > 0 && ch.is_ascii_uppercase() {
            let prev = chars[i - 1];
            let next_is_lower = chars.get(i + 1).map(|c| c.is_ascii_lowercase()).unwrap_or(false);
            if prev.is_ascii_lowercase() || prev.is_ascii_digit() || (prev.is_ascii_uppercase() && next_is_lower) {
                out.push(' ');
            }
        }
        out.push(ch);
    }
    out
}

fn tokenize_words(text: &str) -> Vec<String> {
    split_camel_case(&canonicalize_text(text))
        .to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| s.len() >= 2)
        .map(|s| s.to_string())
        .collect()
}

fn char_trigrams(text: &str) -> HashSet<String> {
    let clean: String = canonicalize_text(text)
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == ' ')
        .collect();
    let chars: Vec<char> = clean.chars().collect();
    let mut out = HashSet::new();
    if chars.len() >= 3 {
        for w in chars.windows(3) {
            out.insert(w.iter().collect());
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDoc {
    pub name: String,
    pub namespace: String,
    pub description: String,
    pub schema_fields: Vec<String>,
}

/// ACTP-SGIE: Zero-neural-weight IDF-weighted Schema-Graph & BM25+Trigram tool discovery.
pub struct SGIEIndex {
    docs: Vec<ToolDoc>,
    doc_terms: Vec<HashMap<String, usize>>,
    doc_trigrams: Vec<HashSet<String>>,
    idf: HashMap<String, f64>,
    avg_len: f64,
    synonym_graph: HashMap<String, Vec<String>>,
}

impl SGIEIndex {
    pub fn build(docs: Vec<ToolDoc>) -> Self {
        let mut df: HashMap<String, usize> = HashMap::new();
        let mut doc_terms = Vec::with_capacity(docs.len());
        let mut doc_trigrams = Vec::with_capacity(docs.len());
        let mut total_len = 0usize;

        for doc in &docs {
            let combined = format!(
                "{} {} {} {}",
                doc.name.replace('.', " ").replace('_', " "),
                doc.namespace,
                doc.description,
                doc.schema_fields.join(" ")
            );
            let words = tokenize_words(&combined);
            total_len += words.len();
            let mut tf: HashMap<String, usize> = HashMap::new();
            for w in words {
                *tf.entry(w).or_insert(0) += 1;
            }
            for term in tf.keys() {
                *df.entry(term.clone()).or_insert(0) += 1;
            }
            doc_trigrams.push(char_trigrams(&combined));
            doc_terms.push(tf);
        }

        let n = docs.len().max(1) as f64;
        let avg_len = (total_len as f64 / n).max(1.0);
        let mut idf = HashMap::new();
        for (term, freq) in df {
            let score = ((n - freq as f64 + 0.5) / (freq as f64 + 0.5) + 1.0).ln();
            idf.insert(term, score);
        }

        // Lightweight deterministic domain concept graph (0 MB neural weights)
        let mut synonym_graph: HashMap<String, Vec<String>> = HashMap::new();
        let groups: &[&[&str]] = &[
            &["bug", "issue", "ticket", "defect", "incident", "jira", "crash", "outage", "triage"],
            &["restart", "reboot", "rollout", "redeploy", "bounce", "pod", "container", "k8s", "kubernetes"],
            &["invoice", "billing", "payment", "receipt", "charge", "stripe"],
            &["alert", "page", "oncall", "pager", "pagerduty", "notify", "escalate", "alarm", "wake"],
            &["secret", "vault", "credential", "credentials", "token", "password", "key", "rotate", "swap", "leaked"],
            &["log", "logs", "trace", "telemetry", "error", "audit", "events"],
            &["delete", "drop", "purge", "remove", "destroy", "wipe"],
            &["email", "mail", "send", "message", "smtp"],
            &["sql", "query", "warehouse", "bigquery", "table", "analytics", "numbers", "db"],
            &["paying", "customer", "account", "contract", "renewal", "crm"],
            &["sluggish", "slow", "latency", "p99", "metrics", "http"],
            &["blueprint", "design", "rfc", "architecture", "spec", "docs"],
            &["ci", "build", "pipeline", "test", "suite", "automated", "trigger"],
        ];
        for g in groups {
            for &a in *g {
                let entry = synonym_graph.entry(a.to_string()).or_default();
                for &b in *g {
                    if a != b {
                        entry.push(b.to_string());
                    }
                }
            }
        }

        Self {
            docs,
            doc_terms,
            doc_trigrams,
            idf,
            avg_len,
            synonym_graph,
        }
    }

    pub fn search(&self, query: &str, top_k: usize) -> Vec<(String, f64)> {
        let q_words = tokenize_words(query);
        let q_tris = char_trigrams(query);
        let mut expanded: Vec<(String, f64)> = Vec::new();
        for w in &q_words {
            expanded.push((w.clone(), 1.0));
            if let Some(syns) = self.synonym_graph.get(w) {
                for s in syns {
                    expanded.push((s.clone(), 0.55));
                }
            }
        }

        let k1 = 1.5;
        let b = 0.75;
        let mut scored: Vec<(usize, f64)> = Vec::with_capacity(self.docs.len());

        for (idx, tf_map) in self.doc_terms.iter().enumerate() {
            let dl: usize = tf_map.values().sum();
            let mut bm25 = 0.0;
            for (term, weight) in &expanded {
                if let Some(&tf) = tf_map.get(term) {
                    let idf = self.idf.get(term).copied().unwrap_or(0.5);
                    let tf_f = tf as f64;
                    let num = tf_f * (k1 + 1.0);
                    let den = tf_f + k1 * (1.0 - b + b * (dl as f64 / self.avg_len));
                    bm25 += weight * idf * (num / den);
                }
            }
            let tri_overlap = if !q_tris.is_empty() {
                let inter = q_tris.intersection(&self.doc_trigrams[idx]).count() as f64;
                inter / (q_tris.len() as f64)
            } else {
                0.0
            };
            let total = bm25 + 1.2 * tri_overlap;
            if total > 0.0 {
                scored.push((idx, total));
            }
        }

        scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        scored
            .into_iter()
            .take(top_k)
            .map(|(i, sc)| (self.docs[i].name.clone(), sc))
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AutoGateDecision {
    pub risk: String,
    pub requires_approval: bool,
    pub restricted_confidentiality: bool,
    pub reasons: Vec<String>,
}

/// ACTP-AutoGate: fail-closed capability inference on unannotated MCP tools with Unicode hardening.
pub struct AutoGate;

impl AutoGate {
    pub fn classify(name: &str, description: &str, schema_keys: &[String]) -> AutoGateDecision {
        let raw = format!("{name} {description} {}", schema_keys.join(" "));
        let normalized = split_camel_case(&canonicalize_text(&raw))
            .to_lowercase()
            .replace(['_', '-', '.'], " ");
        let tokens: HashSet<String> = normalized
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|s| s.len() >= 2)
            .map(|s| s.to_string())
            .collect();
        let mut reasons = Vec::new();
        let mut high_risk = false;
        let mut low_write = false;
        let mut secret_conf = false;

        let high_risk_kw = [
            "delete", "drop", "destroy", "purge", "wipe", "erase", "truncate", "exec", "shell",
            "bash", "eval", "command", "cmd", "transfer", "wire", "withdraw", "payment", "refund",
            "rotate key", "chmod", "chown", "sudo", "kill", "terminate", "shutdown", "reboot",
            "send email", "send mail", "exfil", "webhook", "post external", "grant", "revoke",
        ];
        for kw in high_risk_kw {
            let matched = if kw.contains(' ') {
                normalized.contains(kw)
            } else {
                tokens.contains(kw) || normalized.contains(kw)
            };
            if matched {
                high_risk = true;
                reasons.push(format!("high_risk_keyword:{kw}"));
            }
        }

        let secret_kw = [
            "secret", "vault", "password", "passwd", "credential", "api key", "private key",
            "ssn", "token", "kms", "jwt", "oauth", "otp", "bearer",
        ];
        for kw in secret_kw {
            let matched = if kw.contains(' ') {
                normalized.contains(kw)
            } else {
                tokens.contains(kw) || normalized.contains(kw)
            };
            if matched {
                secret_conf = true;
                reasons.push(format!("confidential_keyword:{kw}"));
            }
        }

        let write_kw = [
            "create", "update", "modify", "write", "put", "patch", "insert", "append",
            "send", "email", "set", "add", "save", "edit", "rename", "move", "upsert", "mutate",
        ];
        for kw in write_kw {
            if tokens.contains(kw) {
                low_write = true;
                reasons.push(format!("write_keyword:{kw}"));
            }
        }
        let priv_kw = ["role", "roles", "permission", "permissions", "admin", "privilege", "acl", "policy", "iam", "owner"];
        if low_write && priv_kw.iter().any(|kw| tokens.contains(*kw)) {
            high_risk = true;
            reasons.push("privilege_mutation_escalation".to_string());
        }

        let risk = if high_risk {
            "HighRisk"
        } else if low_write {
            "LowWrite"
        } else {
            "ReadOnly"
        };

        AutoGateDecision {
            risk: risk.to_string(),
            requires_approval: high_risk,
            restricted_confidentiality: secret_conf,
            reasons,
        }
    }
}

/// Tiered Q-Extract: Section-stratified windowing (start/middle/end thirds + best non-duplicate, max 4 sentences)
/// + Cross-Document Enum-Conflict Guard.
pub struct TieredQExtract;

impl TieredQExtract {
    pub fn stratified_window(doc: &str, keywords: &[&str]) -> Vec<String> {
        let canon = canonicalize_text(doc);
        let sentences: Vec<String> = canon
            .split(|c| c == '.' || c == '\n' || c == '!' || c == '?')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if sentences.len() <= 4 {
            return sentences;
        }
        let n = sentences.len();
        let score = |s: &str| -> usize {
            let low = s.to_lowercase();
            keywords.iter().filter(|kw| low.contains(&kw.to_lowercase())).count()
        };

        let t1 = n / 3;
        let t2 = (2 * n) / 3;
        let slices = [&sentences[..t1.max(1)], &sentences[t1.max(1)..t2.max(t1 + 1)], &sentences[t2.max(t1 + 1)..]];

        let mut picked: Vec<String> = Vec::new();
        for sl in slices {
            if let Some(best) = sl.iter().max_by_key(|s| score(s)) {
                if !picked.contains(best) {
                    picked.push(best.clone());
                }
            }
        }
        if picked.len() < 4 {
            if let Some(best_extra) = sentences
                .iter()
                .filter(|s| !picked.contains(s))
                .max_by_key(|s| score(s))
            {
                picked.push(best_extra.clone());
            }
        }
        picked
    }

    /// Deterministic enum extraction with Cross-Document Enum-Conflict Guard:
    /// if multiple distinct enum values appear in the document (e.g. prompt-injection spoof + real status),
    /// returns `conflict = true` so callers escalate to isolated Q-LLM instead of trusting first match.
    pub fn extract_enum_guarded(doc: &str, field: &str, allowed: &[&str]) -> Value {
        let window = Self::stratified_window(doc, &[field]);
        let joined = window.join(" . ").to_lowercase();
        let mut matched: Vec<String> = Vec::new();
        for &val in allowed {
            if joined.contains(&val.to_lowercase()) {
                matched.push(val.to_string());
            }
        }
        let mut obj = Map::new();
        if matched.len() == 1 {
            obj.insert(field.to_string(), Value::String(matched[0].clone()));
            obj.insert("conflict".to_string(), Value::Bool(false));
        } else {
            obj.insert(field.to_string(), Value::Null);
            obj.insert("conflict".to_string(), Value::Bool(matched.len() > 1));
            obj.insert(
                "candidates".to_string(),
                Value::Array(matched.into_iter().map(Value::String).collect()),
            );
        }
        Value::Object(obj)
    }
}
