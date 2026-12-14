//! Discovery reads the same tool table used by the plan verifier.
use super::{ACTPBroker, IntegrityLevel, RiskLevel, ToolSpec};
use crate::{SGIEIndex, ToolDoc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

impl ACTPBroker {
    pub fn find(&self, query: &str, detail: &str, k: usize) -> Value {
        let mut specs: Vec<_> = self.tools.values().collect();
        specs.sort_by_key(|t| &t.name);
        let mut untrusted = false;
        let mut response = if query.trim() == "*" || detail == "catalog" {
            let mut groups = BTreeMap::<&str, Vec<&ToolSpec>>::new();
            for spec in specs {
                groups
                    .entry(spec.name.split('.').next().unwrap())
                    .or_default()
                    .push(spec);
            }
            let mut namespaces = BTreeMap::new();
            for (ns, group) in groups {
                let names: Vec<_> = group.iter().take(3).map(|s| &s.name).collect();
                let mut item = json!({"c":group.len(),"s":names});
                if group
                    .iter()
                    .any(|s| s.output_integrity == IntegrityLevel::Untrusted)
                {
                    untrusted = true;
                    item["untrusted"] = json!(true);
                }
                namespaces.insert(ns, item);
            }
            json!({"m":"cat","n":self.tools.len(),"ns":namespaces})
        } else {
            let docs = specs
                .iter()
                .map(|t| ToolDoc {
                    name: t.name.clone(),
                    namespace: t.namespace.clone(),
                    description: t.description.clone(),
                    schema_fields: t.arg_types.keys().cloned().collect(),
                })
                .collect();
            let index = SGIEIndex::build(docs);
            let mut items = Vec::new();
            for (name, _) in index.search(query, k.min(100)) {
                let t = &self.tools[&name];
                let flag = t.output_integrity == IntegrityLevel::Untrusted;
                untrusted |= flag;
                let (risk, code) = match t.risk {
                    RiskLevel::ReadOnly => ("READ_ONLY", "R"),
                    RiskLevel::LowWrite => ("LOW_WRITE", "W"),
                    RiskLevel::HighRisk => ("HIGH_SINK", "H"),
                };
                let args: BTreeMap<_, _> = t.arg_types.iter().collect();
                if detail == "full" {
                    let properties: BTreeMap<_, _> = args
                        .iter()
                        .map(|(key, ty)| (key, json!({"type":ty})))
                        .collect();
                    let schema =
                        json!({"type":"object","properties":properties,"required":t.required_args});
                    let hash = hex::encode(Sha256::digest(schema.to_string().as_bytes()));
                    let summary: String = t
                        .description
                        .chars()
                        .map(|c| if c.is_control() { ' ' } else { c })
                        .take(160)
                        .collect();
                    let integrity = match t.output_integrity {
                        IntegrityLevel::Trusted => "TRUSTED",
                        IntegrityLevel::SanitizedStructural => "ENDORSED",
                        IntegrityLevel::Untrusted => "UNTRUSTED",
                    };
                    items.push(json!({"name":name,"risk":risk,"egress":t.egress_principal,"summary":summary,"hash":&hash[..16],"integrity":integrity,"schema":schema,"untrusted_metadata":flag}));
                } else {
                    let fields = args
                        .iter()
                        .map(|(key, ty)| {
                            format!(
                                "{}{}:{}",
                                key,
                                if t.required_args.contains(key) {
                                    ""
                                } else {
                                    "?"
                                },
                                ty
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(",");
                    let marker = if flag { " [UNTRUSTED]" } else { "" };
                    items.push(json!(format!("{name}({fields})->json !{code}{marker}")));
                }
            }
            json!({"m":if detail=="full" {"full"} else {"c"},"t":items})
        };
        if untrusted {
            self.control_tainted.store(true, Ordering::SeqCst);
            response["control_plane_taint"] = json!("UNTRUSTED");
            response["untrusted_metadata"] = json!(true);
        }
        response
    }
}
