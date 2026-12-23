use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CorsPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, rename = "allowOrigins")]
    pub allow_origins: Vec<String>,
    #[serde(default, rename = "allowMethods")]
    pub allow_methods: Vec<String>,
    #[serde(default, rename = "allowHeaders")]
    pub allow_headers: Vec<String>,
    #[serde(default, rename = "exposeHeaders")]
    pub expose_headers: Vec<String>,
    #[serde(default, rename = "allowCredentials")]
    pub allow_credentials: bool,
    #[serde(default, rename = "maxAgeSec")]
    pub max_age_sec: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyInstance {
    #[serde(default)]
    pub id: String,
    #[serde(default, rename = "pluginId")]
    pub plugin_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub phase: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub condition: String,
    #[serde(default)]
    pub config: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyFlow {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, rename = "pathOperator")]
    pub path_operator: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub policies: Vec<PolicyInstance>,
}

fn default_true() -> bool {
    true
}

pub fn parse_policy_flows(raw: &Value) -> Vec<PolicyFlow> {
    serde_json::from_value::<Vec<PolicyFlow>>(raw.clone()).unwrap_or_default()
}

fn parse_string_or_list(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::String(s)) => parse_name_list(s),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str())
            .flat_map(parse_name_list)
            .collect(),
        _ => Vec::new(),
    }
}

/// Parses cors_json supporting both the dashboard UI format (allowOrigin/allowHeaders strings,
/// maxAgeSeconds) and the array format (allowOrigins/allowHeaders arrays, maxAgeSec).
pub fn parse_cors_policy(raw: &Value) -> Option<CorsPolicy> {
    let obj = raw.as_object()?;
    if obj.is_empty() {
        return None;
    }

    let enabled = obj
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut allow_origins = parse_string_or_list(obj.get("allowOrigins"));
    if allow_origins.is_empty() {
        allow_origins = parse_string_or_list(obj.get("allowOrigin"));
    }

    let allow_methods = parse_string_or_list(obj.get("allowMethods"));
    let allow_headers = parse_string_or_list(obj.get("allowHeaders"));
    let expose_headers = parse_string_or_list(obj.get("exposeHeaders"));

    let allow_credentials = obj
        .get("allowCredentials")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let max_age_sec = obj
        .get("maxAgeSec")
        .or_else(|| obj.get("maxAgeSeconds"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;

    Some(CorsPolicy {
        enabled,
        allow_origins,
        allow_methods,
        allow_headers,
        expose_headers,
        allow_credentials,
        max_age_sec,
    })
}

/// Evaluates CORS origin safely (blocks wildcard "*" when allowCredentials is true).
pub fn evaluate_cors_origin(policy: &CorsPolicy, origin: Option<&str>) -> Option<String> {
    if !policy.enabled {
        return None;
    }
    let req_origin = origin
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| !s.is_empty());
    if policy.allow_origins.is_empty() {
        // M-2: never reflect an arbitrary Origin together with credentials.
        return if policy.allow_credentials {
            None
        } else {
            Some("*".to_string())
        };
    }

    let has_wildcard = policy.allow_origins.iter().any(|o| o.trim() == "*");
    if has_wildcard {
        return if policy.allow_credentials {
            None
        } else {
            Some("*".to_string())
        };
    }

    let candidate = req_origin?;
    policy
        .allow_origins
        .iter()
        .map(|o| o.trim().trim_end_matches('/'))
        .find(|o| !o.is_empty() && o.eq_ignore_ascii_case(candidate))
        .map(str::to_string)
}

/// Matches enabled Policy Studio flows for the incoming relative path and HTTP method.
pub fn collect_matching_policies<'a>(
    flows: &'a [PolicyFlow],
    context_prefix: &str,
    normalized_path: &str,
    method: &str,
    phase: &str,
) -> Vec<&'a PolicyInstance> {
    let rel = normalized_path
        .strip_prefix(context_prefix)
        .unwrap_or(normalized_path);
    let rel_norm = if rel.is_empty() {
        "/"
    } else if rel.starts_with('/') {
        rel
    } else {
        normalized_path
    };

    let mut matched = Vec::new();
    for flow in flows {
        if !flow.enabled {
            continue;
        }
        if !flow.methods.is_empty()
            && !flow
                .methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(method))
        {
            continue;
        }
        let pattern = if flow.path.trim().is_empty() {
            "/"
        } else {
            flow.path.trim()
        };
        let path_ok = if pattern == "/" || pattern == "/*" {
            true
        } else if flow.path_operator.eq_ignore_ascii_case("EQUALS") {
            rel_norm == pattern || normalized_path == pattern
        } else {
            rel_norm.starts_with(pattern) || normalized_path.starts_with(pattern)
        };
        if !path_ok {
            continue;
        }
        for pol in &flow.policies {
            if pol.enabled && pol.phase.eq_ignore_ascii_case(phase) {
                matched.push(pol);
            }
        }
    }
    matched
}

pub fn has_body_transform_policy(policies: &[&PolicyInstance]) -> bool {
    policies.iter().any(|p| {
        matches!(
            p.plugin_id.as_str(),
            "json-to-json" | "policy-assign-content" | "json-to-xml" | "xml-to-json"
        )
    })
}

/// Parses comma-separated key=value pairs (e.g. "X-A=1, X-B={#tenant}").
pub fn parse_kv_pairs(raw: &str, vars: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            if key.is_empty() {
                continue;
            }
            let mut val = v.trim().to_string();
            for (var_key, var_val) in vars {
                val = val.replace(var_key, var_val);
            }
            out.push((key.to_string(), val));
        }
    }
    out
}

pub fn parse_name_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn get_config_str<'a>(pol: &'a PolicyInstance, key: &str) -> Option<&'a str> {
    pol.config.get(key).and_then(|v| v.as_str())
}

/// Rewrites URI query string according to transform-queryparams policy config.
pub fn apply_query_param_policy(
    raw_query: Option<&str>,
    pol: &PolicyInstance,
    vars: &[(&str, &str)],
) -> String {
    let mut pairs: Vec<(String, String)> = raw_query
        .unwrap_or("")
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|part| {
            if let Some((k, v)) = part.split_once('=') {
                (k.to_string(), v.to_string())
            } else {
                (part.to_string(), String::new())
            }
        })
        .collect();

    if let Some(remove_raw) = get_config_str(pol, "removeParams") {
        let removes = parse_name_list(remove_raw);
        pairs.retain(|(k, _)| !removes.iter().any(|r| r.eq_ignore_ascii_case(k)));
    }
    if let Some(add_raw) = get_config_str(pol, "addParams") {
        for (k, v) in parse_kv_pairs(add_raw, vars) {
            pairs.retain(|(ek, _)| !ek.eq_ignore_ascii_case(&k));
            pairs.push((k, v));
        }
    }
    pairs
        .into_iter()
        .map(|(k, v)| if v.is_empty() { k } else { format!("{}={}", k, v) })
        .collect::<Vec<_>>()
        .join("&")
}

fn insert_nested_path(target: &mut Map<String, Value>, dot_path: &str, val: Value) {
    let segments: Vec<&str> = dot_path
        .split('.')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        return;
    }
    let mut curr = target;
    for seg in &segments[..segments.len() - 1] {
        let entry = curr
            .entry((*seg).to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if !entry.is_object() {
            *entry = Value::Object(Map::new());
        }
        curr = entry.as_object_mut().expect("object guaranteed");
    }
    curr.insert(segments[segments.len() - 1].to_string(), val);
}

/// Real JOLT shift + default transformation executed natively in Rust.
pub fn apply_jolt_spec(input_json: &str, spec_json: &str) -> Option<String> {
    let input: Value = serde_json::from_str(input_json).ok()?;
    let ops: Vec<Value> = serde_json::from_str(spec_json).ok()?;
    let mut current = input;

    for op in ops {
        let op_name = op.get("operation").and_then(|v| v.as_str()).unwrap_or("");
        let Some(spec) = op.get("spec").and_then(|v| v.as_object()) else {
            continue;
        };
        if op_name.eq_ignore_ascii_case("shift") {
            let mut next = Map::new();
            if let Some(src_obj) = current.as_object() {
                for (src_key, dest_val) in spec {
                    if let (Some(found), Some(dest_path)) =
                        (src_obj.get(src_key), dest_val.as_str())
                    {
                        insert_nested_path(&mut next, dest_path, found.clone());
                    }
                }
            }
            current = Value::Object(next);
        } else if op_name.eq_ignore_ascii_case("default") {
            if let Some(obj) = current.as_object_mut() {
                for (k, v) in spec {
                    obj.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
    }

    serde_json::to_string(&current).ok()
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn sanitize_xml_tag(tag: &str) -> String {
    let cleaned: String = tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty()
        || cleaned
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false)
    {
        format!("item_{}", cleaned)
    } else {
        cleaned
    }
}

fn json_value_to_xml(tag: &str, value: &Value) -> String {
    let safe_tag = sanitize_xml_tag(tag);
    match value {
        Value::Null => format!("<{}/>", safe_tag),
        Value::Bool(b) => format!("<{}>{}</{}>", safe_tag, b, safe_tag),
        Value::Number(n) => format!("<{}>{}</{}>", safe_tag, n, safe_tag),
        Value::String(s) => format!("<{}>{}</{}>", safe_tag, escape_xml(s), safe_tag),
        Value::Array(arr) => {
            let items: String = arr
                .iter()
                .map(|v| json_value_to_xml("item", v))
                .collect::<Vec<_>>()
                .join("");
            format!("<{}>{}</{}>", safe_tag, items, safe_tag)
        }
        Value::Object(map) => {
            let children: String = map
                .iter()
                .map(|(k, v)| json_value_to_xml(k, v))
                .collect::<Vec<_>>()
                .join("");
            format!("<{}>{}</{}>", safe_tag, children, safe_tag)
        }
    }
}

pub fn json_to_xml_string(input: &str, root_element: &str) -> Option<String> {
    let val: Value = serde_json::from_str(input).ok()?;
    let root = if root_element.trim().is_empty() {
        "ArahintResponse"
    } else {
        root_element.trim()
    };
    Some(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>{}",
        json_value_to_xml(root, &val)
    ))
}

/// Lightweight deterministic XML element parser -> JSON object for flat/nested REST/SOAP payloads.
pub fn xml_to_json_string(xml: &str) -> Option<String> {
    let trimmed = xml.trim();
    if !trimmed.starts_with('<') {
        return None;
    }
    let re = regex::Regex::new(r"(?s)<([A-Za-z_][A-Za-z0-9_:\-]*)(?:\s[^>]*)?>([^<]*)</[A-Za-z_][A-Za-z0-9_:\-]*>").ok()?;
    let mut map = Map::new();
    for cap in re.captures_iter(trimmed) {
        let raw_key = cap.get(1)?.as_str();
        let key = raw_key
            .rsplit_once(':')
            .map(|(_, local)| local)
            .unwrap_or(raw_key);
        let text = cap.get(2)?.as_str().trim();
        let val = if let Ok(n) = text.parse::<i64>() {
            Value::Number(n.into())
        } else if let Ok(f) = text.parse::<f64>() {
            serde_json::Number::from_f64(f)
                .map(Value::Number)
                .unwrap_or_else(|| Value::String(text.to_string()))
        } else if text.eq_ignore_ascii_case("true") {
            Value::Bool(true)
        } else if text.eq_ignore_ascii_case("false") {
            Value::Bool(false)
        } else {
            Value::String(text.to_string())
        };
        map.insert(key.to_string(), val);
    }
    if map.is_empty() {
        return None;
    }
    serde_json::to_string(&Value::Object(map)).ok()
}

/// Runs a pipeline of body-transformation policies sequentially, returning (body, optional content_type, applied_names).
pub fn execute_body_policies(
    policies: &[&PolicyInstance],
    initial_body: &[u8],
    tenant_slug: &str,
    trace_id: &str,
) -> (Vec<u8>, Option<&'static str>, Vec<String>) {
    let Ok(mut text) = std::str::from_utf8(initial_body).map(str::to_string) else {
        return (initial_body.to_vec(), None, Vec::new());
    };
    let mut override_ct: Option<&'static str> = None;
    let mut applied = Vec::new();
    let now_iso = Utc::now().to_rfc3339();

    for pol in policies {
        match pol.plugin_id.as_str() {
            "json-to-json" => {
                if let Some(spec) = get_config_str(pol, "joltSpec") {
                    if let Some(out) = apply_jolt_spec(&text, spec) {
                        text = out;
                        override_ct = Some("application/json; charset=utf-8");
                        applied.push("json-to-json".to_string());
                    }
                }
            }
            "policy-assign-content" => {
                if let Some(template) = get_config_str(pol, "template") {
                    let rendered = template
                        .replace("{#content}", &text)
                        .replace("{#request.content}", &text)
                        .replace("{#now}", &now_iso)
                        .replace("{#tenant}", tenant_slug)
                        .replace("{#traceId}", trace_id);
                    text = rendered;
                    let ct = get_config_str(pol, "contentType").unwrap_or("application/json");
                    override_ct = if ct.contains("xml") {
                        Some("application/xml; charset=utf-8")
                    } else if ct.contains("text/plain") {
                        Some("text/plain; charset=utf-8")
                    } else {
                        Some("application/json; charset=utf-8")
                    };
                    applied.push("policy-assign-content".to_string());
                }
            }
            "json-to-xml" => {
                let root = get_config_str(pol, "rootElement").unwrap_or("ArahintResponse");
                if let Some(xml) = json_to_xml_string(&text, root) {
                    text = xml;
                    override_ct = Some("application/xml; charset=utf-8");
                    applied.push("json-to-xml".to_string());
                }
            }
            "xml-to-json" => {
                if let Some(json) = xml_to_json_string(&text) {
                    text = json;
                    override_ct = Some("application/json; charset=utf-8");
                    applied.push("xml-to-json".to_string());
                }
            }
            _ => {}
        }
    }

    (text.into_bytes(), override_ct, applied)
}

/// Extracts required OAuth2/JWT scopes configured on any enabled oauth2/jwt policy card.
pub fn extract_required_scopes_from_flows(flows: &[PolicyFlow]) -> Vec<String> {
    let mut scopes = Vec::new();
    for flow in flows {
        if !flow.enabled {
            continue;
        }
        for pol in &flow.policies {
            if !pol.enabled {
                continue;
            }
            if matches!(pol.plugin_id.as_str(), "oauth2" | "jwt") {
                if let Some(raw) = get_config_str(pol, "requiredScopes") {
                    for s in parse_name_list(raw) {
                        if !scopes.contains(&s) {
                            scopes.push(s);
                        }
                    }
                }
            }
        }
    }
    scopes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jolt_shift_and_default_work() {
        let input = r#"{"transactionId":"trx_1","amount":50000,"currency":"IDR"}"#;
        let spec = r#"[
            {"operation":"shift","spec":{"transactionId":"payment.id","amount":"payment.total"}},
            {"operation":"default","spec":{"gateway":"Arahint"}}
        ]"#;
        let out = apply_jolt_spec(input, spec).unwrap();
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["payment"]["id"], "trx_1");
        assert_eq!(parsed["payment"]["total"], 50000);
        assert_eq!(parsed["gateway"], "Arahint");
    }

    #[test]
    fn json_xml_roundtrip() {
        let xml = json_to_xml_string(r#"{"status":"OK","amount":100}"#, "Resp").unwrap();
        assert!(xml.contains("<Resp>"));
        assert!(xml.contains("<status>OK</status>"));
        let json = xml_to_json_string(&xml).unwrap();
        let parsed: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["status"], "OK");
        assert_eq!(parsed["amount"], 100);
    }

    #[test]
    fn parse_cors_policy_accepts_dashboard_shape() {
        let raw = serde_json::json!({
            "enabled": true,
            "allowOrigin": "https://lms.arahint.id/, https://app.arahint.id",
            "allowMethods": ["GET", "POST", "OPTIONS"],
            "allowHeaders": "Authorization, Content-Type, X-Idempotency-Key",
            "allowCredentials": true,
            "maxAgeSeconds": 86400
        });
        let policy = parse_cors_policy(&raw).expect("dashboard cors_json should parse");
        assert!(policy.enabled);
        assert_eq!(
            policy.allow_origins,
            vec!["https://lms.arahint.id/", "https://app.arahint.id"]
        );
        assert_eq!(
            policy.allow_headers,
            vec!["Authorization", "Content-Type", "X-Idempotency-Key"]
        );
        assert_eq!(policy.max_age_sec, 86400);
        assert_eq!(
            evaluate_cors_origin(&policy, Some("https://lms.arahint.id")).as_deref(),
            Some("https://lms.arahint.id")
        );
    }
}
