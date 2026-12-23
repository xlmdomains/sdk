use candid::{CandidType, Decode, Deserialize, Encode, Nat, Principal};
use ic_cdk::api::{is_controller, msg_caller, time};
use ic_cdk::management_canister::{
    http_request as mgmt_http_request, HttpHeader, HttpMethod,
    HttpRequestArgs, HttpRequestResult, TransformArgs, TransformContext, TransformFunc,
};
use ic_cdk_macros::{init, query, update};
use ic_stable_structures::memory_manager::{MemoryId, MemoryManager, VirtualMemory};
use ic_stable_structures::storable::Bound;
use ic_stable_structures::{DefaultMemoryImpl, StableBTreeMap, StableCell, Storable};
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::cell::RefCell;

type Memory = VirtualMemory<DefaultMemoryImpl>;

pub const MAX_RESPONSE_BYTES_CAP: u64 = 2_000_000;
pub const MIN_RESPONSE_BYTES_FLOOR: u64 = 1_024;
const ONE_MINUTE_NS: u64 = 60_000_000_000;

// Strictly isolated Stable Memory IDs (0, 1, 10, 20, 30; reserving 31..=32)
const MEM_CONFIG: MemoryId = MemoryId::new(0);
const MEM_SECRETS: MemoryId = MemoryId::new(1);
const MEM_UPSTREAMS: MemoryId = MemoryId::new(10);
const MEM_CACHE: MemoryId = MemoryId::new(20);
const MEM_RATE_LIMITS: MemoryId = MemoryId::new(30);

macro_rules! impl_cbor_storable {
    ($($t:ty),+ $(,)?) => {
        $(
            impl Storable for $t {
                fn to_bytes(&self) -> Cow<'_, [u8]> {
                    Cow::Owned(cbor_encode(self))
                }

                fn into_bytes(self) -> Vec<u8> {
                    cbor_encode(&self)
                }

                fn from_bytes(bytes: Cow<'_, [u8]>) -> Self {
                    cbor_decode(bytes.as_ref())
                }

                const BOUND: Bound = Bound::Unbounded;
            }
        )+
    };
}

fn cbor_encode<T: Serialize>(value: &T) -> Vec<u8> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).expect("CBOR serialization failed");
    buf
}

fn cbor_decode<T: DeserializeOwned>(bytes: &[u8]) -> T {
    ciborium::from_reader(bytes).expect("CBOR deserialization failed")
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InitArgs {
    pub default_rate_limit_per_min: Option<u32>,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProxyConfig {
    pub default_rate_limit_per_min: u32,
    pub default_cache_ttl_secs: u64,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            default_rate_limit_per_min: 60,
            default_cache_ttl_secs: 30,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StoredSecret {
    pub name: String,
    pub value: String,
    pub updated_at_ns: u64,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SecretSummary {
    pub name: String,
    pub masked_preview: String,
    pub updated_at_ns: u64,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UpsertUpstreamInput {
    pub id: String,
    pub base_url: String,
    pub secret_name: Option<String>,
    pub secret_header_name: Option<String>,
    pub secret_header_prefix: Option<String>,
    pub max_response_bytes: Option<u64>,
    pub replicated: Option<bool>,
    pub cache_ttl_secs: Option<u64>,
    pub allow_public: bool,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UpstreamRule {
    pub id: String,
    pub base_url: String,
    pub secret_name: Option<String>,
    pub secret_header_name: Option<String>,
    pub secret_header_prefix: Option<String>,
    pub max_response_bytes: u64,
    pub replicated: bool,
    pub cache_ttl_secs: u64,
    pub allow_public: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CachedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub expires_at_ns: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RateWindow {
    pub window_start_ns: u64,
    pub count: u32,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyCallMethod {
    GET,
    POST,
    HEAD,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct ProxyCallRequest {
    pub upstream_id: String,
    pub path_and_query: String,
    pub method: ProxyCallMethod,
    pub extra_headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct ProxyCallResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
    pub cached: bool,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct GatewayHttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct GatewayHttpResponse {
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
    pub upgrade: Option<bool>,
}

impl_cbor_storable!(
    ProxyConfig,
    StoredSecret,
    UpstreamRule,
    CachedResponse,
    RateWindow
);

thread_local! {
    static MEMORY_MANAGER: RefCell<MemoryManager<DefaultMemoryImpl>> =
        RefCell::new(MemoryManager::init(DefaultMemoryImpl::default()));

    static CONFIG: RefCell<StableCell<ProxyConfig, Memory>> = RefCell::new(
        StableCell::init(
            MEMORY_MANAGER.with(|m| m.borrow().get(MEM_CONFIG)),
            ProxyConfig::default()
        )
    );

    static SECRETS: RefCell<StableBTreeMap<String, StoredSecret, Memory>> = RefCell::new(
        StableBTreeMap::init(MEMORY_MANAGER.with(|m| m.borrow().get(MEM_SECRETS)))
    );

    static UPSTREAMS: RefCell<StableBTreeMap<String, UpstreamRule, Memory>> = RefCell::new(
        StableBTreeMap::init(MEMORY_MANAGER.with(|m| m.borrow().get(MEM_UPSTREAMS)))
    );

    static RESPONSE_CACHE: RefCell<StableBTreeMap<String, CachedResponse, Memory>> = RefCell::new(
        StableBTreeMap::init(MEMORY_MANAGER.with(|m| m.borrow().get(MEM_CACHE)))
    );

    static RATE_LIMITS: RefCell<StableBTreeMap<String, RateWindow, Memory>> = RefCell::new(
        StableBTreeMap::init(MEMORY_MANAGER.with(|m| m.borrow().get(MEM_RATE_LIMITS)))
    );
}

#[init]
fn init(args: Option<InitArgs>) {
    if let Some(arg) = args {
        CONFIG.with(|cell| {
            let mut c = cell.borrow_mut();
            let mut next = c.get().clone();
            if let Some(limit) = arg.default_rate_limit_per_min {
                next.default_rate_limit_per_min = limit.max(1);
            }
            c.set(next);
        });
    }
}

fn ensure_controller() -> Result<(), String> {
    let caller = msg_caller();
    if caller == candid::Principal::anonymous() || !is_controller(&caller) {
        return Err("Unauthorized: controller permission required.".to_string());
    }
    Ok(())
}

/// Validates an upstream base URL strictly: HTTPS only, no credentials in URL,
/// and blocks localhost, loopback, link-local metadata endpoints, and private IPs.
pub fn validate_https_upstream_url(raw_url: &str) -> Result<String, String> {
    let trimmed = raw_url.trim();
    if trimmed.len() < 12 || trimmed.chars().any(char::is_control) || trimmed.contains(char::is_whitespace) {
        return Err("Malformed upstream URL.".to_string());
    }
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| "Upstream URL must strictly use https:// scheme.".to_string())?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("Upstream URL authority missing or contains forbidden credentials.".to_string());
    }

    let host_no_port = if authority.starts_with('[') {
        let end = authority.find(']').ok_or_else(|| "Invalid IPv6 bracket host.".to_string())?;
        authority[1..end].to_ascii_lowercase()
    } else {
        authority.split(':').next().unwrap_or("").to_ascii_lowercase()
    };

    if host_no_port.is_empty() {
        return Err("Upstream host cannot be empty.".to_string());
    }
    if host_no_port == "localhost"
        || host_no_port.ends_with(".localhost")
        || host_no_port.ends_with(".local")
        || host_no_port.ends_with(".internal")
        || host_no_port == "::1"
        || host_no_port.starts_with("fe80:")
        || host_no_port.starts_with("fc")
        || host_no_port.starts_with("fd")
    {
        return Err(format!("Blocked local/internal upstream host: {host_no_port}"));
    }

    if let Ok(ipv4) = host_no_port.parse::<std::net::Ipv4Addr>() {
        let octets = ipv4.octets();
        let blocked = ipv4.is_loopback()
            || ipv4.is_private()
            || ipv4.is_link_local()
            || ipv4.is_unspecified()
            || ipv4.is_multicast()
            || (octets[0] == 100 && (64..=127).contains(&octets[1]));
        if blocked {
            return Err(format!("Blocked non-public IPv4 upstream host: {host_no_port}"));
        }
    } else if !host_no_port.contains('.') {
        return Err("Upstream hostname must be a fully-qualified domain name.".to_string());
    }

    Ok(trimmed.trim_end_matches('/').to_string())
}

/// Masks secret material cleanly so management/listing calls never return plaintext secrets.
pub fn mask_secret_value(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 8 {
        return "********".to_string();
    }
    let prefix: String = chars.iter().take(4).collect();
    let suffix: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{prefix}...{suffix}")
}

/// Rejects HTTP 300..=399 redirects instead of following redirects off allowlisted origins.
pub fn is_redirect_status(status_code: u16) -> bool {
    (300..=399).contains(&status_code)
}

fn nat_status_to_u16(status: &Nat) -> u16 {
    status
        .0
        .to_u64_digits()
        .first()
        .copied()
        .unwrap_or(502)
        .min(u16::MAX as u64) as u16
}

/// Strips volatile/sensitive headers, sorts headers deterministically for subnet consensus,
/// and caps the response body at <= 2,000,000 bytes.
pub fn sanitize_http_response(res: &HttpRequestResult, max_bytes: u64) -> HttpRequestResult {
    let cap = max_bytes.clamp(MIN_RESPONSE_BYTES_FLOOR, MAX_RESPONSE_BYTES_CAP) as usize;
    let mut headers: Vec<HttpHeader> = res
        .headers
        .iter()
        .filter(|h| {
            let k = h.name.trim().to_ascii_lowercase();
            !matches!(
                k.as_str(),
                "date"
                    | "x-request-id"
                    | "x-trace-id"
                    | "cf-ray"
                    | "cf-cache-status"
                    | "etag"
                    | "age"
                    | "expires"
                    | "last-modified"
                    | "set-cookie"
                    | "www-authenticate"
                    | "authorization"
                    | "proxy-authorization"
            )
        })
        .cloned()
        .collect();
    headers.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.value.cmp(&b.value))
    });

    let body = if res.body.len() > cap {
        res.body[..cap].to_vec()
    } else {
        res.body.clone()
    };

    HttpRequestResult {
        status: res.status.clone(),
        headers,
        body,
    }
}

pub fn evaluate_rate_limit(
    existing: Option<RateWindow>,
    now_ns: u64,
    window_ns: u64,
    limit: u32,
) -> Result<RateWindow, String> {
    let eff_limit = limit.max(1);
    let eff_window = window_ns.max(1_000_000_000);
    match existing {
        Some(win) if now_ns.saturating_sub(win.window_start_ns) < eff_window => {
            if win.count >= eff_limit {
                return Err(format!("Rate limit exceeded ({eff_limit} requests per window)."));
            }
            Ok(RateWindow {
                window_start_ns: win.window_start_ns,
                count: win.count.saturating_add(1),
            })
        }
        _ => Ok(RateWindow {
            window_start_ns: now_ns,
            count: 1,
        }),
    }
}

fn current_canister_principal() -> Principal {
    #[cfg(target_arch = "wasm32")]
    {
        ic_cdk::api::canister_self()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Principal::management_canister()
    }
}

pub fn build_outcall_args(
    rule: &UpstreamRule,
    path_and_query: &str,
    method: ProxyCallMethod,
    headers: Vec<HttpHeader>,
    body: Option<Vec<u8>>,
) -> Result<HttpRequestArgs, String> {
    let base = validate_https_upstream_url(&rule.base_url)?;
    let suffix = path_and_query.trim();
    if suffix.contains("..") || suffix.contains('@') || suffix.contains("://") {
        return Err("Invalid path_and_query traversal or authority injection.".to_string());
    }
    let normalized_suffix = if suffix.is_empty() || suffix == "/" {
        String::new()
    } else if suffix.starts_with('/') || suffix.starts_with('?') {
        suffix.to_string()
    } else {
        format!("/{suffix}")
    };
    let full_url = format!("{base}{normalized_suffix}");
    let capped_bytes = rule
        .max_response_bytes
        .clamp(MIN_RESPONSE_BYTES_FLOOR, MAX_RESPONSE_BYTES_CAP);
    let context_bytes = Encode!(&capped_bytes).map_err(|e| format!("Context encode error: {e}"))?;

    let mgmt_method = match method {
        ProxyCallMethod::GET => HttpMethod::GET,
        ProxyCallMethod::POST => HttpMethod::POST,
        ProxyCallMethod::HEAD => HttpMethod::HEAD,
    };

    Ok(HttpRequestArgs {
        url: full_url,
        max_response_bytes: Some(capped_bytes),
        method: mgmt_method,
        headers,
        body,
        transform: Some(TransformContext {
            context: context_bytes,
            function: TransformFunc(candid::Func {
                method: "transform_proxy_response".to_string(),
                principal: current_canister_principal(),
            }),
        }),
        is_replicated: Some(rule.replicated),
    })
}

fn cache_key(upstream_id: &str, path_and_query: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(upstream_id.as_bytes());
    hasher.update(b":");
    hasher.update(path_and_query.as_bytes());
    hex::encode(hasher.finalize())
}

#[query]
fn get_config() -> ProxyConfig {
    CONFIG.with(|c| c.borrow().get().clone())
}

#[update]
fn update_config(next: ProxyConfig) -> Result<ProxyConfig, String> {
    ensure_controller()?;
    let sanitized = ProxyConfig {
        default_rate_limit_per_min: next.default_rate_limit_per_min.max(1),
        default_cache_ttl_secs: next.default_cache_ttl_secs.min(86_400),
    };
    CONFIG.with(|c| {
        c.borrow_mut().set(sanitized.clone());
    });
    Ok(sanitized)
}

#[update]
fn set_secret(name: String, value: String) -> Result<SecretSummary, String> {
    ensure_controller()?;
    let clean_name = name.trim().to_string();
    if clean_name.is_empty() || clean_name.len() > 64 {
        return Err("Secret name must be 1..=64 characters.".to_string());
    }
    if value.trim().is_empty() {
        return Err("Secret value cannot be empty.".to_string());
    }
    let now_ns = time();
    let entry = StoredSecret {
        name: clean_name.clone(),
        value,
        updated_at_ns: now_ns,
    };
    let summary = SecretSummary {
        name: clean_name.clone(),
        masked_preview: mask_secret_value(&entry.value),
        updated_at_ns: now_ns,
    };
    SECRETS.with(|map| {
        map.borrow_mut().insert(clean_name, entry);
    });
    Ok(summary)
}

#[update]
fn delete_secret(name: String) -> Result<bool, String> {
    ensure_controller()?;
    let clean_name = name.trim().to_string();
    Ok(SECRETS.with(|map| map.borrow_mut().remove(&clean_name).is_some()))
}

#[query]
fn list_secrets() -> Result<Vec<SecretSummary>, String> {
    ensure_controller()?;
    let out = SECRETS.with(|map| {
        map.borrow()
            .iter()
            .map(|entry| {
                let val = entry.value();
                SecretSummary {
                    name: entry.key().clone(),
                    masked_preview: mask_secret_value(&val.value),
                    updated_at_ns: val.updated_at_ns,
                }
            })
            .collect()
    });
    Ok(out)
}

#[update]
fn upsert_upstream(input: UpsertUpstreamInput) -> Result<UpstreamRule, String> {
    ensure_controller()?;
    let id = input.id.trim().to_string();
    if id.is_empty() || id.len() > 48 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err("Upstream id must match [a-zA-Z0-9_-]{1,48}.".to_string());
    }
    let clean_url = validate_https_upstream_url(&input.base_url)?;
    let default_ttl = get_config().default_cache_ttl_secs;
    let rule = UpstreamRule {
        id: id.clone(),
        base_url: clean_url,
        secret_name: input.secret_name.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        secret_header_name: input.secret_header_name.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        secret_header_prefix: input.secret_header_prefix,
        max_response_bytes: input
            .max_response_bytes
            .unwrap_or(512_000)
            .clamp(MIN_RESPONSE_BYTES_FLOOR, MAX_RESPONSE_BYTES_CAP),
        replicated: input.replicated.unwrap_or(false),
        cache_ttl_secs: input.cache_ttl_secs.unwrap_or(default_ttl).min(86_400),
        allow_public: input.allow_public,
    };
    UPSTREAMS.with(|map| {
        map.borrow_mut().insert(id, rule.clone());
    });
    Ok(rule)
}

#[update]
fn remove_upstream(id: String) -> Result<bool, String> {
    ensure_controller()?;
    let clean_id = id.trim().to_string();
    Ok(UPSTREAMS.with(|map| map.borrow_mut().remove(&clean_id).is_some()))
}

#[query]
fn list_upstreams() -> Vec<UpstreamRule> {
    UPSTREAMS.with(|map| map.borrow().iter().map(|entry| entry.value().clone()).collect())
}

#[update]
fn clear_cache() -> Result<u64, String> {
    ensure_controller()?;
    let removed = RESPONSE_CACHE.with(|map| {
        let mut m = map.borrow_mut();
        let keys: Vec<String> = m.iter().map(|e| e.key().clone()).collect();
        let count = keys.len() as u64;
        for k in keys {
            m.remove(&k);
        }
        count
    });
    Ok(removed)
}

#[query]
fn transform_proxy_response(args: TransformArgs) -> HttpRequestResult {
    let max_bytes = Decode!(&args.context, u64).unwrap_or(MAX_RESPONSE_BYTES_CAP);
    sanitize_http_response(&args.response, max_bytes)
}

async fn execute_proxy_internal(req: ProxyCallRequest) -> Result<ProxyCallResponse, String> {
    let clean_upstream_id = req.upstream_id.trim().to_string();
    let rule = UPSTREAMS
        .with(|map| map.borrow().get(&clean_upstream_id))
        .ok_or_else(|| format!("Unknown upstream rule: {}", req.upstream_id))?;

    let caller = msg_caller();
    if caller == candid::Principal::anonymous() && !rule.allow_public {
        return Err("Authentication required: anonymous callers may only invoke allow_public upstreams.".to_string());
    }

    let now_ns = time();
    let cfg = get_config();
    let rl_key = format!("{}:{}", caller.to_text(), rule.id);
    let next_win = RATE_LIMITS.with(|map| {
        let existing = map.borrow().get(&rl_key);
        evaluate_rate_limit(existing, now_ns, ONE_MINUTE_NS, cfg.default_rate_limit_per_min)
    })?;
    RATE_LIMITS.with(|map| {
        map.borrow_mut().insert(rl_key, next_win);
    });

    let c_key = cache_key(&rule.id, &req.path_and_query);
    if req.method == ProxyCallMethod::GET && rule.cache_ttl_secs > 0 {
        if let Some(hit) = RESPONSE_CACHE.with(|map| map.borrow().get(&c_key)) {
            if now_ns < hit.expires_at_ns {
                return Ok(ProxyCallResponse {
                    status: hit.status,
                    headers: hit.headers,
                    body: hit.body,
                    cached: true,
                });
            }
        }
    }

    let mut out_headers: Vec<HttpHeader> = Vec::new();
    for (name, value) in &req.extra_headers {
        let lower = name.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "authorization" | "cookie" | "x-api-key" | "proxy-authorization"
        ) {
            continue;
        }
        out_headers.push(HttpHeader {
            name: name.clone(),
            value: value.clone(),
        });
    }

    if let (Some(sec_name), Some(hdr_name)) = (&rule.secret_name, &rule.secret_header_name) {
        let secret = SECRETS
            .with(|map| map.borrow().get(sec_name))
            .ok_or_else(|| format!("Configured secret '{sec_name}' has not been set by controller."))?;
        let prefix = rule.secret_header_prefix.as_deref().unwrap_or("");
        out_headers.push(HttpHeader {
            name: hdr_name.clone(),
            value: format!("{prefix}{}", secret.value),
        });
    }

    let args = build_outcall_args(&rule, &req.path_and_query, req.method, out_headers, req.body)?;
    let raw_res = mgmt_http_request(&args)
        .await
        .map_err(|e| format!("ICP HTTPS outcall failed: {e:?}"))?;

    let status = nat_status_to_u16(&raw_res.status);
    if is_redirect_status(status) {
        return Err(format!("Upstream redirect blocked (HTTP {status})."));
    }

    let sanitized = sanitize_http_response(&raw_res, rule.max_response_bytes);
    let pairs: Vec<(String, String)> = sanitized
        .headers
        .iter()
        .map(|h| (h.name.clone(), h.value.clone()))
        .collect();

    if req.method == ProxyCallMethod::GET
        && rule.cache_ttl_secs > 0
        && (200..=299).contains(&status)
    {
        let expires_at_ns = now_ns.saturating_add(rule.cache_ttl_secs.saturating_mul(1_000_000_000));
        let cached_entry = CachedResponse {
            status,
            headers: pairs.clone(),
            body: sanitized.body.clone(),
            expires_at_ns,
        };
        RESPONSE_CACHE.with(|map| {
            map.borrow_mut().insert(c_key, cached_entry);
        });
    }

    Ok(ProxyCallResponse {
        status,
        headers: pairs,
        body: sanitized.body,
        cached: false,
    })
}

#[update]
async fn proxy_request(req: ProxyCallRequest) -> Result<ProxyCallResponse, String> {
    execute_proxy_internal(req).await
}

fn json_gateway_response(status_code: u16, json: &str) -> GatewayHttpResponse {
    GatewayHttpResponse {
        status_code,
        headers: vec![
            ("Content-Type".to_string(), "application/json; charset=utf-8".to_string()),
            ("Cache-Control".to_string(), "no-store".to_string()),
            ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
        ],
        body: json.as_bytes().to_vec(),
        upgrade: None,
    }
}

#[query]
fn http_request(req: GatewayHttpRequest) -> GatewayHttpResponse {
    let path = req.url.split('?').next().unwrap_or("/");
    if path == "/health" && req.method.eq_ignore_ascii_case("GET") {
        return json_gateway_response(200, r#"{"ok":true,"service":"icp-api-proxy-canister"}"#);
    }
    if path.starts_with("/proxy/") {
        return GatewayHttpResponse {
            status_code: 200,
            headers: vec![],
            body: vec![],
            upgrade: Some(true),
        };
    }
    json_gateway_response(404, r#"{"error":"Route not found. Use /health or /proxy/<upstream_id>/..."}"#)
}

#[update]
async fn http_request_update(req: GatewayHttpRequest) -> GatewayHttpResponse {
    let (path, query) = match req.url.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.url.as_str(), None),
    };
    let Some(rest) = path.strip_prefix("/proxy/") else {
        return json_gateway_response(404, r#"{"error":"Invalid proxy gateway route"}"#);
    };
    let (upstream_id, sub_path) = match rest.split_once('/') {
        Some((id, p)) => (id, format!("/{p}")),
        None => (rest, String::new()),
    };
    let path_and_query = match query {
        Some(q) if !q.is_empty() => format!("{sub_path}?{q}"),
        _ => sub_path,
    };

    let method = match req.method.to_ascii_uppercase().as_str() {
        "GET" => ProxyCallMethod::GET,
        "POST" => ProxyCallMethod::POST,
        "HEAD" => ProxyCallMethod::HEAD,
        _ => return json_gateway_response(405, r#"{"error":"Unsupported HTTP method"}"#),
    };

    match execute_proxy_internal(ProxyCallRequest {
        upstream_id: upstream_id.to_string(),
        path_and_query,
        method,
        extra_headers: req.headers,
        body: if req.body.is_empty() { None } else { Some(req.body) },
    })
    .await
    {
        Ok(res) => {
            let mut hdrs = res.headers;
            hdrs.push(("X-Content-Type-Options".to_string(), "nosniff".to_string()));
            hdrs.push(("X-Proxy-Cached".to_string(), res.cached.to_string()));
            GatewayHttpResponse {
                status_code: res.status,
                headers: hdrs,
                body: res.body,
                upgrade: None,
            }
        }
        Err(err_msg) => {
            let escaped = serde_json::to_string(&err_msg).unwrap_or_else(|_| "\"Proxy error\"".to_string());
            json_gateway_response(403, &format!(r#"{{"error":{escaped}}}"#))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_https_upstream_url_blocks_ssrf_and_http() {
        assert!(validate_https_upstream_url("http://api.example.com").is_err());
        assert!(validate_https_upstream_url("https://user:pass@api.example.com").is_err());
        assert!(validate_https_upstream_url("https://127.0.0.1:8080").is_err());
        assert!(validate_https_upstream_url("https://169.254.169.254/latest").is_err());
        assert!(validate_https_upstream_url("https://10.0.0.5/internal").is_err());
        assert!(validate_https_upstream_url("https://localhost/admin").is_err());
        assert!(validate_https_upstream_url("https://metadata.local/key").is_err());

        let ok = validate_https_upstream_url("https://api.coinbase.com/").unwrap();
        assert_eq!(ok, "https://api.coinbase.com");
    }

    #[test]
    fn test_mask_secret_value_never_leaks_plaintext() {
        assert_eq!(mask_secret_value("short"), "********");
        assert_eq!(mask_secret_value("12345678"), "********");
        assert_eq!(mask_secret_value("scoped_token_123456_abcd"), "scop...abcd");
    }

    #[test]
    fn test_transform_rejects_3xx_strips_headers_and_caps_2mb() {
        assert!(is_redirect_status(301));
        assert!(is_redirect_status(302));
        assert!(is_redirect_status(307));
        assert!(!is_redirect_status(200));

        let raw = HttpRequestResult {
            status: Nat::from(200u16),
            headers: vec![
                HttpHeader {
                    name: "Date".to_string(),
                    value: "Mon, 01 Jan 2026 00:00:00 GMT".to_string(),
                },
                HttpHeader {
                    name: "Set-Cookie".to_string(),
                    value: "session=secret".to_string(),
                },
                HttpHeader {
                    name: "Content-Type".to_string(),
                    value: "application/json".to_string(),
                },
                HttpHeader {
                    name: "Cache-Control".to_string(),
                    value: "max-age=30".to_string(),
                },
            ],
            body: vec![b'x'; 2_500_000],
        };

        let sanitized = sanitize_http_response(&raw, 5_000_000);
        assert_eq!(sanitized.body.len(), MAX_RESPONSE_BYTES_CAP as usize);
        assert_eq!(sanitized.headers.len(), 2);
        // Sorted deterministically by lowercased header name
        assert_eq!(sanitized.headers[0].name, "Cache-Control");
        assert_eq!(sanitized.headers[1].name, "Content-Type");
    }

    #[test]
    fn test_cbor_storable_and_isolated_memory_partitions() {
        let secret = StoredSecret {
            name: "quote_api".to_string(),
            value: "tok_demo_99887766".to_string(),
            updated_at_ns: 42,
        };
        let encoded = secret.to_bytes().into_owned();
        let decoded = StoredSecret::from_bytes(Cow::Owned(encoded));
        assert_eq!(decoded, secret);

        // Verify isolated MemoryIds don't collide across maps
        SECRETS.with(|m| {
            m.borrow_mut().insert("shared_key".to_string(), secret.clone());
        });
        let rule = UpstreamRule {
            id: "shared_key".to_string(),
            base_url: "https://api.example.com".to_string(),
            secret_name: Some("quote_api".to_string()),
            secret_header_name: Some("X-API-Key".to_string()),
            secret_header_prefix: None,
            max_response_bytes: 256_000,
            replicated: false,
            cache_ttl_secs: 60,
            allow_public: true,
        };
        UPSTREAMS.with(|m| {
            m.borrow_mut().insert("shared_key".to_string(), rule.clone());
        });

        let read_secret = SECRETS.with(|m| m.borrow().get(&"shared_key".to_string())).unwrap();
        let read_rule = UPSTREAMS.with(|m| m.borrow().get(&"shared_key".to_string())).unwrap();
        assert_eq!(read_secret.value, "tok_demo_99887766");
        assert_eq!(read_rule.base_url, "https://api.example.com");
    }

    #[test]
    fn test_outcall_single_node_default_cap_and_rate_limiter() {
        let rule = UpstreamRule {
            id: "feed".to_string(),
            base_url: "https://api.example.com".to_string(),
            secret_name: None,
            secret_header_name: None,
            secret_header_prefix: None,
            max_response_bytes: 9_999_999,
            replicated: false,
            cache_ttl_secs: 15,
            allow_public: false,
        };

        let args = build_outcall_args(&rule, "/v1/ticker", ProxyCallMethod::GET, vec![], None).unwrap();
        assert_eq!(args.is_replicated, Some(false));
        assert_eq!(args.max_response_bytes, Some(MAX_RESPONSE_BYTES_CAP));
        assert_eq!(args.url, "https://api.example.com/v1/ticker");
        assert!(build_outcall_args(&rule, "/../etc/passwd", ProxyCallMethod::GET, vec![], None).is_err());

        let w1 = evaluate_rate_limit(None, 10_000_000_000, ONE_MINUTE_NS, 2).unwrap();
        let w2 = evaluate_rate_limit(Some(w1), 20_000_000_000, ONE_MINUTE_NS, 2).unwrap();
        assert!(evaluate_rate_limit(Some(w2.clone()), 30_000_000_000, ONE_MINUTE_NS, 2).is_err());
        // Window resets cleanly once ONE_MINUTE_NS elapses
        let w3 = evaluate_rate_limit(Some(w2), 70_000_000_000, ONE_MINUTE_NS, 2).unwrap();
        assert_eq!(w3.count, 1);
    }
}
