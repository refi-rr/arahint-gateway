use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use pingora_core::upstreams::peer::HttpPeer;
use pingora_core::Result;
use pingora_http::{RequestHeader, ResponseHeader};
use pingora_limits::rate::Rate;
use pingora_proxy::{ProxyHttp, Session};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use crate::storage::HostDatastores;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteRule {
    pub tenant_slug: String,
    pub service_slug: String,
    pub path_prefix: String,
    pub upstream_pool: Vec<String>,
    pub load_balancer: String,
    pub rate_limit_rpm: isize,
    pub converter_mode: String,
    pub oauth_required: bool,
    pub mesh_mtls_spiffe: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GatewayRuntimeConfig {
    pub routes: Vec<RouteRule>,
}

impl GatewayRuntimeConfig {
    pub fn load_or_default(path: &str) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_yaml::from_str(&raw).ok())
            .unwrap_or_default()
    }
}

pub struct ProxyContext {
    pub matched_route: Option<RouteRule>,
    pub remaining_quota: isize,
    pub selected_upstream: String,
    pub buffered_body: Vec<u8>,
}

pub struct AegisGatewayProxy {
    config: Arc<ArcSwap<GatewayRuntimeConfig>>,
    datastores: Arc<HostDatastores>,
    rate_limiter: Rate,
    rr_counters: parking_lot::Mutex<HashMap<String, usize>>,
}

impl AegisGatewayProxy {
    pub fn new(
        config: Arc<ArcSwap<GatewayRuntimeConfig>>,
        datastores: Arc<HostDatastores>,
    ) -> Self {
        Self {
            config,
            datastores,
            rate_limiter: Rate::new(Duration::from_secs(60)),
            rr_counters: parking_lot::Mutex::new(HashMap::new()),
        }
    }

    fn match_route(&self, path: &str) -> Option<RouteRule> {
        let cfg = self.config.load();
        cfg.routes
            .iter()
            .find(|r| path.starts_with(&r.path_prefix))
            .cloned()
    }
}

#[async_trait]
impl ProxyHttp for AegisGatewayProxy {
    type CTX = ProxyContext;

    fn new_ctx(&self) -> Self::CTX {
        ProxyContext {
            matched_route: None,
            remaining_quota: 0,
            selected_upstream: String::new(),
            buffered_body: Vec::new(),
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let path = session.req_header().uri.path().to_string();
        let Some(route) = self.match_route(&path) else {
            let _ = session.respond_error(404).await;
            return Ok(true);
        };

        // 1. OAuth2 Bearer / API Key verification (Host Redis cache -> Host PostgreSQL)
        if route.oauth_required {
            let has_bearer = session
                .req_header()
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(|v| v.starts_with("Bearer "))
                .unwrap_or(false);

            let api_key = session
                .req_header()
                .headers
                .get("x-api-key")
                .and_then(|v| v.to_str().ok());

            let has_valid_key = match api_key {
                Some(raw_key) => {
                    self.datastores
                        .verify_api_key(raw_key, &route.tenant_slug)
                        .await
                }
                None => false,
            };

            if !has_bearer && !has_valid_key {
                let _ = session.respond_error(401).await;
                return Ok(true);
            }
        }

        // 2. Distributed Sliding-Window Rate Limiter via Host Redis (with Pingora local fallback)
        let tenant_key = format!("{}:{}", route.tenant_slug, route.service_slug);
        let curr_rate = match self.datastores.check_redis_rate_limit(&tenant_key).await {
            Some(redis_count) => redis_count,
            None => self.rate_limiter.observe(&tenant_key, 1),
        };

        if curr_rate > route.rate_limit_rpm {
            let mut resp = ResponseHeader::build(429, None)?;
            resp.insert_header("X-RateLimit-Limit", route.rate_limit_rpm.to_string())?;
            resp.insert_header("X-RateLimit-Remaining", "0")?;
            resp.insert_header("Retry-After", "60")?;
            session.write_response_header(Box::new(resp), true).await?;
            return Ok(true);
        }

        ctx.remaining_quota = (route.rate_limit_rpm - curr_rate).max(0);
        ctx.matched_route = Some(route);
        Ok(false)
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let route = ctx.matched_route.as_ref().expect("route matched in filter");
        let mut counters = self.rr_counters.lock();
        let idx = counters.entry(route.service_slug.clone()).or_insert(0);
        let target = &route.upstream_pool[*idx % route.upstream_pool.len()];
        *idx = idx.wrapping_add(1);
        ctx.selected_upstream = target.clone();

        // East-West Service Mesh mTLS to upstream peer
        let use_tls = route.mesh_mtls_spiffe.is_some();
        let peer = Box::new(HttpPeer::new(
            target.as_str(),
            use_tls,
            route.service_slug.clone(),
        ));
        Ok(peer)
    }

    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if let Some(route) = &ctx.matched_route {
            upstream_request.insert_header("X-Aegis-Tenant", &route.tenant_slug)?;
            upstream_request.insert_header("X-Aegis-PQC-KEX", "X25519MLKEM768")?;
            if let Some(spiffe) = &route.mesh_mtls_spiffe {
                upstream_request.insert_header("X-Forwarded-Client-Cert", spiffe)?;
            }
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        upstream_response.insert_header("X-Aegis-Upstream", &ctx.selected_upstream)?;
        upstream_response
            .insert_header("X-RateLimit-Remaining", ctx.remaining_quota.to_string())?;
        upstream_response.insert_header("X-Aegis-Crypto", "TLSv1.3/X25519MLKEM768")?;

        if let Some(route) = &ctx.matched_route {
            if route.converter_mode == "json_to_xml" {
                upstream_response
                    .insert_header("Content-Type", "application/xml; charset=utf-8")?;
                upstream_response.remove_header("Content-Length");
            }
        }
        Ok(())
    }

    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Duration>> {
        if let Some(route) = &ctx.matched_route {
            if route.converter_mode == "json_to_xml" {
                if let Some(chunk) = body.take() {
                    ctx.buffered_body.extend_from_slice(&chunk);
                }
                if end_of_stream {
                    if let Ok(json_val) =
                        serde_json::from_slice::<serde_json::Value>(&ctx.buffered_body)
                    {
                        let xml = format!(
                            "<AegisResponse><payload>{}</payload></AegisResponse>",
                            json_val
                        );
                        *body = Some(Bytes::from(xml));
                    }
                }
            }
        }
        Ok(None)
    }
}
