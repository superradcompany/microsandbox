//! Cloud Service CRUD and enable/disable operations on [`NativeBridgeClient`].

use std::sync::Arc;

use microsandbox::{
    CloudCreateServiceRequest, CloudUpdateServiceRequest, ServiceListBuilder, ServiceTarget,
};
use serde_json::{Value, json};

use crate::error::NativeBridgeError;
use crate::validation::parse_json;

use super::NativeBridgeClient;
use super::parse::parse_opt_str;
use super::serialize::serialize_service;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NativeBridgeClient {
    pub(super) async fn create_service_inner(
        &self,
        slug: &str,
        sandbox: &str,
        port: u16,
    ) -> Result<String, NativeBridgeError> {
        if port == 0 {
            return Err(NativeBridgeError::InvalidConfig {
                detail: "service target port must be between 1 and 65535".to_owned(),
            });
        }
        let request = CloudCreateServiceRequest {
            slug: slug.to_owned(),
            target: ServiceTarget {
                sandbox: sandbox.to_owned(),
                port,
            },
        };
        let service = self
            .context
            .service_ops()
            .create(Arc::clone(&self.context), request)
            .await
            .map_err(NativeBridgeError::from)?;
        Ok(serialize_service(&service).to_string())
    }

    pub(super) async fn get_service_inner(&self, slug: &str) -> Result<String, NativeBridgeError> {
        let service = self
            .context
            .service_ops()
            .get(Arc::clone(&self.context), slug)
            .await
            .map_err(NativeBridgeError::from)?;
        Ok(serialize_service(&service).to_string())
    }

    pub(super) async fn list_services_inner(
        &self,
        options_json: Option<&str>,
    ) -> Result<String, NativeBridgeError> {
        let opts_val = match options_json.filter(|s| !s.trim().is_empty()) {
            Some(raw) => parse_json(raw)?,
            None => json!({}),
        };

        let mut query = ServiceListBuilder::default();
        if let Some(sandbox) = parse_opt_str(&opts_val, "sandbox")? {
            query = query.sandbox(sandbox);
        }
        if let Some(cursor) = parse_opt_str(&opts_val, "cursor")? {
            query = query.cursor(cursor);
        }
        if let Some(raw_limit) = opts_val.get("limit").filter(|v| !v.is_null()) {
            let limit = raw_limit
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| (1..=100).contains(n))
                .ok_or_else(|| NativeBridgeError::InvalidConfig {
                    detail: "service list limit must be an integer between 1 and 100".to_owned(),
                })?;
            query = query.limit(limit);
        }

        let page = self
            .context
            .service_ops()
            .list(Arc::clone(&self.context), query)
            .await
            .map_err(NativeBridgeError::from)?;
        let services: Vec<Value> = page.services.iter().map(serialize_service).collect();
        Ok(json!({
            "services": services,
            "nextCursor": page.next_cursor,
        })
        .to_string())
    }

    pub(super) async fn update_service_inner(
        &self,
        slug: &str,
        sandbox: &str,
        port: u16,
    ) -> Result<String, NativeBridgeError> {
        if port == 0 {
            return Err(NativeBridgeError::InvalidConfig {
                detail: "service target port must be between 1 and 65535".to_owned(),
            });
        }
        let request = CloudUpdateServiceRequest {
            target: Some(ServiceTarget {
                sandbox: sandbox.to_owned(),
                port,
            }),
        };
        let service = self
            .context
            .service_ops()
            .update(Arc::clone(&self.context), slug, request)
            .await
            .map_err(NativeBridgeError::from)?;
        Ok(serialize_service(&service).to_string())
    }

    pub(super) async fn enable_service_inner(
        &self,
        slug: &str,
    ) -> Result<String, NativeBridgeError> {
        let service = self
            .context
            .service_ops()
            .enable(Arc::clone(&self.context), slug)
            .await
            .map_err(NativeBridgeError::from)?;
        Ok(serialize_service(&service).to_string())
    }

    pub(super) async fn disable_service_inner(
        &self,
        slug: &str,
    ) -> Result<String, NativeBridgeError> {
        let service = self
            .context
            .service_ops()
            .disable(Arc::clone(&self.context), slug)
            .await
            .map_err(NativeBridgeError::from)?;
        Ok(serialize_service(&service).to_string())
    }

    pub(super) async fn remove_service_inner(&self, slug: &str) -> Result<(), NativeBridgeError> {
        self.context
            .service_ops()
            .remove(Arc::clone(&self.context), slug)
            .await
            .map_err(NativeBridgeError::from)
    }
}
