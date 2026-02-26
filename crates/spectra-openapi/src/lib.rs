use chrono::Utc;
use indexmap::IndexMap;
use openapiv3::{OpenAPI, ReferenceOr, Schema, SchemaKind, Type};
use spectra_specl::{
    ConfidencePolicy, EndpointContract, SchemaNode, SchemaType, SpecSource, SpeclDocument,
};
use std::collections::BTreeMap;
use std::path::Path;

pub fn import_openapi(path: &Path, service: &str) -> anyhow::Result<SpeclDocument> {
    let raw = std::fs::read_to_string(path)?;
    let api: OpenAPI = if path.extension().and_then(|x| x.to_str()) == Some("json") {
        serde_json::from_str(&raw)?
    } else {
        serde_yaml::from_str(&raw)?
    };

    let mut endpoints = Vec::new();

    for (route, item_ref) in &api.paths.paths {
        let item = match item_ref {
            ReferenceOr::Item(it) => it,
            ReferenceOr::Reference { .. } => continue,
        };

        for (method, op_opt) in [
            ("GET", &item.get),
            ("POST", &item.post),
            ("PUT", &item.put),
            ("PATCH", &item.patch),
            ("DELETE", &item.delete),
        ] {
            let op = match op_opt {
                Some(op) => op,
                None => continue,
            };

            let request_schema = op
                .request_body
                .as_ref()
                .and_then(|body| match body {
                    ReferenceOr::Item(item) => Some(item),
                    _ => None,
                })
                .and_then(|body| {
                    body.content
                        .get("application/json")
                        .and_then(|media| media.schema.as_ref())
                })
                .and_then(reference_to_schema)
                .map(convert_schema);

            let mut response_schemas = BTreeMap::new();
            let mut status_codes = Vec::new();

            for (status, response_ref) in &op.responses.responses {
                let code = match status {
                    openapiv3::StatusCode::Code(v) => *v,
                    _ => continue,
                };
                status_codes.push(code);

                let response = match reference_to_response(response_ref) {
                    Some(v) => v,
                    None => continue,
                };
                let media = match response.content.get("application/json") {
                    Some(v) => v,
                    None => continue,
                };
                let schema_ref = match &media.schema {
                    Some(v) => v,
                    None => continue,
                };
                let schema = match reference_to_schema(schema_ref) {
                    Some(v) => v,
                    None => continue,
                };
                response_schemas.insert(code, convert_schema(schema));
            }

            endpoints.push(EndpointContract {
                method: method.to_string(),
                path: route.clone(),
                status_codes,
                request_schema,
                response_schemas,
                confidence: 0.35,
                first_observed: Utc::now(),
                last_observed: Utc::now(),
                observation_count: 0,
                source: SpecSource::Imported,
                source_confidence_weight: 0.35,
                invariants: vec![],
                latency: None,
            });
        }
    }

    Ok(SpeclDocument {
        service: service.to_string(),
        generated_at: Utc::now(),
        sources: vec![SpecSource::Imported],
        confidence_policy: ConfidencePolicy::default(),
        endpoints,
        topology: vec![],
        sequences: vec![],
    })
}

fn reference_to_schema(reference_or: &ReferenceOr<Schema>) -> Option<&Schema> {
    match reference_or {
        ReferenceOr::Item(item) => Some(item),
        _ => None,
    }
}

fn reference_to_boxed_schema(reference_or: &ReferenceOr<Box<Schema>>) -> Option<&Schema> {
    match reference_or {
        ReferenceOr::Item(item) => Some(item.as_ref()),
        _ => None,
    }
}

fn reference_to_response(
    reference_or: &ReferenceOr<openapiv3::Response>,
) -> Option<&openapiv3::Response> {
    match reference_or {
        ReferenceOr::Item(item) => Some(item),
        _ => None,
    }
}

fn convert_schema(schema: &Schema) -> SchemaNode {
    match &schema.schema_kind {
        SchemaKind::Type(Type::Object(o)) => {
            let mut props = IndexMap::new();
            for (name, prop_schema) in &o.properties {
                if let Some(item) = reference_to_boxed_schema(prop_schema) {
                    let mut child = convert_schema(item);
                    child.required = o.required.contains(name);
                    props.insert(name.clone(), child);
                }
            }
            SchemaNode {
                schema_type: SchemaType::Object,
                required: true,
                nullable: schema.schema_data.nullable,
                r#enum: None,
                min: None,
                max: None,
                pattern: None,
                properties: Some(props),
                items: None,
            }
        }
        SchemaKind::Type(Type::Array(a)) => SchemaNode {
            schema_type: SchemaType::Array,
            required: true,
            nullable: schema.schema_data.nullable,
            r#enum: None,
            min: None,
            max: None,
            pattern: None,
            properties: None,
            items: a
                .items
                .as_ref()
                .and_then(reference_to_boxed_schema)
                .map(convert_schema)
                .map(Box::new),
        },
        SchemaKind::Type(Type::String(s)) => SchemaNode {
            schema_type: SchemaType::String,
            required: true,
            nullable: schema.schema_data.nullable,
            r#enum: if s.enumeration.is_empty() {
                None
            } else {
                Some(
                    s.enumeration
                        .iter()
                        .filter_map(|v| v.clone())
                        .collect::<Vec<_>>(),
                )
            },
            min: None,
            max: None,
            pattern: s.pattern.clone(),
            properties: None,
            items: None,
        },
        SchemaKind::Type(Type::Integer(i)) => SchemaNode {
            schema_type: SchemaType::Integer,
            required: true,
            nullable: schema.schema_data.nullable,
            r#enum: None,
            min: i.minimum.map(|v| v as f64),
            max: i.maximum.map(|v| v as f64),
            pattern: None,
            properties: None,
            items: None,
        },
        SchemaKind::Type(Type::Number(n)) => SchemaNode {
            schema_type: SchemaType::Number,
            required: true,
            nullable: schema.schema_data.nullable,
            r#enum: None,
            min: n.minimum,
            max: n.maximum,
            pattern: None,
            properties: None,
            items: None,
        },
        SchemaKind::Type(Type::Boolean(_)) => SchemaNode {
            schema_type: SchemaType::Boolean,
            required: true,
            nullable: schema.schema_data.nullable,
            r#enum: None,
            min: None,
            max: None,
            pattern: None,
            properties: None,
            items: None,
        },
        _ => SchemaNode {
            schema_type: SchemaType::String,
            required: true,
            nullable: true,
            r#enum: None,
            min: None,
            max: None,
            pattern: None,
            properties: None,
            items: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_simple_openapi() {
        let path = Path::new("/tmp/spectra-openapi-test.yaml");
        std::fs::write(
            path,
            "openapi: 3.0.0\ninfo: {title: t, version: v}\npaths:\n  /orders:\n    get:\n      responses:\n        '200': {description: ok}",
        )
        .expect("write fixture");
        let doc = import_openapi(path, "svc").expect("import should work");
        assert_eq!(doc.endpoints.len(), 1);
    }
}
