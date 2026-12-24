use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::Duration;

pub const GLOBAL_MEMORY_SOURCE: &str = "core/current.md";
pub const GLOBAL_MEMORY_PROJECT: &str = "global-preferences";

#[derive(Clone)]
pub struct QdrantClient {
    base_url: String,
    collection: String,
    vector_size: usize,
    client: reqwest::Client,
}

#[derive(Serialize)]
struct CreateCollectionRequest {
    vectors: VectorConfig,
}

#[derive(Serialize)]
struct VectorConfig {
    size: usize,
    distance: &'static str,
}

#[derive(Serialize)]
struct UpsertPointsRequest {
    points: Vec<QdrantPoint>,
}

#[derive(Serialize)]
struct QdrantPoint {
    id: String,
    vector: Vec<f32>,
    payload: QdrantPayload,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct QdrantPayload {
    text: String,
    source: String,
    #[serde(default)]
    project: String,
    #[serde(default)]
    memory_type: Option<String>,
    #[serde(default)]
    priority: i32,
}

#[derive(Serialize)]
struct SearchPointsRequest {
    vector: Vec<f32>,
    limit: usize,
    with_payload: bool,
}

#[derive(Deserialize)]
struct SearchResponse {
    result: Option<Vec<SearchResultItem>>,
}

#[derive(Deserialize)]
struct SearchResultItem {
    score: f32,
    payload: Option<QdrantPayload>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct MemoryMatch {
    pub score: f32,
    pub text: String,
    pub source: String,
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub memory_type: Option<String>,
    #[serde(default)]
    pub priority: i32,
}

/// Derive lightweight metadata strictly from memory content (never from file path `source`).
fn memory_metadata(text: &str) -> (Option<String>, i32) {
    let lower = text.to_lowercase();
    let memory_type = if lower.contains("prefer") || lower.contains("偏好") {
        Some("preference".to_string())
    } else if lower.contains("port")
        || lower.contains("端口")
        || lower.contains("container")
        || lower.contains("容器")
    {
        Some("configuration".to_string())
    } else {
        None
    };
    let priority = if memory_type.as_deref() == Some("preference") {
        2
    } else {
        1
    };
    (memory_type, priority)
}

impl QdrantClient {
    pub fn new(
        base_url: String,
        collection: String,
        vector_size: usize,
        timeout: Duration,
    ) -> Self {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .unwrap_or_default();
        Self {
            base_url,
            collection,
            vector_size,
            client,
        }
    }

    pub async fn ensure_collection(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let collection_url = format!(
            "{}/collections/{}",
            self.base_url.trim_end_matches('/'),
            self.collection
        );

        let res = self.client.get(&collection_url).send().await?;
        if res.status().is_success() {
            return Ok(());
        }

        if res.status() != reqwest::StatusCode::NOT_FOUND {
            let status = res.status();
            let body_text = res.text().await.unwrap_or_default();
            return Err(format!(
                "Qdrant check collection failed with status {}: {}",
                status, body_text
            )
            .into());
        }

        let create_req = CreateCollectionRequest {
            vectors: VectorConfig {
                size: self.vector_size,
                distance: "Cosine",
            },
        };

        let create_res = self
            .client
            .put(&collection_url)
            .json(&create_req)
            .send()
            .await?;

        if !create_res.status().is_success() {
            let status = create_res.status();
            let body_text = create_res.text().await.unwrap_or_default();
            return Err(format!(
                "Qdrant create collection failed with status {}: {}",
                status, body_text
            )
            .into());
        }

        Ok(())
    }

    pub async fn points_count(&self) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
        let url = format!(
            "{}/collections/{}",
            self.base_url.trim_end_matches('/'),
            self.collection
        );
        let res = self.client.get(&url).send().await?;
        if res.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(0);
        }
        let data: serde_json::Value = res.error_for_status()?.json().await?;
        Ok(data["result"]["points_count"].as_u64().unwrap_or(0) as usize)
    }

    pub(crate) fn validate_vectors(
        &self,
        vectors: &[Vec<f32>],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if vectors.iter().any(|vector| {
            vector.len() != self.vector_size
                || vector.iter().any(|v| !v.is_finite())
                || vector.iter().all(|v| *v == 0.0)
        }) {
            return Err("invalid prepared embedding dimension or values".into());
        }
        Ok(())
    }

    pub async fn list_point_ids(
        &self,
    ) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
        let url = format!(
            "{}/collections/{}/points/scroll",
            self.base_url.trim_end_matches('/'),
            self.collection
        );

        let mut offset = serde_json::Value::Null;
        let mut seen_offsets = HashSet::new();
        let mut ids = Vec::new();
        loop {
            let body = serde_json::json!({
                "limit": 256,
                "with_payload": false,
                "with_vector": false,
                "offset": offset
            });
            let data: serde_json::Value = self
                .client
                .post(&url)
                .json(&body)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let result = data.get("result").ok_or("Qdrant scroll missing result")?;
            let points = result
                .get("points")
                .and_then(|v| v.as_array())
                .ok_or("Qdrant scroll missing points")?;
            for point in points {
                if let Some(id) = point.get("id").and_then(|v| v.as_str()) {
                    ids.push(id.to_string());
                } else if let Some(id_num) = point.get("id").and_then(|v| v.as_u64()) {
                    ids.push(id_num.to_string());
                }
            }
            offset = result.get("next_page_offset").cloned().unwrap_or_default();
            if offset.is_null() {
                break;
            }
            if !seen_offsets.insert(offset.to_string()) {
                return Err("Qdrant scroll repeated offset".into());
            }
        }
        Ok(ids)
    }

    pub async fn upsert_global_chunks(
        &self,
        chunks: Vec<crate::markdown::MarkdownChunk>,
        vectors: Vec<Vec<f32>>,
    ) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
        if chunks.len() != vectors.len() {
            return Err(format!(
                "Chunks count ({}) does not match vectors count ({})",
                chunks.len(),
                vectors.len()
            )
            .into());
        }
        if chunks.is_empty() {
            return Ok(Vec::new());
        }

        self.validate_vectors(&vectors)?;
        let url = format!(
            "{}/collections/{}/points?wait=true",
            self.base_url.trim_end_matches('/'),
            self.collection
        );

        let mut kept_ids = Vec::with_capacity(chunks.len());
        let points: Vec<QdrantPoint> = chunks
            .into_iter()
            .zip(vectors.into_iter())
            .map(|(chunk, vector)| {
                let (memory_type, priority) = memory_metadata(&chunk.text);
                kept_ids.push(chunk.id.clone());
                QdrantPoint {
                    id: chunk.id,
                    vector,
                    payload: QdrantPayload {
                        text: chunk.text,
                        source: GLOBAL_MEMORY_SOURCE.to_string(),
                        project: GLOBAL_MEMORY_PROJECT.to_string(),
                        memory_type,
                        priority,
                    },
                }
            })
            .collect();

        let req_body = UpsertPointsRequest { points };
        let res = self.client.put(&url).json(&req_body).send().await?;
        if !res.status().is_success() {
            let status = res.status();
            let body_text = res.text().await.unwrap_or_default();
            return Err(
                format!("Qdrant upsert failed with status {}: {}", status, body_text).into(),
            );
        }

        Ok(kept_ids)
    }

    pub async fn delete_points_by_ids(
        &self,
        ids: &[String],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if ids.is_empty() {
            return Ok(());
        }
        let url = format!(
            "{}/collections/{}/points/delete?wait=true",
            self.base_url.trim_end_matches('/'),
            self.collection
        );
        let body = serde_json::json!({ "points": ids });
        self.client
            .post(url)
            .json(&body)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// Replace all points in the global collection with upsert-before-delete crash safety.
    pub async fn replace_global_memories(
        &self,
        chunks: Vec<crate::markdown::MarkdownChunk>,
        vectors: Vec<Vec<f32>>,
    ) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
        self.ensure_collection().await?;
        let existing_ids = self.list_point_ids().await?;
        let kept_ids = self.upsert_global_chunks(chunks, vectors).await?;
        let kept_set: HashSet<&str> = kept_ids.iter().map(String::as_str).collect();
        let obsolete_ids: Vec<String> = existing_ids
            .into_iter()
            .filter(|id| !kept_set.contains(id.as_str()))
            .collect();
        self.delete_points_by_ids(&obsolete_ids).await?;
        Ok(kept_ids.len())
    }

    /// Search the single global memory collection without container-path or project filter fragility.
    pub async fn search_global(
        &self,
        vector: Vec<f32>,
        limit: usize,
    ) -> Result<Vec<MemoryMatch>, Box<dyn std::error::Error + Send + Sync>> {
        let url = format!(
            "{}/collections/{}/points/search",
            self.base_url.trim_end_matches('/'),
            self.collection
        );

        let req_body = SearchPointsRequest {
            vector,
            limit,
            with_payload: true,
        };

        let res = self.client.post(&url).json(&req_body).send().await?;
        if !res.status().is_success() {
            let status = res.status();
            let body_text = res.text().await.unwrap_or_default();
            return Err(
                format!("Qdrant search failed with status {}: {}", status, body_text).into(),
            );
        }

        let res_data: SearchResponse = res.json().await?;
        let matches = res_data
            .result
            .ok_or("Qdrant search response missing result")?
            .into_iter()
            .filter_map(|item| {
                let payload = item.payload?;
                Some(MemoryMatch {
                    score: item.score,
                    text: payload.text,
                    source: payload.source,
                    project: payload.project,
                    memory_type: payload.memory_type,
                    priority: payload.priority,
                })
            })
            .collect();

        Ok(matches)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn scroll_follows_offsets_and_replaces_obsolete_ids_after_upsert() {
        use axum::{extract::State, routing::post, Json, Router};
        use serde_json::{json, Value};
        use std::{
            collections::VecDeque,
            sync::{Arc, Mutex},
        };
        type MockScrollState = (Arc<Mutex<VecDeque<Value>>>, Arc<Mutex<Vec<Value>>>);
        let responses = Arc::new(Mutex::new(VecDeque::<Value>::new()));
        let requests = Arc::new(Mutex::new(Vec::<Value>::new()));
        let state = (responses.clone(), requests.clone());
        let app = Router::new()
            .route(
                "/collections/test/points/scroll",
                post(
                    |State((responses, requests)): State<MockScrollState>,
                     Json(body): Json<Value>| async move {
                        requests.lock().unwrap().push(body);
                        Json(
                            responses
                                .lock()
                                .unwrap()
                                .pop_front()
                                .expect("unexpected request"),
                        )
                    },
                ),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = QdrantClient::new(
            format!("http://{address}"),
            "test".into(),
            2,
            Duration::from_secs(2),
        );
        responses.lock().unwrap().extend([
            json!({"result":{"points":[{"id":"a"}],"next_page_offset":"next"}}),
            json!({"result":{"points":[{"id":"b"}],"next_page_offset":null}}),
        ]);
        assert_eq!(client.list_point_ids().await.unwrap(), vec!["a", "b"]);
        assert_eq!(requests.lock().unwrap()[1]["offset"], "next");

        for (response, message) in [
            (json!({"status":"ok"}), "missing result"),
            (json!({"result":{}}), "missing points"),
        ] {
            responses.lock().unwrap().push_back(response);
            assert!(client
                .list_point_ids()
                .await
                .unwrap_err()
                .to_string()
                .contains(message));
        }
        responses.lock().unwrap().extend([
            json!({"result":{"points":[],"next_page_offset":1}}),
            json!({"result":{"points":[],"next_page_offset":1}}),
        ]);
        assert!(client
            .list_point_ids()
            .await
            .unwrap_err()
            .to_string()
            .contains("repeated offset"));
        server.abort();
    }

    #[test]
    fn prepared_vectors_require_expected_dimension_and_finite_nonzero_values() {
        let client = QdrantClient::new(
            "http://127.0.0.1:0".into(),
            "test".into(),
            2,
            Duration::from_secs(1),
        );
        for vector in [
            vec![],
            vec![1.0],
            vec![0.0, 0.0],
            vec![f32::NAN, 1.0],
            vec![f32::INFINITY, 1.0],
        ] {
            assert!(client.validate_vectors(&[vector]).is_err());
        }
        assert!(client.validate_vectors(&[vec![0.1, 0.2]]).is_ok());
        assert!(client.validate_vectors(&[]).is_ok());
    }

    #[tokio::test]
    async fn test_upsert_chunks_mismatched_lengths() {
        let client = QdrantClient::new(
            "http://127.0.0.1:0".to_string(),
            "test".to_string(),
            1536,
            Duration::from_secs(1),
        );
        let chunks = vec![crate::markdown::MarkdownChunk {
            id: "1".to_string(),
            text: "test".to_string(),
            source: "core/current.md".to_string(),
            index: 0,
        }];
        let vectors = vec![];
        let result = client.upsert_global_chunks(chunks, vectors).await;
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Chunks count (1) does not match vectors count (0)"));
    }

    #[test]
    fn legacy_payloads_deserialize_with_metadata_defaults() {
        let payload: QdrantPayload = serde_json::from_value(serde_json::json!({
            "text": "old memory", "source": "old", "project": "global-preferences"
        }))
        .unwrap();
        assert_eq!(payload.memory_type, None);
        assert_eq!(payload.priority, 0);
    }

    #[test]
    fn metadata_extraction_ignores_source_path() {
        let (kind, priority) = memory_metadata("Prefer Rust CLI tools over bash scripts");
        assert_eq!(kind.as_deref(), Some("preference"));
        assert_eq!(priority, 2);

        let (kind2, priority2) = memory_metadata("Use Docker container on port 37241");
        assert_eq!(kind2.as_deref(), Some("configuration"));
        assert_eq!(priority2, 1);
    }
}
