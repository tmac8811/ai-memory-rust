use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Clone)]
pub struct OllamaClient {
    base_url: String,
    model: String,
    client: reqwest::Client,
}

#[derive(Serialize)]
struct EmbedRequest<'a> {
    model: &'a str,
    input: &'a str,
}

#[derive(Serialize)]
struct BatchEmbedRequest<'a> {
    model: &'a str,
    input: &'a [String],
}

#[derive(Deserialize)]
struct EmbedResponse {
    embeddings: Option<Vec<Vec<f32>>>,
}

fn validate_vector(vector: &[f32]) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if vector.is_empty()
        || vector.iter().any(|v| !v.is_finite())
        || vector.iter().all(|v| *v == 0.0)
    {
        return Err("Ollama returned an invalid embedding vector".into());
    }
    Ok(())
}

impl OllamaClient {
    pub fn new(base_url: String, model: String, timeout: Duration) -> Self {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .unwrap_or_default();
        Self {
            base_url,
            model,
            client,
        }
    }

    pub async fn embed(
        &self,
        input: &str,
    ) -> Result<Vec<f32>, Box<dyn std::error::Error + Send + Sync>> {
        let url = format!("{}/api/embed", self.base_url.trim_end_matches('/'));
        let req_body = EmbedRequest {
            model: &self.model,
            input,
        };

        let response = self.client.post(&url).json(&req_body).send().await?;

        if !response.status().is_success() {
            let status = response.status();
            let body_text = response.text().await.unwrap_or_default();
            return Err(
                format!("Ollama embed failed with status {}: {}", status, body_text).into(),
            );
        }

        let res_data: EmbedResponse = response.json().await?;
        let vector = res_data
            .embeddings
            .and_then(|mut e| {
                if e.is_empty() {
                    None
                } else {
                    Some(e.remove(0))
                }
            })
            .ok_or("Ollama embedding response did not contain a vector")?;

        validate_vector(&vector)?;
        Ok(vector)
    }

    pub async fn embed_batch(
        &self,
        inputs: &[String],
    ) -> Result<Vec<Vec<f32>>, Box<dyn std::error::Error + Send + Sync>> {
        if inputs.is_empty() {
            return Ok(Vec::new());
        }
        let url = format!("{}/api/embed", self.base_url.trim_end_matches('/'));
        let req_body = BatchEmbedRequest {
            model: &self.model,
            input: inputs,
        };

        let response = self.client.post(&url).json(&req_body).send().await?;

        if !response.status().is_success() {
            let status = response.status();
            let body_text = response.text().await.unwrap_or_default();
            return Err(
                format!("Ollama batch embed failed with status {}: {}", status, body_text).into(),
            );
        }

        let res_data: EmbedResponse = response.json().await?;
        let vectors = res_data
            .embeddings
            .ok_or("Ollama batch embedding response did not contain embeddings")?;
        if vectors.len() != inputs.len() {
            return Err(format!(
                "Ollama batch embed count ({}) does not match input count ({})",
                vectors.len(),
                inputs.len()
            )
            .into());
        }
        for vector in &vectors {
            validate_vector(vector)?;
        }
        Ok(vectors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn embedding_responses_are_validated_before_use() {
        use axum::{extract::State, routing::post, Json, Router};
        use serde_json::{json, Value};
        use std::sync::{Arc, Mutex};
        let response = Arc::new(Mutex::new(json!({})));
        let app = Router::new()
            .route(
                "/api/embed",
                post(|State(response): State<Arc<Mutex<Value>>>| async move {
                    Json(response.lock().unwrap().clone())
                }),
            )
            .with_state(response.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = OllamaClient::new(
            format!("http://{address}"),
            "mock".into(),
            Duration::from_secs(2),
        );
        for invalid in [
            json!({}),
            json!({"embeddings":[]}),
            json!({"embeddings":[[]]}),
            json!({"embeddings":[[0.0,0.0]]}),
            json!({"embeddings":[[null,1.0]]}),
        ] {
            *response.lock().unwrap() = invalid;
            assert!(client.embed("test fact").await.is_err());
        }
        *response.lock().unwrap() = json!({"embeddings":[[0.1,0.2]]});
        assert_eq!(client.embed("test fact").await.unwrap(), vec![0.1, 0.2]);

        *response.lock().unwrap() = json!({"embeddings":[[0.1,0.2],[0.3,0.4]]});
        assert_eq!(
            client
                .embed_batch(&["a".to_string(), "b".to_string()])
                .await
                .unwrap(),
            vec![vec![0.1, 0.2], vec![0.3, 0.4]]
        );
        server.abort();
    }
}
