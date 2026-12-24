pub mod files;
pub mod state;

use crate::consolidation::sync_global_core_index;
use crate::ollama::OllamaClient;
use crate::qdrant::QdrantClient;
use std::error::Error;
use std::time::Duration;
use tokio::time::sleep;

#[derive(Clone, Debug)]
pub struct SyncConfig {
    pub state_path: String,
    pub output_dir: String,
    pub interval_ms: u64,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            state_path: "/memory-sync/state.json".to_string(),
            output_dir: "/memory-sync/out".to_string(),
            interval_ms: 300_000,
        }
    }
}

#[derive(Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncSummary {
    pub reindexed: bool,
    pub chunks_indexed: usize,
}

pub async fn sync_once(
    config: &SyncConfig,
    ollama_client: &OllamaClient,
    qdrant_client: &QdrantClient,
) -> Result<SyncSummary, Box<dyn Error + Send + Sync>> {
    let report = sync_global_core_index(
        &config.output_dir,
        &config.state_path,
        ollama_client,
        qdrant_client,
    )
    .await
    .map_err(|e| -> Box<dyn Error + Send + Sync> { e.into() })?;

    Ok(SyncSummary {
        reindexed: report.reindexed,
        chunks_indexed: report.chunks_indexed,
    })
}

pub async fn start_sync_loop(
    config: SyncConfig,
    ollama_client: OllamaClient,
    qdrant_client: QdrantClient,
) {
    tokio::spawn(async move {
        loop {
            match sync_once(&config, &ollama_client, &qdrant_client).await {
                Ok(summary) => {
                    if summary.reindexed {
                        let summary_json =
                            serde_json::to_string(&summary).unwrap_or_else(|_| "{}".to_string());
                        println!("[sync] {}", summary_json);
                    }
                }
                Err(err) => {
                    eprintln!("[sync] failed: {}", err);
                }
            }
            sleep(Duration::from_millis(config.interval_ms)).await;
        }
    });
}
