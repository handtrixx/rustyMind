//! Embedding client: any OpenAI-compatible `/v1/embeddings` endpoint.
//! Uses the embeddinggemma prompt formats for documents and queries.
//! Point `EMBED_URL` at any OpenAI-compatible embeddings endpoint (llama.cpp, vLLM, Ollama, ...)
//! serving a 768-dim embeddinggemma-300m model.

use crate::config::Config;
use serde::{Deserialize, Serialize};

#[derive(Clone)]
pub struct Embedder {
    http: reqwest::Client,
    cfg: Config,
}

#[derive(Serialize)]
struct EmbedRequest<'a> {
    input: &'a [String],
    model: &'a str,
}

#[derive(Deserialize)]
struct EmbedResponse {
    data: Vec<EmbedItem>,
}

#[derive(Deserialize)]
struct EmbedItem {
    index: usize,
    embedding: Vec<f32>,
}

impl Embedder {
    pub fn new(cfg: Config) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(300))
            .build()
            .expect("reqwest client");
        Embedder { http, cfg }
    }

    /// Embed texts; returns one vector per input (ordered by the response `index`).
    pub async fn embed(&self, texts: &[String]) -> anyhow::Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Ok(vec![]);
        }
        let body = EmbedRequest {
            input: texts,
            model: &self.cfg.embed_model,
        };
        let mut req = self.http.post(&self.cfg.embed_url).json(&body);
        if let Some(key) = &self.cfg.embed_api_key {
            req = req.header("Authorization", format!("Bearer {key}"));
        }
        let resp: EmbedResponse = req.send().await?.error_for_status()?.json().await?;
        let mut sorted = resp.data;
        sorted.sort_by_key(|item| item.index);
        let mut out = Vec::with_capacity(sorted.len());
        for item in sorted {
            if item.embedding.len() != self.cfg.embed_dim {
                anyhow::bail!(
                    "embedding has {} dims, expected {}",
                    item.embedding.len(),
                    self.cfg.embed_dim
                );
            }
            out.push(item.embedding);
        }
        Ok(out)
    }

    /// float32 little-endian blob for the Redis vector field.
    pub fn to_blob(vec: &[f32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(vec.len() * 4);
        for f in vec {
            out.extend_from_slice(&f.to_le_bytes());
        }
        out
    }

    /// embeddinggemma document prompt.
    pub fn doc_prompt(title: &str, chunk: &str) -> String {
        format!("title: {title} | text: {chunk}")
    }

    /// embeddinggemma query prompt.
    pub fn query_prompt(query: &str) -> String {
        format!("task: search result | query: {query}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_is_le_f32() {
        let blob = Embedder::to_blob(&[1.0, -0.5]);
        assert_eq!(blob.len(), 8);
        assert_eq!(f32::from_le_bytes(blob[0..4].try_into().unwrap()), 1.0);
    }

    #[test]
    fn prompts_match_sidecar() {
        assert_eq!(Embedder::doc_prompt("T", "C"), "title: T | text: C");
        assert_eq!(
            Embedder::query_prompt("q"),
            "task: search result | query: q"
        );
    }
}
