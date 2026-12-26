//! Backend-neutral KB document source. Git remains the compatibility adapter; the
//! in-memory store implements the same document and page-read operations.

use crate::git::{Doc, Git};
use crate::memory_kb::MemoryKb;
use anyhow::Result;

#[derive(Clone)]
pub enum KbSource {
    Git(Box<Git>),
    Memory(MemoryKb),
}

impl KbSource {
    pub async fn repo_docs(&self, repo: &str) -> Result<Vec<Doc>> {
        match self {
            KbSource::Git(source) => source.repo_docs(repo).await,
            KbSource::Memory(source) => source.repo_docs(repo).await,
        }
    }

    pub async fn list_docs(&self) -> Result<Vec<Doc>> {
        match self {
            KbSource::Git(source) => source.list_docs().await,
            KbSource::Memory(source) => source.list_docs().await,
        }
    }

    pub async fn get_page(&self, doc_id: &str, section: &str) -> Result<String> {
        match self {
            KbSource::Git(source) => source.get_page(doc_id, section).await,
            KbSource::Memory(source) => source.get_doc_page(doc_id, section).await,
        }
    }
}
