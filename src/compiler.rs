//! SKB Compiler Module - Converts semantic knowledge to binary SKB format

use crate::types::*;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[cfg(feature = "std")]
use std::path::Path;

#[cfg(feature = "std")]
use std::fs;

/// Semantic knowledge chunk for compilation
#[derive(Debug, Deserialize, Serialize)]
pub struct SemanticChunk {
    pub id: String,
    pub text: String,
    pub tags: Vec<String>,
    pub domain: String,
    pub priority: u8,
}

/// Semantic index for efficient querying
#[derive(Debug, Deserialize, Serialize)]
pub struct SemanticIndex {
    #[serde(flatten)]
    pub index: HashMap<String, Vec<String>>,
}

/// Compiler configuration
#[derive(Debug, Deserialize, Serialize)]
pub struct CompilerConfig {
    pub output_format: OutputFormat,
    pub chunk_size_limit: usize,
    pub enable_indexing: bool,
    pub enable_quantization: bool,
}

/// Output format options
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum OutputFormat {
    /// Binary SKB format for embedded/edge use
    BinarySkb,
    /// Semantic format for cloud/backend use
    Semantic,
    /// Both formats
    Both,
}

/// Compile semantic knowledge to binary SKB format
#[cfg(feature = "std")]
pub fn compile_to_binary(
    chunks: &[SemanticChunk],
    config: &CompilerConfig,
) -> Result<Vec<u8>> {
    use crate::binary::build_skb;
    
    // Convert semantic chunks to binary format
    let mut binary_data = Vec::new();
    
    for chunk in chunks {
        // Create QIDE for this chunk
        let qide = Qide {
            domain: hash_domain(&chunk.domain)?,
            action: 1, // Default action for knowledge chunks
            version: 1,
            shard: 0,
        };
        
        // Create SKB entry
        let entry = SkbEntry {
            qide,
            domain: chunk.domain.clone(),
            action: "knowledge".to_string(),
            rc_hash: compute_rc_hash(&chunk.text)?,
            dime_hash: compute_dime_hash(chunk)?,
            dime_tags: chunk.tags.iter().map(|t| hash_tag(t)).collect(),
            storage: SkbPointer { skb_ptr: 0, ade_ptr: 0 }, // Filled during build
            priority: chunk.priority,
            usage_count: 0,
        };
        
        // Serialize entry to binary
        let entry_bytes = serialize_entry(&entry, &chunk.text)?;
        binary_data.extend(entry_bytes);
    }
    
    // Build final SKB binary
    let skb_binary = build_skb(0, 0, [0u8; 16], &binary_data);
    
    Ok(skb_binary)
}

/// Compile from text/markdown files to semantic format
#[cfg(feature = "std")]
pub async fn compile_from_text(
    input_path: &Path,
    output_path: &Path,
    domain: &str,
    config: &CompilerConfig,
) -> Result<()> {
    // Read input file
    let content = fs::read_to_string(input_path)?;
    
    // Split into semantic chunks
    let chunks = split_into_semantic_chunks(&content, domain, config.chunk_size_limit);
    
    match config.output_format {
        OutputFormat::BinarySkb => {
            let binary = compile_to_binary(&chunks, config)?;
            fs::write(output_path, binary)?;
        }
        OutputFormat::Semantic => {
            let semantic_output = serialize_semantic(&chunks, config.enable_indexing)?;
            fs::write(output_path, semantic_output)?;
        }
        OutputFormat::Both => {
            // Binary format
            let binary_path = output_path.with_extension("skb");
            let binary = compile_to_binary(&chunks, config)?;
            fs::write(binary_path, binary)?;
            
            // Semantic format
            let semantic_path = output_path.with_extension("json");
            let semantic_output = serialize_semantic(&chunks, config.enable_indexing)?;
            fs::write(semantic_path, semantic_output)?;
        }
    }
    
    Ok(())
}

/// Split content into semantic chunks
fn split_into_semantic_chunks(content: &str, domain: &str, size_limit: usize) -> Vec<SemanticChunk> {
    let mut chunks = Vec::new();
    let paragraphs: Vec<&str> = content.split("\n\n").collect();
    
    for (i, paragraph) in paragraphs.iter().enumerate() {
        let paragraph = paragraph.trim();
        if paragraph.is_empty() || paragraph.len() > size_limit {
            continue;
        }
        
        let chunk = SemanticChunk {
            id: format!("c{}", i + 1),
            text: paragraph.to_string(),
            tags: extract_keywords(paragraph, domain),
            domain: domain.to_string(),
            priority: determine_priority(paragraph, domain),
        };
        
        chunks.push(chunk);
    }
    
    chunks
}

/// Extract keywords from text
fn extract_keywords(text: &str, domain: &str) -> Vec<String> {
    let mut keywords = Vec::new();
    keywords.push(domain.to_string());
    
    let words: Vec<&str> = text.split_whitespace().collect();
    for word in words {
        let word = word.trim_matches(|c: char| !c.is_alphanumeric()).to_lowercase();
        
        if word.len() > 3 && !is_stop_word(&word) {
            keywords.push(word);
        }
    }
    
    keywords.sort();
    keywords.dedup();
    keywords
}

/// Determine chunk priority based on content
fn determine_priority(text: &str, domain: &str) -> u8 {
    // Higher priority for domain-specific terms
    if text.to_lowercase().contains(&domain.to_lowercase()) {
        8
    } else if contains_technical_terms(text) {
        6
    } else {
        4
    }
}

/// Check if word is a stop word
fn is_stop_word(word: &str) -> bool {
    const STOP_WORDS: &[&str] = &[
        "the", "and", "or", "but", "in", "on", "at", "to", "for", "of", "with", "by",
        "a", "an", "is", "are", "was", "were", "be", "been", "being", "have", "has",
        "had", "do", "does", "did", "will", "would", "could", "should", "may", "might",
        "must", "can", "this", "that", "these", "those",
    ];
    
    STOP_WORDS.contains(&word)
}

/// Check if text contains technical terms
fn contains_technical_terms(text: &str) -> bool {
    const TECH_TERMS: &[&str] = &[
        "api", "rust", "system", "design", "architecture", "protocol",
        "function", "module", "interface", "protocol", "algorithm",
    ];
    
    let text_lower = text.to_lowercase();
    TECH_TERMS.iter().any(|term| text_lower.contains(term))
}

/// Hash domain to u16
fn hash_domain(domain: &str) -> Result<u16> {
    // Simple hash for demonstration - in production use proper hashing
    let hash = domain.chars().map(|c| c as u32).sum::<u32>();
    Ok((hash % 65536) as u16)
}

/// Compute RC hash for content
fn compute_rc_hash(content: &str) -> Result<RcHash> {
    use blake3::hash;
    let hash = hash(content.as_bytes());
    Ok(*hash.as_bytes())
}

/// Compute DIME hash for chunk
fn compute_dime_hash(chunk: &SemanticChunk) -> Result<u64> {
    // Simple hash combining domain and priority
    let combined = format!("{}:{}", chunk.domain, chunk.priority);
    let hash = combined.chars().map(|c| c as u64).sum::<u64>();
    Ok(hash % u64::MAX)
}

/// Hash tag to u32
fn hash_tag(tag: &str) -> u32 {
    tag.chars().map(|c| c as u32).sum::<u32>() % 4294967295
}

/// Serialize entry to binary format
fn serialize_entry(entry: &SkbEntry, content: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    
    // For simplicity, we'll use JSON serialization
    // In production, use proper binary serialization
    let serialized = serde_json::to_string(&(entry, content))?;
    bytes.extend(serialized.into_bytes());
    
    Ok(bytes)
}

/// Serialize to semantic format (JSON)
fn serialize_semantic(chunks: &[SemanticChunk], enable_indexing: bool) -> Result<String> {
    let output = if enable_indexing {
        let index = build_semantic_index(chunks);
        serde_json::to_string_pretty(&(chunks, index))?
    } else {
        serde_json::to_string_pretty(chunks)?
    };
    
    Ok(output)
}

/// Build semantic index
fn build_semantic_index(chunks: &[SemanticChunk]) -> SemanticIndex {
    let mut index = HashMap::new();
    
    for chunk in chunks {
        for tag in &chunk.tags {
            index.entry(tag.clone())
                .or_insert_with(Vec::new)
                .push(chunk.id.clone());
        }
    }
    
    SemanticIndex { index }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_extract_keywords() {
        let text = "CAEM defines execution mapping using IPO and PEG models";
        let keywords = extract_keywords(text, "aa-dec");
        
        assert!(keywords.contains(&"caem".to_string()));
        assert!(keywords.contains(&"execution".to_string()));
        assert!(keywords.contains(&"mapping".to_string()));
    }
    
    #[test]
    fn test_determine_priority() {
        let domain_specific = "CAEM execution model for AA-DEC systems";
        let priority = determine_priority(domain_specific, "aa-dec");
        assert_eq!(priority, 8);
        
        let technical = "Rust programming with async await";
        let priority = determine_priority(technical, "tech");
        assert_eq!(priority, 6);
    }
}
