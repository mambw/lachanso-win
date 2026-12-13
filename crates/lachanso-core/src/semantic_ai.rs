use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::Instant;
use thiserror::Error;

const MAX_WORDS: usize = 160;

#[derive(Debug, Error)]
pub enum SemanticError {
    #[error("Failed to read semantic asset: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid semantic_vocab.json: {0}")]
    VocabJson(#[from] serde_json::Error),
    #[error("Invalid semantic_model.bin header or size: {0}")]
    InvalidModel(String),
}

#[derive(Debug, Deserialize)]
struct VocabFile {
    tokens: Vec<String>,
    scores: Vec<f32>,
    #[serde(default)]
    classes: Vec<String>,
}

#[derive(Clone, Copy, Debug)]
struct VocabEntry {
    id: usize,
    score: f64,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct SemanticPrediction {
    pub ready: bool,
    pub label: String,
    pub probs: HashMap<String, f64>,
    pub confidence: f64,
    pub risk_prob: f64,
    pub token_hits: usize,
    pub latency_ms: f64,
}

pub struct SemanticModel {
    vocab_size: usize,
    dim: usize,
    num_classes: usize,
    classes: Vec<String>,
    max_piece_len: usize,
    vocab: HashMap<String, VocabEntry>,
    weights: Vec<f32>,
    biases: Vec<f32>,
    scales: Vec<f32>,
    vectors: Vec<i8>,
}

impl SemanticModel {
    pub fn load_from_dir(dir: &Path) -> Result<Self, SemanticError> {
        let vocab_bytes = fs::read(dir.join("semantic_vocab.json"))?;
        let model_bytes = fs::read(dir.join("semantic_model.bin"))?;
        Self::from_bytes(&vocab_bytes, &model_bytes)
    }

    pub fn from_bytes(vocab_bytes: &[u8], model_bytes: &[u8]) -> Result<Self, SemanticError> {
        let vocab_json: VocabFile = serde_json::from_slice(vocab_bytes)?;
        if model_bytes.len() < 16 || &model_bytes[0..4] != b"LCS1" {
            return Err(SemanticError::InvalidModel(
                "Missing or invalid LCS1 header".to_string(),
            ));
        }

        let vocab_size = u32::from_le_bytes(model_bytes[4..8].try_into().unwrap()) as usize;
        let dim = u16::from_le_bytes(model_bytes[8..10].try_into().unwrap()) as usize;
        let num_classes = u16::from_le_bytes(model_bytes[10..12].try_into().unwrap()) as usize;

        if vocab_size != vocab_json.tokens.len() || vocab_size != vocab_json.scores.len() {
            return Err(SemanticError::InvalidModel(format!(
                "Vocab length mismatch: header={vocab_size}, tokens={}, scores={}",
                vocab_json.tokens.len(),
                vocab_json.scores.len()
            )));
        }
        if dim == 0 || num_classes == 0 {
            return Err(SemanticError::InvalidModel(
                "Zero dimension or class count".to_string(),
            ));
        }

        let w_len = num_classes * dim;
        let expected_bytes =
            16 + w_len * 4 + num_classes * 4 + w_len * 4 + vocab_size * 4 + vocab_size * dim;
        if model_bytes.len() < expected_bytes {
            return Err(SemanticError::InvalidModel(format!(
                "Truncated binary: got {}, expected at least {expected_bytes}",
                model_bytes.len()
            )));
        }

        let mut offset = 16;
        let weights = read_f32_vec(model_bytes, &mut offset, w_len);
        let biases = read_f32_vec(model_bytes, &mut offset, num_classes);
        // centroids are stored between biases and scales in LCS1; skip them cleanly
        offset += w_len * 4;
        let scales = read_f32_vec(model_bytes, &mut offset, vocab_size);
        let vec_len = vocab_size * dim;
        let vectors: Vec<i8> = model_bytes[offset..offset + vec_len]
            .iter()
            .map(|&b| b as i8)
            .collect();

        let mut max_piece_len = 1usize;
        let mut vocab = HashMap::with_capacity(vocab_size);
        for (id, tok) in vocab_json.tokens.into_iter().enumerate() {
            let char_len = tok.chars().count();
            if char_len > max_piece_len {
                max_piece_len = char_len;
            }
            vocab.insert(
                tok,
                VocabEntry {
                    id,
                    score: vocab_json.scores[id] as f64,
                },
            );
        }

        let classes = if vocab_json.classes.len() == num_classes {
            vocab_json.classes
        } else {
            vec![
                "safe".to_string(),
                "scam".to_string(),
                "gambling_illegal".to_string(),
            ]
        };

        Ok(Self {
            vocab_size,
            dim,
            num_classes,
            classes,
            max_piece_len,
            vocab,
            weights,
            biases,
            scales,
            vectors,
        })
    }

    pub fn vocab_size(&self) -> usize {
        self.vocab_size
    }

    pub fn dim(&self) -> usize {
        self.dim
    }

    fn normalize_words(text: &str) -> Vec<String> {
        let mut spaced = String::with_capacity(text.len() + 16);
        for ch in text.chars() {
            if is_punct(ch) {
                spaced.push(' ');
                spaced.push(ch);
                spaced.push(' ');
            } else {
                spaced.push(ch);
            }
        }
        spaced
            .split_whitespace()
            .take(MAX_WORDS)
            .map(|s| s.to_string())
            .collect()
    }

    fn viterbi_segment(&self, word: &str) -> Vec<String> {
        let s = format!("\u{2581}{word}");
        let mut byte_pos: Vec<usize> = s.char_indices().map(|(i, _)| i).collect();
        let n = byte_pos.len();
        byte_pos.push(s.len());

        let mut best = vec![-1e9_f64; n + 1];
        let mut back = vec![-1_isize; n + 1];
        best[0] = 0.0;

        for i in 0..n {
            if best[i] <= -1e8 {
                continue;
            }
            let limit = (i + self.max_piece_len).min(n);
            let mut matched = false;
            for j in (i + 1)..=limit {
                let slice = &s[byte_pos[i]..byte_pos[j]];
                if let Some(entry) = self.vocab.get(slice) {
                    let cand = best[i] + entry.score;
                    if cand > best[j] {
                        best[j] = cand;
                        back[j] = i as isize;
                    }
                    matched = true;
                }
            }
            if (!matched && best[i] - 18.0 > best[i + 1]) || best[i + 1] <= -1e8 {
                best[i + 1] = best[i] - 18.0;
                back[i + 1] = i as isize;
            }
        }

        let mut pieces = Vec::new();
        let mut pos = n as isize;
        while pos > 0 {
            let mut prev = back[pos as usize];
            if prev < 0 {
                prev = pos - 1;
            }
            pieces.push(s[byte_pos[prev as usize]..byte_pos[pos as usize]].to_string());
            pos = prev;
        }
        pieces.reverse();
        pieces
    }

    fn tokenize_ids(&self, text: &str) -> Vec<usize> {
        let words = Self::normalize_words(text);
        let mut ids = Vec::new();
        for w in words {
            let mut pieces = self.viterbi_segment(&w);
            let has_hit = pieces.iter().any(|p| self.vocab.contains_key(p));
            if !has_hit {
                let lw = w.to_lowercase();
                if lw != w {
                    pieces = self.viterbi_segment(&lw);
                }
            }
            for p in pieces {
                if let Some(hit) = self.vocab.get(&p) {
                    ids.push(hit.id);
                } else {
                    let mut chars = p.chars();
                    if let (Some('\u{2581}'), Some(second), None) =
                        (chars.next(), chars.next(), chars.next())
                    {
                        let mut buf = [0u8; 4];
                        let s = second.encode_utf8(&mut buf);
                        if let Some(fallback) = self.vocab.get(s) {
                            ids.push(fallback.id);
                        }
                    }
                }
            }
        }
        ids
    }

    fn encode(&self, text: &str) -> (Vec<f32>, usize) {
        let ids = self.tokenize_ids(text);
        let mut vec = vec![0.0_f32; self.dim];
        if ids.is_empty() {
            return (vec, 0);
        }

        for &id in &ids {
            let sc = self.scales[id];
            let row_offset = id * self.dim;
            for d in 0..self.dim {
                vec[d] += (self.vectors[row_offset + d] as f32) * sc;
            }
        }

        let len = ids.len() as f32;
        let mut norm_sq = 0.0_f32;
        for v in &mut vec {
            *v /= len;
            norm_sq += *v * *v;
        }
        let norm = norm_sq.sqrt();
        if norm > 1e-8 {
            for v in &mut vec {
                *v /= norm;
            }
        }
        (vec, ids.len())
    }

    pub fn predict(&self, text: &str) -> SemanticPrediction {
        let t0 = Instant::now();
        let (vector, token_hits) = self.encode(text);
        if token_hits < 2 {
            let mut probs = HashMap::new();
            probs.insert("safe".to_string(), 1.0);
            probs.insert("scam".to_string(), 0.0);
            probs.insert("gambling_illegal".to_string(), 0.0);
            return SemanticPrediction {
                ready: true,
                label: "safe".to_string(),
                probs,
                confidence: 0.0,
                risk_prob: 0.0,
                token_hits,
                latency_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
            };
        }

        let mut logits = vec![0.0_f64; self.num_classes];
        let mut max_logit = f64::NEG_INFINITY;
        for c in 0..self.num_classes {
            let mut sum = self.biases[c] as f64;
            let row = c * self.dim;
            for d in 0..self.dim {
                sum += (self.weights[row + d] as f64) * (vector[d] as f64);
            }
            logits[c] = sum;
            if sum > max_logit {
                max_logit = sum;
            }
        }

        let mut exps = vec![0.0_f64; self.num_classes];
        let mut exp_sum = 0.0_f64;
        for c in 0..self.num_classes {
            exps[c] = (logits[c] - max_logit).exp();
            exp_sum += exps[c];
        }

        let mut probs = HashMap::with_capacity(self.num_classes);
        let mut best_idx = 0usize;
        for c in 0..self.num_classes {
            let p = exps[c] / exp_sum;
            probs.insert(self.classes[c].clone(), p);
            if exps[c] > exps[best_idx] {
                best_idx = c;
            }
        }

        let best_label = self.classes[best_idx].clone();
        let confidence = *probs.get(&best_label).unwrap_or(&0.0);
        let safe_prob = *probs.get("safe").unwrap_or(&0.0);
        let risk_prob = (1.0 - safe_prob).max(0.0);

        SemanticPrediction {
            ready: true,
            label: best_label,
            probs,
            confidence,
            risk_prob,
            token_hits,
            latency_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
        }
    }
}

fn read_f32_vec(bytes: &[u8], offset: &mut usize, count: usize) -> Vec<f32> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let val = f32::from_le_bytes(bytes[*offset..*offset + 4].try_into().unwrap());
        out.push(val);
        *offset += 4;
    }
    out
}

fn is_punct(ch: char) -> bool {
    matches!(
        ch,
        '!' | '"'
            | '#'
            | '$'
            | '%'
            | '&'
            | '\''
            | '('
            | ')'
            | '*'
            | '+'
            | ','
            | '-'
            | '.'
            | '/'
            | ':'
            | ';'
            | '<'
            | '='
            | '>'
            | '?'
            | '@'
            | '['
            | '\\'
            | ']'
            | '^'
            | '_'
            | '`'
            | '{'
            | '|'
            | '}'
            | '~'
    )
}
