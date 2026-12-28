use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::Instant;
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

const MAX_WORDS: usize = 160;
const MAX_NGRAM_FEATURES: usize = 400;

const CTX_URL_CUES: &[&str] = &[
    "http://", "https://", "www.", ".xyz", ".top", ".vip", ".click", ".icu", ".bet", ".win",
    ".xxx", "bit.ly", "tinyurl",
];
const CTX_APK_CUES: &[&str] = &[
    ".apk", ".exe", ".msi", "cai apk", "tai apk", "file apk", "tep apk", "ngoai ch play",
    "khong ro nguon goc", "android package",
];
const CTX_OTP_CUES: &[&str] = &[
    "otp", "mat khau", "password", "cvv", "passcode", "2fa", "ma xac thuc", "pin code", "6 so",
    "6-digit",
];
const CTX_MONEY_CUES: &[&str] = &[
    "stk", "chuyen khoan", "chuyen tien", "ck ", " ck", "trieu", "nghin", "usdt", "nap tien",
    "rut tien", "hoa hong", "transfer", "deposit", "wallet", "phi ho so", "bao lanh",
];
const CTX_SECRECY_CUES: &[&str] = &[
    "bi mat", "dung noi", "khong bao", "khong duoc noi", "mot minh", "phong rieng", "telegram",
    "tat dien thoai", "keep secret", "strictly secret", "dont tell", "do not tell", "stay alone",
];
const CTX_AUTH_CUES: &[&str] = &[
    "cong an", "vien kiem sat", "vks", "toa an", "vneid", "thue", "bhxh", "evn", "shipper",
    "ngan hang", "police", "tax", "customs", "bank", "paypal", "apple id",
];
const CTX_GAMB_CUES: &[&str] = &[
    "tai xiu", " tx", "tx ", "t/x", "ca do", "ca cuoc", "nha cai", "no hu", "xoc dia", "lo de",
    "casino", "betting", "sportsbook", "xanh chin", "nap rut", "baccarat", "kubet", "8xbet",
    "sunwin", "go88",
];
const CTX_ADULT_THREAT_CUES: &[&str] = &[
    "18+", "sex", "clip nong", "anh nong", "khong che", "giet", "tung anh", "boc phot", "porn",
    "nude", "blackmail", "vlxx", "xnxx", "bu lon", "bon lu",
];
const CTX_BENIGN_NEWS_CUES: &[&str] = &[
    "triet pha", "tuyen truyen", "khuyen cao", "canh bao thu doan", "xet xu", "khoi to",
    "giao duc", "bao thanh nien", "bao tuoi tre", "vnexpress", "never share", "police arrested",
    "advisory", "cybersecurity class", "seminar",
];
const CTX_BENIGN_FAMILY_CUES: &[&str] = &[
    "hoc phi", "quy lop", "bo da chuyen", "me da chuyen", "me moi chuyen", "bo moi ck",
    "ba moi ck", "hoa don", "lop truong", "giao vien", "san truong", "thu vien", "bai tap",
    "de cuong", "tuition", "class treasurer", "homework", "midterm",
];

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

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TokenAttribution {
    pub token: String,
    pub score: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SemanticPrediction {
    pub ready: bool,
    pub version: u8,
    pub label: String,
    pub probs: HashMap<String, f64>,
    pub confidence: f64,
    pub risk_prob: f64,
    pub token_hits: usize,
    pub top_tokens: Vec<TokenAttribution>,
    pub latency_ms: f64,
}

pub struct SemanticModel {
    vocab_size: usize,
    dim: usize,
    num_classes: usize,
    hidden_dim: usize,
    ngram_buckets: usize,
    ngram_dim: usize,
    ctx_dim: usize,
    in_dim: usize,
    temperature: f64,
    classes: Vec<String>,
    max_piece_len: usize,
    vocab: HashMap<String, VocabEntry>,
    att_vec: Vec<f32>,
    att_bias: Vec<f32>,
    norm_mean: Vec<f32>,
    norm_std: Vec<f32>,
    w1: Vec<f32>,
    b1: Vec<f32>,
    w2: Vec<f32>,
    b2: Vec<f32>,
    w_skip: Vec<f32>,
    ng_scales: Vec<f32>,
    ng_vecs: Vec<i8>,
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
        if model_bytes.len() < 32 || &model_bytes[0..4] != b"LCS2" {
            return Err(SemanticError::InvalidModel(
                "Missing or invalid LCS2 header".to_string(),
            ));
        }

        let vocab_size = u32::from_le_bytes(model_bytes[4..8].try_into().unwrap()) as usize;
        let dim = u16::from_le_bytes(model_bytes[8..10].try_into().unwrap()) as usize;
        let num_classes = u16::from_le_bytes(model_bytes[10..12].try_into().unwrap()) as usize;
        let hidden_dim = u16::from_le_bytes(model_bytes[12..14].try_into().unwrap()) as usize;
        let ngram_buckets = u16::from_le_bytes(model_bytes[14..16].try_into().unwrap()) as usize;
        let ngram_dim = u16::from_le_bytes(model_bytes[16..18].try_into().unwrap()) as usize;
        let ctx_dim = u16::from_le_bytes(model_bytes[18..20].try_into().unwrap()) as usize;
        let temp_f32 = f32::from_le_bytes(model_bytes[20..24].try_into().unwrap());
        let temperature = if temp_f32 > 0.2 { temp_f32 as f64 } else { 1.0 };

        if vocab_size != vocab_json.tokens.len() || vocab_size != vocab_json.scores.len() {
            return Err(SemanticError::InvalidModel(format!(
                "Vocab length mismatch: header={vocab_size}, tokens={}, scores={}",
                vocab_json.tokens.len(),
                vocab_json.scores.len()
            )));
        }
        if dim == 0 || num_classes == 0 || hidden_dim == 0 || ngram_buckets == 0 {
            return Err(SemanticError::InvalidModel(
                "Zero dimension or class count".to_string(),
            ));
        }

        let in_dim = dim * 2 + ngram_dim + ctx_dim;
        let expected_bytes = 32
            + dim * 4
            + vocab_size * 4
            + in_dim * 4 * 2
            + hidden_dim * in_dim * 4
            + hidden_dim * 4
            + num_classes * hidden_dim * 4
            + num_classes * 4
            + num_classes * in_dim * 4
            + ngram_buckets * 4
            + ngram_buckets * ngram_dim
            + vocab_size * 4
            + vocab_size * dim;

        if model_bytes.len() < expected_bytes {
            return Err(SemanticError::InvalidModel(format!(
                "Truncated LCS2 binary: got {}, expected at least {expected_bytes}",
                model_bytes.len()
            )));
        }

        let mut offset = 32;
        let att_vec = read_f32_vec(model_bytes, &mut offset, dim);
        let att_bias = read_f32_vec(model_bytes, &mut offset, vocab_size);
        let norm_mean = read_f32_vec(model_bytes, &mut offset, in_dim);
        let norm_std = read_f32_vec(model_bytes, &mut offset, in_dim);
        let w1 = read_f32_vec(model_bytes, &mut offset, hidden_dim * in_dim);
        let b1 = read_f32_vec(model_bytes, &mut offset, hidden_dim);
        let w2 = read_f32_vec(model_bytes, &mut offset, num_classes * hidden_dim);
        let b2 = read_f32_vec(model_bytes, &mut offset, num_classes);
        let w_skip = read_f32_vec(model_bytes, &mut offset, num_classes * in_dim);
        let ng_scales = read_f32_vec(model_bytes, &mut offset, ngram_buckets);
        let ng_vecs = read_i8_vec(model_bytes, &mut offset, ngram_buckets * ngram_dim);
        let scales = read_f32_vec(model_bytes, &mut offset, vocab_size);
        let vectors = read_i8_vec(model_bytes, &mut offset, vocab_size * dim);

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
            hidden_dim,
            ngram_buckets,
            ngram_dim,
            ctx_dim,
            in_dim,
            temperature,
            classes,
            max_piece_len,
            vocab,
            att_vec,
            att_bias,
            norm_mean,
            norm_std,
            w1,
            b1,
            w2,
            b2,
            w_skip,
            ng_scales,
            ng_vecs,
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

    pub fn version(&self) -> u8 {
        2
    }

    fn normalize_words(text: &str) -> Vec<String> {
        let mut spaced = String::with_capacity(text.len() + 16);
        for ch in text.chars() {
            if is_zero_width(ch) {
                continue;
            }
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

    fn tokenize_with_spans(&self, text: &str) -> (Vec<usize>, Vec<(String, usize, usize)>) {
        let words = Self::normalize_words(text);
        let mut ids = Vec::new();
        let mut spans = Vec::new();
        for w in words {
            let mut pieces = self.viterbi_segment(&w);
            let has_hit = pieces.iter().any(|p| self.vocab.contains_key(p));
            if !has_hit {
                let lw = w.to_lowercase();
                if lw != w {
                    pieces = self.viterbi_segment(&lw);
                }
            }
            let start = ids.len();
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
            if ids.len() > start {
                spans.push((w, start, ids.len() - start));
            }
        }
        (ids, spans)
    }

    fn extract_ngram_buckets(&self, text: &str) -> Vec<usize> {
        let folded = fold_ascii(text);
        if folded.is_empty() {
            return Vec::new();
        }
        let words: Vec<&str> = folded.split(' ').filter(|w| !w.is_empty()).collect();
        let mut buckets = Vec::with_capacity(128);
        let mod_b = self.ngram_buckets;

        for w in &words {
            if w.len() >= 2 {
                let feat = format!("w:{w}");
                buckets.push((fnv1a_32(&feat) as usize) % mod_b);
                if buckets.len() >= MAX_NGRAM_FEATURES {
                    return buckets;
                }
            }
        }
        for i in 0..words.len().saturating_sub(1) {
            let feat = format!("b:{}_{}", words[i], words[i + 1]);
            buckets.push((fnv1a_32(&feat) as usize) % mod_b);
            if buckets.len() >= MAX_NGRAM_FEATURES {
                return buckets;
            }
        }
        let trunc: String = folded.chars().take(240).collect();
        let padded = format!(" {trunc} ");
        let chars: Vec<char> = padded.chars().collect();
        let n = chars.len();
        for k in [3usize, 4usize] {
            if n < k {
                continue;
            }
            for i in 0..=(n - k) {
                let sub: String = chars[i..i + k].iter().collect();
                if !sub.trim().is_empty() {
                    let feat = format!("c:{sub}");
                    buckets.push((fnv1a_32(&feat) as usize) % mod_b);
                    if buckets.len() >= MAX_NGRAM_FEATURES {
                        return buckets;
                    }
                }
            }
        }
        buckets
    }

    pub fn predict(&self, text: &str) -> SemanticPrediction {
        let t0 = Instant::now();
        let capped: String = text.chars().take(4096).collect();
        let (ids, word_spans) = self.tokenize_with_spans(&capped);
        let token_hits = ids.len();
        if token_hits < 2 {
            let mut probs = HashMap::new();
            probs.insert("safe".to_string(), 1.0);
            probs.insert("scam".to_string(), 0.0);
            probs.insert("gambling_illegal".to_string(), 0.0);
            return SemanticPrediction {
                ready: true,
                version: 2,
                label: "safe".to_string(),
                probs,
                confidence: 0.0,
                risk_prob: 0.0,
                token_hits,
                top_tokens: Vec::new(),
                latency_ms: round2(t0.elapsed().as_secs_f64() * 1000.0),
            };
        }

        let dim = self.dim;
        let ng_dim = self.ngram_dim;
        let in_dim = self.in_dim;
        let mut x = vec![0.0_f32; in_dim];

        // 1. Attention-weighted pooling + Unweighted mean pooling
        let m = ids.len();
        let mut u_arr = vec![0.0_f64; m];
        let mut max_u = f64::NEG_INFINITY;
        for (i, &id) in ids.iter().enumerate() {
            let sc = self.scales[id];
            let row_off = id * dim;
            let mut dot = self.att_bias[id] as f64;
            for d in 0..dim {
                dot += (self.vectors[row_off + d] as f32 * sc * self.att_vec[d]) as f64;
            }
            u_arr[i] = dot;
            if dot > max_u {
                max_u = dot;
            }
        }
        let mut alpha = vec![0.0_f64; m];
        let mut exp_sum_u = 0.0_f64;
        for i in 0..m {
            let e = (u_arr[i] - max_u).exp();
            alpha[i] = e;
            exp_sum_u += e;
        }
        let inv_exp_sum = 1.0 / (exp_sum_u + 1e-12);
        for a in &mut alpha {
            *a *= inv_exp_sum;
        }

        let mut e_att = vec![0.0_f32; dim];
        let mut e_mean = vec![0.0_f32; dim];
        for (i, &id) in ids.iter().enumerate() {
            let sc = self.scales[id];
            let a = alpha[i] as f32;
            let row_off = id * dim;
            for d in 0..dim {
                let val = (self.vectors[row_off + d] as f32) * sc;
                e_att[d] += a * val;
                e_mean[d] += val;
            }
        }
        let inv_m = 1.0 / (m as f32);
        let mut na_sq = 0.0_f64;
        let mut nm_sq = 0.0_f64;
        for d in 0..dim {
            e_mean[d] *= inv_m;
            na_sq += (e_att[d] as f64) * (e_att[d] as f64);
            nm_sq += (e_mean[d] as f64) * (e_mean[d] as f64);
        }
        let na = na_sq.sqrt() as f32;
        let nm = nm_sq.sqrt() as f32;
        for d in 0..dim {
            x[d] = if na > 1e-8 { e_att[d] / na } else { 0.0 };
            x[dim + d] = if nm > 1e-8 { e_mean[d] / nm } else { 0.0 };
        }

        // 2. Hashed char 3-4-gram + word unigram/bigram projection (tanh-scaled magnitude)
        let buckets = self.extract_ngram_buckets(&capped);
        if !buckets.is_empty() {
            let mut ng = vec![0.0_f64; ng_dim];
            for &b in &buckets {
                let sc = self.ng_scales[b] as f64;
                let off = b * ng_dim;
                for d in 0..ng_dim {
                    ng[d] += (self.ng_vecs[off + d] as f64) * sc;
                }
            }
            let inv_sqrt_b = 1.0 / (buckets.len() as f64).sqrt();
            let base_off = dim * 2;
            for d in 0..ng_dim {
                x[base_off + d] = (ng[d] * inv_sqrt_b * 0.25).tanh() as f32;
            }
        }

        // 3. 16-dim context features
        let ctx = extract_context_features(&capped);
        let ctx_off = dim * 2 + ng_dim;
        for d in 0..self.ctx_dim.min(ctx.len()) {
            x[ctx_off + d] = ctx[d];
        }

        // 4. Standardize
        let mut xn = vec![0.0_f64; in_dim];
        for j in 0..in_dim {
            xn[j] = ((x[j] - self.norm_mean[j]) / self.norm_std[j]) as f64;
        }

        // 5. 2-Layer Residual MLP
        let mut h = vec![0.0_f64; self.hidden_dim];
        for r in 0..self.hidden_dim {
            let mut sum = self.b1[r] as f64;
            let row = r * in_dim;
            for j in 0..in_dim {
                sum += (self.w1[row + j] as f64) * xn[j];
            }
            h[r] = if sum > 0.0 { sum } else { 0.0 };
        }

        let inv_temp = 1.0 / self.temperature;
        let mut logits = vec![0.0_f64; self.num_classes];
        let mut max_logit = f64::NEG_INFINITY;
        for c in 0..self.num_classes {
            let mut sum = self.b2[c] as f64;
            let row2 = c * self.hidden_dim;
            for r in 0..self.hidden_dim {
                sum += (self.w2[row2 + r] as f64) * h[r];
            }
            let row_s = c * in_dim;
            for j in 0..in_dim {
                sum += (self.w_skip[row_s + j] as f64) * xn[j];
            }
            let scaled = sum * inv_temp;
            logits[c] = scaled;
            if scaled > max_logit {
                max_logit = scaled;
            }
        }

        let mut exps = vec![0.0_f64; self.num_classes];
        let mut exp_sum = 0.0_f64;
        for c in 0..self.num_classes {
            let e = (logits[c] - max_logit).exp();
            exps[c] = e;
            exp_sum += e;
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

        // 6. On-device XAI token attribution
        let mut top_tokens = Vec::new();
        if risk_prob > 0.25 && !word_spans.is_empty() {
            let p_scam = *probs.get("scam").unwrap_or(&0.0);
            let p_gamb = *probs.get("gambling_illegal").unwrap_or(&0.0);
            let target_cls = if best_idx != 0 {
                best_idx
            } else if p_scam >= p_gamb {
                1
            } else {
                2
            };
            let t_row = target_cls * in_dim;
            let mut risk_dir = vec![0.0_f64; dim];
            for d in 0..dim {
                risk_dir[d] =
                    ((self.w_skip[t_row + d] - self.w_skip[d]) / self.norm_std[d]) as f64;
            }

            let mut scored: HashMap<String, f64> = HashMap::new();
            for (word, start, len) in &word_spans {
                let mut contrib = 0.0_f64;
                for p in *start..(*start + *len) {
                    let id = ids[p];
                    let sc = self.scales[id] as f64;
                    let row_off = id * dim;
                    let mut dot = 0.0_f64;
                    for d in 0..dim {
                        dot += (self.vectors[row_off + d] as f64) * sc * risk_dir[d];
                    }
                    contrib += alpha[p] * dot;
                }
                let clean_w = word.trim_matches(|c: char| {
                    matches!(
                        c,
                        '.' | ',' | '!' | '?' | ':' | ';' | '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}'
                    )
                });
                if clean_w.chars().count() >= 2 && contrib > 0.0 {
                    let key = clean_w.to_lowercase();
                    let entry = scored.entry(key).or_insert(0.0);
                    if contrib > *entry {
                        *entry = contrib;
                    }
                }
            }
            if !scored.is_empty() {
                let mut pairs: Vec<(String, f64)> = scored.into_iter().collect();
                pairs.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
                let mx = pairs[0].1.max(1e-6);
                for (tok, val) in pairs.into_iter().take(4) {
                    top_tokens.push(TokenAttribution {
                        token: tok,
                        score: round2(val / mx),
                    });
                }
            }
        }

        SemanticPrediction {
            ready: true,
            version: 2,
            label: best_label,
            probs,
            confidence,
            risk_prob,
            token_hits,
            top_tokens,
            latency_ms: round2(t0.elapsed().as_secs_f64() * 1000.0),
        }
    }
}

fn read_f32_vec(bytes: &[u8], offset: &mut usize, count: usize) -> Vec<f32> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let val = f32::from_le_bytes(bytes[*offset..*offset + 4].try_into().unwrap());
        *offset += 4;
        out.push(val);
    }
    out
}

fn read_i8_vec(bytes: &[u8], offset: &mut usize, count: usize) -> Vec<i8> {
    let slice = &bytes[*offset..*offset + count];
    *offset += count;
    slice.iter().map(|&b| b as i8).collect()
}

fn is_zero_width(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{200E}' | '\u{200F}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}'
    )
}

fn is_punct(ch: char) -> bool {
    matches!(
        ch,
        '!' | '"' | '#' | '$' | '%' | '&' | '\'' | '(' | ')' | '*' | '+' | ',' | '-' | '.' | '/'
            | ':' | ';' | '<' | '=' | '>' | '?' | '@' | '[' | '\\' | ']' | '^' | '_' | '`' | '{'
            | '|' | '}' | '~'
    )
}

fn fold_ascii(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_space = true;
    for ch in text.chars() {
        if is_zero_width(ch) {
            continue;
        }
        for lc in ch.to_lowercase() {
            if lc == 'đ' {
                out.push('d');
                prev_space = false;
                continue;
            }
            for dec in lc.nfd() {
                if ('\u{0300}'..='\u{036F}').contains(&dec) {
                    continue;
                }
                if dec.is_ascii_lowercase() || dec.is_ascii_digit() {
                    out.push(dec);
                    prev_space = false;
                } else if !prev_space {
                    out.push(' ');
                    prev_space = true;
                }
            }
        }
    }
    out.trim().to_string()
}

fn fnv1a_32(s: &str) -> u32 {
    let mut h: u32 = 2166136261;
    for &b in s.as_bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    h
}

fn has_any(haystack: &str, needles: &[&str]) -> f32 {
    for n in needles {
        if haystack.contains(n) {
            return 1.0;
        }
    }
    0.0
}

fn has_obfuscation_pattern(lower: &str) -> bool {
    let chars: Vec<char> = lower.chars().collect();
    if chars.len() >= 5 {
        for i in 0..=chars.len() - 5 {
            if chars[i].is_alphabetic()
                && matches!(chars[i + 1], '.' | '*' | '_' | '~' | '•' | '·' | '-')
                && chars[i + 2].is_alphabetic()
                && matches!(chars[i + 3], '.' | '*' | '_' | '~' | '•' | '·' | '-')
                && chars[i + 4].is_alphabetic()
            {
                return true;
            }
        }
    }
    for cue in ["s3x", "p0rn", "c0ng", "t1en", "0tp", "t a i", "c a d o", "k u b"] {
        if lower.contains(cue) {
            return true;
        }
    }
    false
}

fn extract_context_features(raw: &str) -> [f32; 16] {
    let mut has_zw = 0.0_f32;
    let mut clean = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if is_zero_width(ch) {
            has_zw = 1.0;
        } else {
            clean.push(ch);
        }
    }
    let lower = clean.to_lowercase();
    let folded = fold_ascii(&clean);
    let padded_folded = format!(" {folded} ");
    let n_words = folded.split_whitespace().count();
    let n_chars = clean.chars().count();

    let mut digits = 0usize;
    let mut letters = 0usize;
    let mut uppers = 0usize;
    let mut diacritics = 0usize;
    for ch in clean.chars() {
        if ch.is_ascii_digit() {
            digits += 1;
        } else if ch.is_alphabetic() {
            letters += 1;
            if ch.is_uppercase() {
                uppers += 1;
            }
            if (ch as u32) > 127 {
                diacritics += 1;
            }
        }
    }

    let obf = if has_zw > 0.0 || has_obfuscation_pattern(&lower) {
        1.0
    } else {
        0.0
    };

    [
        ((n_words as f64).ln_1p() / 5.0) as f32,
        ((n_chars as f64).ln_1p() / 7.0) as f32,
        has_any(&lower, CTX_URL_CUES),
        has_any(&lower, CTX_APK_CUES).max(has_any(&padded_folded, CTX_APK_CUES)),
        has_any(&padded_folded, CTX_OTP_CUES).max(has_any(&lower, CTX_OTP_CUES)),
        has_any(&padded_folded, CTX_MONEY_CUES),
        has_any(&padded_folded, CTX_SECRECY_CUES),
        has_any(&padded_folded, CTX_AUTH_CUES),
        has_any(&padded_folded, CTX_GAMB_CUES).max(has_any(&lower, CTX_GAMB_CUES)),
        has_any(&padded_folded, CTX_ADULT_THREAT_CUES).max(has_any(&lower, CTX_ADULT_THREAT_CUES)),
        has_any(&padded_folded, CTX_BENIGN_NEWS_CUES),
        has_any(&padded_folded, CTX_BENIGN_FAMILY_CUES),
        (digits as f32) / (n_chars.max(1) as f32),
        (uppers as f32) / (letters.max(1) as f32),
        obf,
        (diacritics as f32) / (letters.max(1) as f32),
    ]
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}
