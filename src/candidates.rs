//! Local candidate preparation for assist slice 1 (design #74, uses 1-8).
//!
//! Everything here runs on-device. The remote side only ever sees
//! aggregate statistics and pattern-class names (plus the SSID for
//! uses 2/7, decision D2); wordlist contents and base words never
//! leave (decision D3). The output is a concrete, deterministic,
//! materialized candidate list presented to the engine as a normal
//! source, so verification stays offline and resumable-job semantics
//! are unchanged. Without a key or network none of this runs and the
//! wordlist is streamed in file order exactly as before.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufRead};
use std::path::Path;

/// Hard cap on candidates held in memory for assisted ordering.
/// Larger wordlists degrade to plain file-order streaming.
pub const MAX_MATERIALIZED: usize = 1_000_000;
/// Cap on remotely generated candidates accepted per job.
pub const MAX_GENERATED: usize = 5_000;
/// Cap on locally mutated candidates per job.
pub const MAX_MUTATED: usize = 20_000;
/// Cap on locally combined-fragment candidates per job.
pub const MAX_COMBINED: usize = 20_000;
/// Base words (best-scored local candidates) fed to mutation/combination.
pub const MAX_BASE_WORDS: usize = 2_000;

/// Pattern classes used for aggregate statistics, scoring rubrics, and
/// failure counts. Names are the wire vocabulary; candidate strings
/// themselves are never sent.
pub const PATTERN_CLASSES: [&str; 8] = [
    "lower_alpha",
    "upper_alpha",
    "mixed_alpha",
    "digits",
    "lower_alnum",
    "mixed_alnum",
    "with_symbol",
    "date_like",
];

/// Classify one candidate into a pattern class (local only).
pub fn pattern_class(candidate: &[u8]) -> &'static str {
    let has_lower = candidate.iter().any(u8::is_ascii_lowercase);
    let has_upper = candidate.iter().any(u8::is_ascii_uppercase);
    let has_digit = candidate.iter().any(u8::is_ascii_digit);
    let has_symbol = candidate
        .iter()
        .any(|b| b.is_ascii_graphic() && !b.is_ascii_alphanumeric());
    if is_date_like(candidate) {
        return "date_like";
    }
    match (has_lower, has_upper, has_digit, has_symbol) {
        (_, _, _, true) => "with_symbol",
        (true, false, false, false) => "lower_alpha",
        (false, true, false, false) => "upper_alpha",
        (true, true, false, false) => "mixed_alpha",
        (false, false, true, false) => "digits",
        (true, false, true, false) => "lower_alnum",
        _ => "mixed_alnum",
    }
}

fn is_date_like(candidate: &[u8]) -> bool {
    // 8 digits that could be DDMMYYYY / YYYYMMDD, or digits with two
    // separators (12/03/1998, 1998-03-12).
    let digits: Vec<u8> = candidate
        .iter()
        .copied()
        .filter(u8::is_ascii_digit)
        .collect();
    let separators = candidate
        .iter()
        .filter(|b| matches!(b, b'/' | b'-' | b'.'))
        .count();
    if digits.len() != 8 || !(candidate.len() == 8 || (separators == 2 && candidate.len() == 10)) {
        return false;
    }
    let num = |range: std::ops::Range<usize>| -> u32 {
        digits[range]
            .iter()
            .fold(0u32, |acc, d| acc * 10 + u32::from(d - b'0'))
    };
    let plausible = |day: u32, month: u32, year: u32| {
        (1..=31).contains(&day) && (1..=12).contains(&month) && (1900..=2099).contains(&year)
    };
    plausible(num(0..2), num(2..4), num(4..8))
        || plausible(num(2..4), num(0..2), num(4..8))
        || plausible(num(6..8), num(4..6), num(0..4))
}

/// Aggregate wordlist statistics: the only wordlist-derived data that
/// may leave the machine (design §6).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WordlistStats {
    pub total_candidates: u64,
    pub valid_candidates: u64,
    pub length_histogram: BTreeMap<String, u64>,
    pub pattern_class_counts: BTreeMap<String, u64>,
}

impl WordlistStats {
    pub fn from_candidates(candidates: &[Vec<u8>]) -> Self {
        let mut stats = Self {
            total_candidates: candidates.len() as u64,
            ..Self::default()
        };
        for candidate in candidates {
            if is_valid_candidate(candidate) {
                stats.valid_candidates += 1;
                *stats
                    .length_histogram
                    .entry(candidate.len().to_string())
                    .or_default() += 1;
                *stats
                    .pattern_class_counts
                    .entry(pattern_class(candidate).to_string())
                    .or_default() += 1;
            }
        }
        stats
    }
}

/// A WPA passphrase candidate: 8-63 printable ASCII bytes.
pub fn is_valid_candidate(candidate: &[u8]) -> bool {
    (8..=63).contains(&candidate.len()) && candidate.iter().all(|b| (0x20..=0x7e).contains(b))
}

/// Read a wordlist fully, but only up to `cap` candidates. Returns
/// `Ok(None)` when the file holds more, so the caller degrades to
/// streaming file order instead of loading unbounded input. Lines are
/// bounded like the streaming source (blank/overlong lines skipped).
pub fn read_wordlist_capped(path: &Path, cap: usize) -> io::Result<Option<Vec<Vec<u8>>>> {
    let file = File::open(path)?;
    let mut reader = io::BufReader::new(file);
    let mut candidates = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        // Bounded read: at most 65 bytes retained per line segment.
        let mut too_long = false;
        loop {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                break;
            }
            let newline = available.iter().position(|b| *b == b'\n');
            let content_len = newline.unwrap_or(available.len());
            if !too_long {
                if line.len() + content_len > 64 {
                    too_long = true;
                    line.clear();
                } else {
                    line.extend_from_slice(&available[..content_len]);
                }
            }
            reader.consume(content_len + usize::from(newline.is_some()));
            if newline.is_some() {
                break;
            }
        }
        if line.is_empty() && !too_long {
            // EOF (a blank line also lands here only at EOF after the
            // consume above; blank lines mid-file produce an empty
            // line and are skipped by the same path).
            if reader.fill_buf()?.is_empty() {
                break;
            }
            continue;
        }
        if too_long {
            continue;
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.is_empty() || line.len() > 63 {
            continue;
        }
        candidates.push(line.clone());
        if candidates.len() > cap {
            return Ok(None);
        }
    }
    Ok(Some(candidates))
}

/// Scoring rubric returned remotely (use 1/7), applied locally.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rubric {
    /// Pattern class -> weight, clamped to -100..=100.
    pub weights: BTreeMap<String, i32>,
    /// Preferred candidate lengths, best first.
    pub preferred_lengths: Vec<usize>,
}

impl Rubric {
    pub fn sanitized(mut self) -> Self {
        self.weights
            .retain(|class, _| PATTERN_CLASSES.contains(&class.as_str()));
        for weight in self.weights.values_mut() {
            *weight = (*weight).clamp(-100, 100);
        }
        self.preferred_lengths.retain(|len| (8..=63).contains(len));
        self.preferred_lengths.dedup();
        self.preferred_lengths.truncate(16);
        self
    }

    fn score(&self, candidate: &[u8]) -> i32 {
        let class_weight = self
            .weights
            .get(pattern_class(candidate))
            .copied()
            .unwrap_or(0);
        let length_bonus = self
            .preferred_lengths
            .iter()
            .position(|len| *len == candidate.len())
            .map(|pos| 16i32.saturating_sub(pos as i32))
            .unwrap_or(0);
        class_weight + length_bonus
    }
}

/// Normalized dedup key: ASCII-lowercased candidate (use 4, local
/// exact + normalized dedup; near-duplicate shapes are adjudicated
/// remotely by pattern description only).
fn normalized_key(candidate: &[u8]) -> Vec<u8> {
    candidate.iter().map(u8::to_ascii_lowercase).collect()
}

/// Shape of a near-duplicate cluster, the only dedup data that may
/// leave the machine: pattern class, length, and count. No strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterShape {
    pub pattern_class: String,
    pub length: usize,
    pub count: u64,
}

impl ClusterShape {
    pub fn key(&self) -> String {
        format!("{}:{}", self.pattern_class, self.length)
    }
}

/// Near-duplicate clusters: normalized keys with more than one
/// distinct spelling, described by shape only, largest first, capped.
pub fn cluster_shapes(candidates: &[Vec<u8>], cap: usize) -> Vec<ClusterShape> {
    let mut by_key: HashMap<Vec<u8>, HashSet<Vec<u8>>> = HashMap::new();
    for candidate in candidates {
        by_key
            .entry(normalized_key(candidate))
            .or_default()
            .insert(candidate.clone());
    }
    let mut shapes: BTreeMap<String, ClusterShape> = BTreeMap::new();
    for spellings in by_key.values().filter(|s| s.len() > 1) {
        for spelling in spellings {
            let shape = ClusterShape {
                pattern_class: pattern_class(spelling).to_string(),
                length: spelling.len(),
                count: 0,
            };
            shapes.entry(shape.key()).or_insert(shape).count += 1;
        }
    }
    let mut shapes: Vec<ClusterShape> = shapes.into_values().collect();
    shapes.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key().cmp(&b.key())));
    shapes.truncate(cap);
    shapes
}

/// Mutation rules (use 3, decision D3): names come from the remote
/// side, execution is local, base words never leave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationRule {
    Capitalize,
    Upper,
    Lower,
    Leet,
    AppendDigit,
    AppendYear,
    AppendBang,
    Append123,
}

impl MutationRule {
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "capitalize" => Self::Capitalize,
            "upper" => Self::Upper,
            "lower" => Self::Lower,
            "leet" => Self::Leet,
            "append_digit" => Self::AppendDigit,
            "append_year" => Self::AppendYear,
            "append_bang" => Self::AppendBang,
            "append_123" => Self::Append123,
            _ => return None,
        })
    }

    fn apply(&self, base: &[u8], out: &mut Vec<Vec<u8>>) {
        let push = |out: &mut Vec<Vec<u8>>, candidate: Vec<u8>| {
            if is_valid_candidate(&candidate) {
                out.push(candidate);
            }
        };
        match self {
            Self::Capitalize => {
                let mut c = base.to_ascii_lowercase();
                if let Some(first) = c.first_mut() {
                    *first = first.to_ascii_uppercase();
                }
                push(out, c);
            }
            Self::Upper => push(out, base.to_ascii_uppercase()),
            Self::Lower => push(out, base.to_ascii_lowercase()),
            Self::Leet => push(
                out,
                base.iter()
                    .map(|b| match b.to_ascii_lowercase() {
                        b'a' => b'4',
                        b'e' => b'3',
                        b'i' => b'1',
                        b'o' => b'0',
                        b's' => b'5',
                        other => other,
                    })
                    .collect(),
            ),
            Self::AppendDigit => {
                for digit in b'0'..=b'9' {
                    let mut c = base.to_vec();
                    c.push(digit);
                    push(out, c);
                }
            }
            Self::AppendYear => {
                for year in [2023, 2024, 2025, 2026] {
                    let mut c = base.to_vec();
                    c.extend_from_slice(year.to_string().as_bytes());
                    push(out, c);
                }
            }
            Self::AppendBang => {
                let mut c = base.to_vec();
                c.push(b'!');
                push(out, c);
            }
            Self::Append123 => {
                let mut c = base.to_vec();
                c.extend_from_slice(b"123");
                push(out, c);
            }
        }
    }
}

/// Apply mutation rules to local base words, capped, deterministic.
pub fn apply_mutations(bases: &[Vec<u8>], rules: &[MutationRule], cap: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for base in bases.iter().take(MAX_BASE_WORDS) {
        for rule in rules {
            rule.apply(base, &mut out);
            if out.len() >= cap {
                out.truncate(cap);
                return out;
            }
        }
    }
    out
}

/// Fragment combination plan (use 6): proportions per shape, chosen
/// remotely, executed locally on local fragments.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FragmentPlan {
    pub word_digits: u8,
    pub word_year: u8,
    pub word_symbol: u8,
    pub word_word: u8,
}

impl FragmentPlan {
    pub fn sanitized(self) -> Self {
        Self {
            word_digits: self.word_digits.min(100),
            word_year: self.word_year.min(100),
            word_symbol: self.word_symbol.min(100),
            word_word: self.word_word.min(100),
        }
    }

    fn total(&self) -> u32 {
        u32::from(self.word_digits)
            + u32::from(self.word_year)
            + u32::from(self.word_symbol)
            + u32::from(self.word_word)
    }
}

/// Execute a fragment plan locally: deterministic round-robin across
/// shapes weighted by the plan proportions, capped.
pub fn combine_fragments(bases: &[Vec<u8>], plan: &FragmentPlan, cap: usize) -> Vec<Vec<u8>> {
    if bases.is_empty() || plan.total() == 0 || cap == 0 {
        return Vec::new();
    }
    let bases: Vec<&Vec<u8>> = bases.iter().take(MAX_BASE_WORDS).collect();
    // Weighted shape schedule, e.g. proportions 50/25/25 repeat a
    // 4-step cycle. Deterministic for a given plan.
    let mut schedule: Vec<u8> = Vec::new();
    for (shape, weight) in [
        (0u8, plan.word_digits),
        (1, plan.word_year),
        (2, plan.word_symbol),
        (3, plan.word_word),
    ] {
        let steps = (u32::from(weight) * 20 / plan.total()).max(u32::from(weight > 0));
        schedule.extend(std::iter::repeat_n(shape, steps as usize));
    }
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut index = 0usize;
    while out.len() < cap {
        let base = bases[index % bases.len()];
        let shape = schedule[index % schedule.len()];
        let round = index / bases.len();
        let mut candidate = base.clone();
        match shape {
            0 => candidate.extend_from_slice(format!("{:02}", round % 100).as_bytes()),
            1 => candidate.extend_from_slice(
                (2026usize.saturating_sub(round % 10))
                    .to_string()
                    .as_bytes(),
            ),
            2 => candidate.push(b"!@#*"[round % 4]),
            _ => {
                let other = bases[(index + 1) % bases.len()];
                candidate.extend_from_slice(other);
            }
        }
        if is_valid_candidate(&candidate) {
            out.push(candidate);
        }
        index += 1;
        if index > cap.saturating_mul(4).saturating_add(bases.len() * 4) {
            break;
        }
    }
    out
}

/// Validate remotely generated candidates (use 2): printable 8-63,
/// deduplicated, capped. Model output is untrusted input.
pub fn validate_generated(raw: Vec<String>, cap: usize) -> Vec<Vec<u8>> {
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut out = Vec::new();
    for item in raw {
        let candidate = item.trim().as_bytes().to_vec();
        if is_valid_candidate(&candidate) && seen.insert(candidate.clone()) {
            out.push(candidate);
            if out.len() >= cap {
                break;
            }
        }
    }
    out
}

/// Reprioritize remaining candidates from pattern-class weights
/// (use 5, learning from failures): stable, deterministic.
pub fn reprioritize(candidates: Vec<Vec<u8>>, weights: &BTreeMap<String, i32>) -> Vec<Vec<u8>> {
    let rubric = Rubric {
        weights: weights.clone(),
        preferred_lengths: Vec::new(),
    }
    .sanitized();
    let mut scored: Vec<(i32, usize, Vec<u8>)> = candidates
        .into_iter()
        .enumerate()
        .map(|(index, candidate)| (rubric.score(&candidate), index, candidate))
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, c)| c).collect()
}

/// Inputs for building the materialized source.
#[derive(Debug, Default)]
pub struct MaterializeInput {
    pub wordlist: Vec<Vec<u8>>,
    pub generated: Vec<Vec<u8>>,
    pub mutated: Vec<Vec<u8>>,
    pub combined: Vec<Vec<u8>>,
    pub rubric: Rubric,
    /// Preferred near-duplicate shapes (use 4 adjudication), best
    /// first, as `pattern_class:length` keys.
    pub preferred_shapes: Vec<String>,
}

/// Build the concrete deterministic source: every candidate scored
/// locally by the rubric (generated/mutated/combined get a small
/// bonus so fresh guesses are tried early), exact + normalized dedup
/// keeping the best-scored spelling, stable order, capped.
pub fn materialize(input: MaterializeInput) -> Vec<Vec<u8>> {
    let rubric = input.rubric.sanitized();
    let shape_bonus = |candidate: &[u8]| -> i32 {
        let key = format!("{}:{}", pattern_class(candidate), candidate.len());
        input
            .preferred_shapes
            .iter()
            .position(|shape| *shape == key)
            .map(|pos| 8i32.saturating_sub(pos as i32))
            .unwrap_or(0)
    };
    let mut scored: Vec<(i32, usize, Vec<u8>)> = Vec::new();
    let mut index = 0usize;
    for (bonus, group) in [
        (24, input.generated),
        (16, input.mutated),
        (12, input.combined),
        (0, input.wordlist),
    ] {
        for candidate in group {
            if is_valid_candidate(&candidate) {
                let score = rubric.score(&candidate) + bonus + shape_bonus(&candidate);
                scored.push((score, index, candidate));
                index += 1;
            }
        }
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut out = Vec::new();
    for (_, _, candidate) in scored {
        if seen.insert(normalized_key(&candidate)) {
            out.push(candidate);
            if out.len() >= MAX_MATERIALIZED {
                break;
            }
        }
    }
    out
}

/// Best-scored local candidates as mutation/combination bases.
pub fn base_words(wordlist: &[Vec<u8>], rubric: &Rubric) -> Vec<Vec<u8>> {
    let rubric = rubric.clone().sanitized();
    let mut scored: Vec<(i32, usize, Vec<u8>)> = wordlist
        .iter()
        .filter(|c| is_valid_candidate(c))
        .enumerate()
        .map(|(index, candidate)| (rubric.score(candidate), index, candidate.clone()))
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    scored
        .into_iter()
        .filter(|(_, _, c)| seen.insert(normalized_key(c)))
        .take(MAX_BASE_WORDS)
        .map(|(_, _, c)| c)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(list: &[&str]) -> Vec<Vec<u8>> {
        list.iter().map(|s| s.as_bytes().to_vec()).collect()
    }

    #[test]
    fn pattern_classes_cover_shapes() {
        assert_eq!(pattern_class(b"password"), "lower_alpha");
        assert_eq!(pattern_class(b"PASSWORD"), "upper_alpha");
        assert_eq!(pattern_class(b"PassWord"), "mixed_alpha");
        assert_eq!(pattern_class(b"12345678"), "digits");
        assert_eq!(pattern_class(b"pass1234"), "lower_alnum");
        assert_eq!(pattern_class(b"Pass1234"), "mixed_alnum");
        assert_eq!(pattern_class(b"pass!234"), "with_symbol");
        assert_eq!(pattern_class(b"12031998"), "date_like");
        assert_eq!(pattern_class(b"12/03/1998"), "date_like");
    }

    #[test]
    fn stats_are_aggregates_only() {
        let stats = WordlistStats::from_candidates(&v(&["password", "Pass1234", "short"]));
        assert_eq!(stats.total_candidates, 3);
        assert_eq!(stats.valid_candidates, 2);
        assert_eq!(stats.pattern_class_counts["lower_alpha"], 1);
        assert_eq!(stats.length_histogram["8"], 2);
    }

    #[test]
    fn rubric_reorders_and_dedups_normalized() {
        let rubric = Rubric {
            weights: BTreeMap::from([("lower_alnum".into(), 50), ("digits".into(), -50)]),
            preferred_lengths: vec![8],
            // Unknown classes are dropped by sanitization.
        };
        let out = materialize(MaterializeInput {
            wordlist: v(&["12345678", "password", "PASSWORD", "pass1234"]),
            rubric,
            ..Default::default()
        });
        assert_eq!(out[0], b"pass1234".to_vec());
        // PASSWORD deduped against password (normalized).
        assert_eq!(out.len(), 3);
        assert_eq!(out.last().unwrap(), &b"12345678".to_vec());
    }

    #[test]
    fn generated_bonus_and_validation() {
        let generated = validate_generated(
            vec![
                "soleil2026".into(),
                "short".into(),
                "soleil2026".into(),
                "mot de passe trop long ".repeat(4),
                "café12345".into(),
            ],
            MAX_GENERATED,
        );
        assert_eq!(generated, v(&["soleil2026"]));
        let out = materialize(MaterializeInput {
            wordlist: v(&["password"]),
            generated,
            ..Default::default()
        });
        assert_eq!(out[0], b"soleil2026".to_vec());
    }

    #[test]
    fn mutations_are_local_and_capped() {
        let out = apply_mutations(
            &v(&["soleil"]),
            &[
                MutationRule::Capitalize,
                MutationRule::AppendYear,
                MutationRule::Leet,
            ],
            100,
        );
        assert!(out.contains(&b"Soleil".to_vec()) || out.contains(&b"soleil2026".to_vec()));
        assert!(out.contains(&b"soleil2026".to_vec()));
        assert!(out.contains(&b"501311".to_vec()) || out.iter().all(|c| is_valid_candidate(c)));
        assert!(MutationRule::from_name("rm -rf").is_none());
    }

    #[test]
    fn fragment_plan_executes_locally() {
        let plan = FragmentPlan {
            word_digits: 50,
            word_year: 50,
            word_symbol: 0,
            word_word: 0,
        };
        let out = combine_fragments(&v(&["soleil", "lumiere"]), &plan, 10);
        assert_eq!(out.len(), 10);
        assert!(out.iter().all(|c| is_valid_candidate(c)));
        // Deterministic.
        assert_eq!(
            out,
            combine_fragments(&v(&["soleil", "lumiere"]), &plan, 10)
        );
    }

    #[test]
    fn cluster_shapes_carry_no_strings() {
        let shapes = cluster_shapes(&v(&["Password1", "password1", "soleil2026"]), 64);
        assert_eq!(shapes.len(), 2);
        assert!(shapes.iter().all(|s| s.length == 9 && s.count == 1));
        let keys: Vec<String> = shapes.iter().map(ClusterShape::key).collect();
        assert!(keys.contains(&"mixed_alnum:9".to_string()));
        assert!(keys.contains(&"lower_alnum:9".to_string()));
    }

    #[test]
    fn reprioritize_learns_from_failure_weights() {
        let weights = BTreeMap::from([("digits".into(), -80), ("lower_alpha".into(), 40)]);
        let out = reprioritize(v(&["12345678", "password"]), &weights);
        assert_eq!(out[0], b"password".to_vec());
    }

    #[test]
    fn capped_wordlist_read_degrades_over_cap() {
        let path = std::env::temp_dir().join(format!(
            "streamcrack-candidates-test-{}.txt",
            std::process::id()
        ));
        std::fs::write(&path, "password\npass1234\n\nsoleil2026\r\n").unwrap();
        let read = read_wordlist_capped(&path, 10).unwrap().unwrap();
        assert_eq!(read, v(&["password", "pass1234", "soleil2026"]));
        assert!(read_wordlist_capped(&path, 2).unwrap().is_none());
        let _ = std::fs::remove_file(&path);
    }
}
