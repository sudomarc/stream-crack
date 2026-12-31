//! Readable charset/length mask syntax and its bounded candidate source.

use std::io;

use crate::engine::{BatchedCandidateSource, CandidatePosition, CandidateSource};

/// Parsed character set and inclusive password-length range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CharsetSpec {
    pub charset: Vec<u8>,
    pub min_length: usize,
    pub max_length: usize,
}

impl CharsetSpec {
    /// Parse the two inline CLI values.
    pub fn from_parts(charset: &str, length: &str) -> io::Result<Self> {
        let charset = parse_charset(charset)?;
        let (min_length, max_length) = parse_length(length)?;
        Ok(Self {
            charset,
            min_length,
            max_length,
        })
    }

    /// Parse the compact configuration format:
    /// `charset = [a-z,A-Z,0-9,@,#]; length = 8-32`.
    pub fn parse_config(text: &str) -> io::Result<Self> {
        let mut charset = None;
        let mut length = None;
        for field in text.split(';') {
            if field.trim().is_empty() {
                continue; // trailing ';' or blank lines in a mask file
            }
            let (key, value) = field
                .split_once('=')
                .ok_or_else(|| invalid("expected key = value separated by ';'"))?;
            match key.trim() {
                "charset" if charset.is_none() => charset = Some(value.trim().to_owned()),
                "length" if length.is_none() => length = Some(value.trim().to_owned()),
                "charset" | "length" => return Err(invalid("duplicate configuration key")),
                _ => {
                    return Err(invalid(
                        "unknown configuration key (expected charset or length)",
                    ));
                }
            }
        }
        let charset = parse_charset(&charset.ok_or_else(|| invalid("missing charset"))?)?;
        let (min_length, max_length) =
            parse_length(&length.ok_or_else(|| invalid("missing length"))?)?;
        Ok(Self {
            charset,
            min_length,
            max_length,
        })
    }
}

/// Parse a bracketed, comma-separated set of ASCII characters and ranges.
fn parse_charset(input: &str) -> io::Result<Vec<u8>> {
    let inner = input
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| invalid("charset must be enclosed in '[' and ']'"))?;
    let mut result = Vec::new();
    for item in inner.split(',') {
        let item = item.trim();
        if item.is_empty() {
            return Err(invalid("empty charset item"));
        }
        let bytes = item.as_bytes();
        if !item.is_ascii() {
            return Err(invalid("charset must contain ASCII characters only"));
        }
        if bytes.len() == 3 && bytes[1] == b'-' {
            if bytes[0] > bytes[2] {
                return Err(invalid("descending charset range"));
            }
            for byte in bytes[0]..=bytes[2] {
                if !result.contains(&byte) {
                    result.push(byte);
                }
            }
        } else if bytes.len() == 1 {
            if !result.contains(&bytes[0]) {
                result.push(bytes[0]);
            }
        } else {
            return Err(invalid(
                "use single characters or ranges such as a-z and 0-9",
            ));
        }
    }
    if result.is_empty() {
        return Err(invalid("charset cannot be empty"));
    }
    if result.iter().any(|b| !(0x20..=0x7e).contains(b)) {
        return Err(invalid("charset characters must be printable ASCII"));
    }
    Ok(result)
}

/// Parse an exact length or inclusive range. WPA2 passphrases are 8–63 bytes.
fn parse_length(input: &str) -> io::Result<(usize, usize)> {
    let (min, max) = match input.split_once('-') {
        Some((min, max)) => (parse_length_number(min)?, parse_length_number(max)?),
        None => {
            let value = parse_length_number(input)?;
            (value, value)
        }
    };
    if min < 8 || max > 63 || min > max {
        return Err(invalid(
            "length must be between 8 and 63, with minimum <= maximum",
        ));
    }
    Ok((min, max))
}

fn parse_length_number(value: &str) -> io::Result<usize> {
    value
        .trim()
        .parse::<usize>()
        .map_err(|_| invalid("length must be an integer or MIN-MAX"))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Streams candidates in increasing length order, with an explicit hard cap.
pub struct CharsetSource {
    charset: Vec<u8>,
    min_length: usize,
    max_length: usize,
    current_length: usize,
    counters: Vec<usize>,
    emitted: u64,
    max_candidates: u64,
    done: bool,
}

impl CharsetSource {
    pub fn new(spec: CharsetSpec, max_candidates: u64) -> io::Result<Self> {
        if spec.charset.is_empty() {
            return Err(invalid("charset cannot be empty"));
        }
        if spec.min_length < 8 || spec.max_length > 63 || spec.min_length > spec.max_length {
            return Err(invalid("length must be a valid range between 8 and 63"));
        }
        if max_candidates == 0 {
            return Err(invalid("candidate limit must be non-zero"));
        }
        Ok(Self {
            charset: spec.charset,
            min_length: spec.min_length,
            max_length: spec.max_length,
            current_length: spec.min_length,
            counters: vec![0; spec.min_length],
            emitted: 0,
            max_candidates,
            done: false,
        })
    }

    /// Exact space size, or `None` when it exceeds u64.
    fn total_space(&self) -> Option<u64> {
        let mut total: u64 = 0;
        for length in self.min_length..=self.max_length {
            let mut space: u64 = 1;
            for _ in 0..length {
                space = space.checked_mul(self.charset.len() as u64)?;
            }
            total = total.checked_add(space)?;
        }
        Some(total)
    }

    fn advance_length(&mut self) {
        if self.current_length >= self.max_length {
            self.done = true;
        } else {
            self.current_length += 1;
            self.counters = vec![0; self.current_length];
        }
    }
}

impl CandidateSource for CharsetSource {
    fn next(&mut self) -> Result<Option<Vec<u8>>, io::Error> {
        if self.done || self.emitted >= self.max_candidates {
            return Ok(None);
        }
        let candidate = self
            .counters
            .iter()
            .map(|index| self.charset[*index])
            .collect();
        self.emitted += 1;

        let mut position = self.counters.len();
        while position > 0 {
            position -= 1;
            self.counters[position] += 1;
            if self.counters[position] < self.charset.len() {
                return Ok(Some(candidate));
            }
            self.counters[position] = 0;
        }
        self.advance_length();
        Ok(Some(candidate))
    }

    fn remaining_hint(&self) -> u64 {
        let by_cap = self.max_candidates.saturating_sub(self.emitted);
        match self.total_space() {
            Some(space) => by_cap.min(space.saturating_sub(self.emitted)),
            None => by_cap,
        }
    }

    fn reset(&mut self) -> Result<(), io::Error> {
        self.current_length = self.min_length;
        self.counters = vec![0; self.min_length];
        self.emitted = 0;
        self.done = false;
        Ok(())
    }

    fn position(&self) -> Option<CandidatePosition> {
        Some(CandidatePosition::Ordinal(self.emitted))
    }

    fn seek_to(&mut self, position: CandidatePosition) -> Result<(), io::Error> {
        let CandidatePosition::Ordinal(ordinal) = position else {
            return Err(invalid("charset source requires an ordinal position"));
        };
        let space = self.total_space();
        let limit = match space {
            Some(space) => space.min(self.max_candidates),
            None => self.max_candidates,
        };
        if ordinal > limit {
            return Err(invalid(&format!(
                "charset ordinal {ordinal} exceeds source limit {limit}"
            )));
        }
        // Walk length bands, then mixed-radix decomposition inside the
        // band (rightmost position fastest, as in `next`). Counters are
        // recomputed from the ordinal, never stored.
        let mut remainder = ordinal;
        for length in self.min_length..=self.max_length {
            let band = (self.charset.len() as u64).checked_pow(length as u32);
            let in_band = match band {
                Some(band) if remainder >= band => {
                    remainder -= band;
                    continue;
                }
                _ => true,
            };
            if in_band {
                self.current_length = length;
                self.counters = vec![0; length];
                for pos in (0..length).rev() {
                    let radix = self.charset.len() as u64;
                    self.counters[pos] = (remainder % radix) as usize;
                    remainder /= radix;
                }
                self.emitted = ordinal;
                self.done = false;
                return Ok(());
            }
        }
        // Ordinal is exactly the whole space: exhausted.
        self.current_length = self.max_length;
        self.counters = vec![0; self.max_length];
        self.emitted = ordinal;
        self.done = true;
        Ok(())
    }
}

impl BatchedCandidateSource for CharsetSource {
    fn next_batch(&mut self, batch_size: usize) -> Result<Vec<Vec<u8>>, io::Error> {
        let mut batch = Vec::with_capacity(batch_size);
        for _ in 0..batch_size {
            match self.next()? {
                Some(candidate) => batch.push(candidate),
                None => break,
            }
        }
        Ok(batch)
    }

    fn exact_total(&self) -> Option<u64> {
        self.total_space()
            .map(|space| space.min(self.max_candidates))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_inline_charset_and_length() {
        let spec = CharsetSpec::from_parts("[a-z,A-Z,0-9,@,#]", "8-32").unwrap();
        assert_eq!(spec.charset.len(), 64);
        assert_eq!((spec.min_length, spec.max_length), (8, 32));
    }

    #[test]
    fn parses_compact_configuration_line() {
        let spec = CharsetSpec::parse_config("charset = [a-z,0-9,@,#]; length = 8-12").unwrap();
        assert_eq!((spec.min_length, spec.max_length), (8, 12));
    }

    #[test]
    fn parses_config_with_trailing_semicolon_and_newline() {
        let spec = CharsetSpec::parse_config("charset = [a-z,0-9]; length = 8-12;\n").unwrap();
        assert_eq!((spec.min_length, spec.max_length), (8, 12));
    }

    #[test]
    fn rejects_invalid_ranges_and_lengths() {
        assert!(CharsetSpec::from_parts("[z-a]", "8").is_err());
        assert!(CharsetSpec::from_parts("[a-z]", "32-8").is_err());
        assert!(CharsetSpec::from_parts("[a-z]", "7-64").is_err());
    }

    #[test]
    fn source_streams_lengths_in_order_and_resets() {
        let spec = CharsetSpec {
            charset: vec![b'a'],
            min_length: 8,
            max_length: 9,
        };
        let mut source = CharsetSource::new(spec, 3).unwrap();
        assert_eq!(source.next().unwrap().unwrap(), b"aaaaaaaa".to_vec());
        assert_eq!(source.next().unwrap().unwrap(), b"aaaaaaaaa".to_vec());
        assert!(source.next().unwrap().is_none());
        source.reset().unwrap();
        assert_eq!(source.next().unwrap().unwrap(), b"aaaaaaaa".to_vec());
    }

    #[test]
    fn charset_position_seek_resumes_across_length_bands() {
        // Synthetic space: 2^8 + 2^9 = 768 candidates.
        let spec = || CharsetSpec {
            charset: vec![b'a', b'b'],
            min_length: 8,
            max_length: 9,
        };
        let mut source = CharsetSource::new(spec(), u64::MAX).unwrap();
        assert_eq!(source.exact_total(), Some(768));
        for _ in 0..300 {
            source.next().unwrap().unwrap();
        }
        assert_eq!(source.position(), Some(CandidatePosition::Ordinal(300)));
        let expected: Vec<_> = (0..10).map(|_| source.next().unwrap().unwrap()).collect();
        assert_eq!(expected[0].len(), 9); // crossed into the length-9 band

        let mut resumed = CharsetSource::new(spec(), u64::MAX).unwrap();
        resumed.seek_to(CandidatePosition::Ordinal(300)).unwrap();
        let got: Vec<_> = (0..10).map(|_| resumed.next().unwrap().unwrap()).collect();
        assert_eq!(got, expected);

        resumed.seek_to(CandidatePosition::Ordinal(768)).unwrap();
        assert!(resumed.next().unwrap().is_none());
        assert!(resumed.seek_to(CandidatePosition::Ordinal(769)).is_err());
        assert!(
            resumed
                .seek_to(CandidatePosition::WordlistOffset(0))
                .is_err()
        );
        // Cap below the space bounds the seekable range too.
        let mut capped = CharsetSource::new(spec(), 10).unwrap();
        assert_eq!(capped.exact_total(), Some(10));
        assert!(capped.seek_to(CandidatePosition::Ordinal(11)).is_err());
    }
}
