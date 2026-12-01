//! Generic capture reader that sniffs the file magic and dispatches to the
//! PCAP or PCAPNG parser below. File and record limits are enforced here so
//! inspection and analysis use identical boundaries.

use std::io::{Read, Seek, SeekFrom};

use crate::config::Limits;
use crate::error::{Error, Result};

use super::pcap::PcapStream;
use super::pcapng::PcapngStream;

#[cfg(feature = "fuzz")]
use arbitrary::Arbitrary;

/// Byte order of a capture file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteOrder {
    LittleEndian,
    BigEndian,
}

/// Format of the capture being read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureFormat {
    Pcap,
    Pcapng,
}

/// One packet record as read from a capture file.
#[derive(Debug)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct PacketRecord {
    /// Zero-based index of this record in the file.
    pub index: u64,
    /// Timestamp in microseconds (PCAP) or raw ticks (PCAPNG).
    pub timestamp: u64,
    /// Number of captured bytes stored in payload.
    pub caplen: u32,
    /// Original length of the frame on the wire.
    pub orig_len: u32,
    /// Captured payload bytes.
    pub payload: Vec<u8>,
    /// Link type this record was captured with.
    pub link_type: u32,
}

/// Streaming reader over the records of one capture file.
#[derive(Debug)]
pub struct CaptureReader<R: Read + Seek> {
    stream: Stream<R>,
    records_read: u64,
    max_record_count: u64,
}

#[derive(Debug)]
enum Stream<R: Read + Seek> {
    Pcap(PcapStream<R>),
    Pcapng(PcapngStream<R>),
}

impl<R: Read + Seek> CaptureReader<R> {
    /// Open a capture stream, checking the complete file size before parsing.
    pub fn new(mut inner: R, limits: &Limits) -> Result<Self> {
        let mut magic = [0u8; 4];
        inner.read_exact(&mut magic).map_err(Error::Io)?;

        let file_size = inner.seek(SeekFrom::End(0)).map_err(Error::Io)?;
        if file_size > limits.max_file_size {
            return Err(Error::LimitExceeded {
                message: format!(
                    "capture is {file_size} bytes, exceeds max_file_size {}",
                    limits.max_file_size
                ),
            });
        }
        inner.seek(SeekFrom::Start(0)).map_err(Error::Io)?;

        let stream = match u32::from_le_bytes(magic) {
            0xA1B2C3D4 | 0xD4C3B2A1 | 0xA1B23C4D | 0x4D3CB2A1 => {
                Stream::Pcap(PcapStream::new(inner, limits)?)
            }
            0x0A0D0D0A => Stream::Pcapng(PcapngStream::new(inner, limits)?),
            other => {
                return Err(Error::HeaderValidation {
                    message: format!("unknown capture magic {other:08X}"),
                });
            }
        };

        Ok(Self {
            stream,
            records_read: 0,
            max_record_count: limits.max_record_count,
        })
    }

    /// Format of the capture (Pcap or Pcapng).
    pub fn format(&self) -> CaptureFormat {
        match self.stream {
            Stream::Pcap(_) => CaptureFormat::Pcap,
            Stream::Pcapng(_) => CaptureFormat::Pcapng,
        }
    }

    /// Link types announced by the capture.
    pub fn link_types(&self) -> Vec<u32> {
        match &self.stream {
            Stream::Pcap(stream) => vec![stream.header.network],
            Stream::Pcapng(stream) => {
                stream.interfaces.iter().map(|interface| interface.link_type).collect()
            }
        }
    }

    /// Read the next packet record. The record-count limit is checked with a
    /// non-allocating lookahead, so the record beyond the configured limit is
    /// never materialized.
    pub fn next_packet(&mut self) -> Result<Option<PacketRecord>> {
        if self.records_read >= self.max_record_count {
            let has_more = match &mut self.stream {
                Stream::Pcap(stream) => stream.has_next_packet()?,
                Stream::Pcapng(stream) => stream.has_next_packet()?,
            };
            if has_more {
                return Err(Error::LimitExceeded {
                    message: format!(
                        "capture contains more than max_record_count {}",
                        self.max_record_count
                    ),
                });
            }
            return Ok(None);
        }

        let record = match &mut self.stream {
            Stream::Pcap(stream) => stream.next_packet()?,
            Stream::Pcapng(stream) => stream.next_packet()?,
        };
        if record.is_some() {
            self.records_read = self.records_read.saturating_add(1);
        }
        Ok(record)
    }

    /// Move parsing diagnostics out without duplicating their message buffers.
    pub(crate) fn take_diagnostics(&mut self) -> Vec<crate::domain::Diagnostic> {
        match &mut self.stream {
            Stream::Pcap(stream) => std::mem::take(&mut stream.diagnostics),
            Stream::Pcapng(stream) => std::mem::take(&mut stream.diagnostics),
        }
    }

    /// Warnings emitted while parsing; only bounded metadata is retained.
    pub fn diagnostics(&self) -> &[crate::domain::Diagnostic] {
        match &self.stream {
            Stream::Pcap(stream) => &stream.diagnostics,
            Stream::Pcapng(stream) => &stream.diagnostics,
        }
    }
}

impl<R: Read + Seek> Iterator for CaptureReader<R> {
    type Item = Result<PacketRecord>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_packet().transpose()
    }
}

/// Read exactly count bytes, refusing to allocate before validating both the
/// configured packet limit and the allocator reservation.
pub(crate) fn read_bounded<R: Read + ?Sized>(
    inner: &mut R,
    count: u32,
    max_packet_size: u64,
) -> Result<Vec<u8>> {
    if u64::from(count) > max_packet_size {
        return Err(Error::LimitExceeded {
            message: format!("packet of {count} bytes exceeds max_packet_size {max_packet_size}"),
        });
    }

    let mut payload = Vec::new();
    payload
        .try_reserve_exact(count as usize)
        .map_err(|err| Error::LimitExceeded {
            message: format!("unable to reserve {count} bytes for packet payload: {err}"),
        })?;
    payload.resize(count as usize, 0);
    inner
        .read_exact(&mut payload)
        .map_err(|err| Error::MalformedCapture {
            message: format!("truncated packet payload: {err}"),
        })?;
    Ok(payload)
}
