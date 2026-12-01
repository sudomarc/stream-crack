//! PCAPNG capture reader.
//!
//! The parser supports Section Header, Interface Description, and Enhanced
//! Packet blocks. Other block types are validated and skipped incrementally.
//! Block fields use the byte order selected by the current Section Header
//! Block; a later Section Header Block may switch that byte order.

use std::io::{Read, Seek, SeekFrom};

use super::reader::{ByteOrder, PacketRecord};
use crate::config::Limits;
use crate::domain::{Diagnostic, DiagnosticKind};
use crate::error::{Error, Result};

const BLOCK_HEADER_LEN: usize = 8;
const MIN_BLOCK_LEN: u32 = 12;
const SHB_LEN: u32 = 28;
const SHB_BYTES: [u8; 4] = [0x0A, 0x0D, 0x0D, 0x0A];

const IDB: u32 = 0x0000_0001;
const EPB: u32 = 0x0000_0006;

/// One interface advertised by a PCAPNG Interface Description Block.
#[derive(Debug, Clone)]
pub(crate) struct Interface {
    pub link_type: u32,
    snap_len: u32,
}

#[derive(Debug)]
pub(crate) struct PcapngStream<R: Read + Seek> {
    pub(crate) interfaces: Vec<Interface>,
    inner: R,
    order: ByteOrder,
    /// Remaining bytes in the current section, or None for an unknown length.
    section_remaining: Option<u64>,
    packet_index: u64,
    packet_limit: u32,
    block_limit: u32,
    interface_limit: usize,
    diagnostic_limit: usize,
    pub(crate) diagnostics: Vec<Diagnostic>,
}

impl<R: Read + Seek> PcapngStream<R> {
    pub(crate) fn new(mut inner: R, limits: &Limits) -> Result<Self> {
        let packet_limit = limits
            .max_packet_size
            .min(limits.max_memory as u64)
            .min(u32::MAX as u64) as u32;
        let block_limit = limits.max_block_size.min(u32::MAX as u64) as u32;
        // has_next_packet temporarily snapshots the interface table, so reserve
        // at most half of the configured memory for that table.
        let interface_limit = (limits.max_memory
            / (16 * std::mem::size_of::<Interface>().max(1)))
            .min(512);
        let diagnostic_limit = (limits.max_memory / 2_048).min(4_096);

        let mut header = [0u8; BLOCK_HEADER_LEN];
        let read = read_partial(&mut inner, &mut header)?;
        if read == 0 {
            return Err(Error::MalformedCapture {
                message: "empty PCAPNG file".to_string(),
            });
        }
        if read != BLOCK_HEADER_LEN {
            return Err(Error::MalformedCapture {
                message: format!("truncated PCAPNG Section Header Block header ({read} bytes)"),
            });
        }
        if header[..4] != SHB_BYTES {
            return Err(Error::MalformedCapture {
                message: "PCAPNG file does not start with a Section Header Block".to_string(),
            });
        }

        let (order, section_remaining) =
            read_section_header(&mut inner, &header, block_limit)?;

        Ok(Self {
            interfaces: Vec::new(),
            inner,
            order,
            section_remaining,
            packet_index: 0,
            packet_limit,
            block_limit,
            interface_limit,
            diagnostic_limit,
            diagnostics: Vec::new(),
        })
    }

    /// Read the next packet record; Ok(None) at a clean end of file.
    pub(crate) fn next_packet(&mut self) -> Result<Option<PacketRecord>> {
        self.next_packet_impl(true)
    }

    /// Check for another packet without allocating or retaining its payload.
    /// Parser state and the underlying cursor are restored before returning.
    pub(crate) fn has_next_packet(&mut self) -> Result<bool> {
        let position = self.inner.stream_position().map_err(Error::Io)?;
        let saved_order = self.order;
        let saved_section_remaining = self.section_remaining;
        let mut saved_interfaces = Vec::new();
        saved_interfaces
            .try_reserve_exact(self.interfaces.len())
            .map_err(|err| Error::LimitExceeded {
                message: format!("unable to snapshot PCAPNG interfaces: {err}"),
            })?;
        saved_interfaces.extend_from_slice(&self.interfaces);
        let saved_packet_index = self.packet_index;
        let saved_diagnostic_len = self.diagnostics.len();

        let result = self.next_packet_impl(false).map(|record| record.is_some());
        let restore_result = self.inner.seek(SeekFrom::Start(position)).map_err(Error::Io);

        self.order = saved_order;
        self.section_remaining = saved_section_remaining;
        self.interfaces = saved_interfaces;
        self.packet_index = saved_packet_index;
        self.diagnostics.truncate(saved_diagnostic_len);

        restore_result?;
        result
    }

    fn next_packet_impl(&mut self, retain_payload: bool) -> Result<Option<PacketRecord>> {
        loop {
            let mut header = [0u8; BLOCK_HEADER_LEN];
            let read = read_partial(&mut self.inner, &mut header)?;
            if read == 0 {
                if self.section_remaining.is_some_and(|remaining| remaining != 0) {
                    return Err(Error::MalformedCapture {
                        message: "PCAPNG file ends before the declared section length".to_string(),
                    });
                }
                return Ok(None);
            }
            if read != BLOCK_HEADER_LEN {
                return Err(Error::MalformedCapture {
                    message: format!("truncated PCAPNG block header ({read} bytes present)"),
                });
            }

            if header[..4] == SHB_BYTES {
                if self.section_remaining.is_some_and(|remaining| remaining != 0) {
                    return Err(Error::MalformedCapture {
                        message: "new PCAPNG section starts before the previous section ends"
                            .to_string(),
                    });
                }

                let (order, section_remaining) =
                    read_section_header(&mut self.inner, &header, self.block_limit)?;
                self.order = order;
                self.section_remaining = section_remaining;
                self.interfaces.clear();
                continue;
            }

            let block_type = read_u32(&header[0..4], self.order);
            let total = read_u32(&header[4..8], self.order);
            validate_block_total(block_type, total, self.block_limit)?;

            if let Some(remaining) = self.section_remaining {
                if u64::from(total) > remaining {
                    return Err(Error::MalformedCapture {
                        message: format!(
                            "PCAPNG block type {block_type} exceeds the remaining section length"
                        ),
                    });
                }
                self.section_remaining = Some(remaining - u64::from(total));
            }

            let body_len = total - MIN_BLOCK_LEN;
            match block_type {
                IDB => {
                    if body_len < 8 {
                        return Err(Error::MalformedCapture {
                            message: "Interface Description Block body is shorter than 8 bytes"
                                .to_string(),
                        });
                    }

                    let mut fixed = [0u8; 8];
                    read_full(&mut self.inner, &mut fixed, "Interface Description Block")?;
                    let link_type = u32::from(read_u16(&fixed[0..2], self.order));
                    let reserved = read_u16(&fixed[2..4], self.order);
                    let snap_len = read_u32(&fixed[4..8], self.order);
                    if reserved != 0 {
                        return Err(Error::MalformedCapture {
                            message: "Interface Description Block reserved field is non-zero"
                                .to_string(),
                        });
                    }

                    skip_exact(&mut self.inner, u64::from(body_len - 8), "IDB options")?;
                    read_trailer(&mut self.inner, total, block_type, self.order)?;

                    if self.interfaces.len() >= self.interface_limit {
                        return Err(Error::LimitExceeded {
                            message: format!(
                                "PCAPNG interface count exceeds memory-derived limit {}",
                                self.interface_limit
                            ),
                        });
                    }
                    self.interfaces.try_reserve(1).map_err(|err| Error::LimitExceeded {
                        message: format!("unable to retain PCAPNG interface: {err}"),
                    })?;
                    self.interfaces.push(Interface {
                        link_type,
                        snap_len,
                    });
                }
                EPB => {
                    if body_len < 20 {
                        return Err(Error::MalformedCapture {
                            message: "Enhanced Packet Block body is shorter than 20 bytes"
                                .to_string(),
                        });
                    }

                    let mut fixed = [0u8; 20];
                    read_full(&mut self.inner, &mut fixed, "Enhanced Packet Block header")?;
                    let interface_id = read_u32(&fixed[0..4], self.order);
                    let ts_high = read_u32(&fixed[4..8], self.order);
                    let ts_low = read_u32(&fixed[8..12], self.order);
                    let caplen = read_u32(&fixed[12..16], self.order);
                    let orig_len = read_u32(&fixed[16..20], self.order);

                    let (link_type, snap_len) = self
                        .interfaces
                        .get(interface_id as usize)
                        .map(|interface| (interface.link_type, interface.snap_len))
                        .ok_or_else(|| Error::MalformedCapture {
                            message: format!(
                                "Enhanced Packet Block references unknown interface {interface_id}"
                            ),
                        })?;

                    if caplen > self.packet_limit {
                        return Err(Error::LimitExceeded {
                            message: format!(
                                "packet of {caplen} bytes exceeds effective max_packet_size {}",
                                self.packet_limit
                            ),
                        });
                    }
                    if snap_len != 0 && caplen > snap_len {
                        return Err(Error::MalformedCapture {
                            message: format!(
                                "packet captured length {caplen} exceeds interface snaplen {snap_len}"
                            ),
                        });
                    }

                    let padded_caplen = caplen.checked_add(3).ok_or_else(|| {
                        Error::MalformedCapture {
                            message: "Enhanced Packet Block captured length overflow".to_string(),
                        }
                    })? & !3;
                    let fixed_and_packet = 20u32.checked_add(padded_caplen).ok_or_else(|| {
                        Error::MalformedCapture {
                            message: "Enhanced Packet Block length overflow".to_string(),
                        }
                    })?;
                    if fixed_and_packet > body_len {
                        return Err(Error::MalformedCapture {
                            message: format!(
                                "Enhanced Packet Block body is too short for its {caplen}-byte packet"
                            ),
                        });
                    }

                    let payload = if retain_payload {
                        let mut payload = Vec::new();
                        payload.try_reserve_exact(caplen as usize).map_err(|err| {
                            Error::LimitExceeded {
                                message: format!(
                                    "unable to reserve {caplen} bytes for packet payload: {err}"
                                ),
                            }
                        })?;
                        payload.resize(caplen as usize, 0);
                        read_full(&mut self.inner, &mut payload, "Enhanced Packet Block payload")?;
                        payload
                    } else {
                        skip_exact(
                            &mut self.inner,
                            u64::from(caplen),
                            "Enhanced Packet Block payload",
                        )?;
                        Vec::new()
                    };

                    let padding = u64::from(padded_caplen - caplen);
                    skip_exact(&mut self.inner, padding, "Enhanced Packet Block packet padding")?;
                    let options_len = u64::from(body_len - fixed_and_packet);
                    skip_exact(&mut self.inner, options_len, "Enhanced Packet Block options")?;
                    read_trailer(&mut self.inner, total, block_type, self.order)?;

                    if caplen > orig_len && self.diagnostics.len() < self.diagnostic_limit {
                        self.diagnostics.push(Diagnostic {
                            offset: None,
                            kind: DiagnosticKind::InconsistentLengths,
                            message: format!(
                                "packet {}: captured length {caplen} exceeds original length {orig_len}",
                                self.packet_index
                            ),
                        });
                    }

                    let timestamp = (u64::from(ts_high) << 32) | u64::from(ts_low);
                    let record = PacketRecord {
                        index: self.packet_index,
                        timestamp,
                        caplen,
                        orig_len,
                        payload,
                        link_type,
                    };
                    self.packet_index = self.packet_index.saturating_add(1);
                    return Ok(Some(record));
                }
                other => {
                    skip_exact(
                        &mut self.inner,
                        u64::from(body_len),
                        "unknown PCAPNG block body",
                    )?;
                    read_trailer(&mut self.inner, total, other, self.order)?;
                    if self.diagnostics.len() < self.diagnostic_limit {
                        self.diagnostics.push(Diagnostic {
                            offset: None,
                            kind: DiagnosticKind::UnknownBlock { block_type: other },
                            message: format!("skipped block type {other}"),
                        });
                    }
                }
            }
        }
    }
}

/// Read and validate the Section Header Block following its 8-byte block header.
fn read_section_header<R: Read + ?Sized>(
    inner: &mut R,
    header: &[u8; BLOCK_HEADER_LEN],
    block_limit: u32,
) -> Result<(ByteOrder, Option<u64>)> {
    let mut magic = [0u8; 4];
    read_full(inner, &mut magic, "PCAPNG byte-order magic")?;
    let order = match magic {
        [0x4D, 0x3C, 0x2B, 0x1A] => ByteOrder::LittleEndian,
        [0x1A, 0x2B, 0x3C, 0x4D] => ByteOrder::BigEndian,
        _ => {
            return Err(Error::HeaderValidation {
                message: format!(
                    "invalid PCAPNG byte-order magic {:02X}{:02X}{:02X}{:02X}",
                    magic[0], magic[1], magic[2], magic[3]
                ),
            });
        }
    };

    // The BOM determines the byte order of the SHB total-length field.
    let total = read_u32(&header[4..8], order);
    validate_block_total(0x0A0D_0D0A, total, block_limit)?;
    if total < SHB_LEN {
        return Err(Error::MalformedCapture {
            message: format!("Section Header Block length {total} is smaller than {SHB_LEN}"),
        });
    }

    let mut version = [0u8; 4];
    read_full(inner, &mut version, "PCAPNG section version")?;
    let major = read_u16(&version[0..2], order);
    let minor = read_u16(&version[2..4], order);
    if (major, minor) != (1, 0) {
        return Err(Error::HeaderValidation {
            message: format!("unsupported PCAPNG version {major}.{minor}"),
        });
    }

    let mut section_len_bytes = [0u8; 8];
    read_full(inner, &mut section_len_bytes, "PCAPNG section length")?;
    let section_len = match order {
        ByteOrder::LittleEndian => i64::from_le_bytes(section_len_bytes),
        ByteOrder::BigEndian => i64::from_be_bytes(section_len_bytes),
    };
    let section_remaining = match section_len {
        -1 => None,
        value if value >= 0 => Some(value as u64),
        value => {
            return Err(Error::MalformedCapture {
                message: format!("invalid negative PCAPNG section length {value}"),
            });
        }
    };

    skip_exact(
        inner,
        u64::from(total - SHB_LEN),
        "Section Header Block options",
    )?;
    read_trailer(inner, total, 0x0A0D_0D0A, order)?;
    Ok((order, section_remaining))
}

fn validate_block_total(block_type: u32, total: u32, block_limit: u32) -> Result<()> {
    if total < MIN_BLOCK_LEN || total % 4 != 0 {
        return Err(Error::MalformedCapture {
            message: format!(
                "invalid PCAPNG block total_length {total} for block type {block_type}"
            ),
        });
    }
    if total > block_limit {
        return Err(Error::LimitExceeded {
            message: format!(
                "PCAPNG block of {total} bytes exceeds max_block_size {block_limit}"
            ),
        });
    }
    Ok(())
}

fn read_trailer<R: Read + ?Sized>(
    inner: &mut R,
    total: u32,
    block_type: u32,
    order: ByteOrder,
) -> Result<()> {
    let mut bytes = [0u8; 4];
    read_full(inner, &mut bytes, "PCAPNG block trailer")?;
    let actual = read_u32(&bytes, order);
    if actual != total {
        return Err(Error::MalformedCapture {
            message: format!(
                "PCAPNG block type {block_type}: trailing total_length {actual} != {total}"
            ),
        });
    }
    Ok(())
}

/// Read up to buf.len() bytes from a stream; returns the count (0 = EOF).
fn read_partial<R: Read + ?Sized>(inner: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match inner.read(&mut buf[n..]) {
            Ok(0) => return Ok(n),
            Ok(k) => n += k,
            Err(ref err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(Error::MalformedCapture {
                    message: format!("unable to read capture data: {err}"),
                });
            }
        }
    }
    Ok(n)
}

/// Read exactly buf.len() bytes, or report truncation.
fn read_full<R: Read + ?Sized>(inner: &mut R, buf: &mut [u8], what: &str) -> Result<()> {
    let mut n = 0;
    while n < buf.len() {
        match inner.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(ref err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(Error::MalformedCapture {
                    message: format!("unable to read {what}: {err}"),
                });
            }
        }
    }
    if n == buf.len() {
        Ok(())
    } else {
        Err(Error::MalformedCapture {
            message: format!("truncated {what} ({n} of {} bytes present)", buf.len()),
        })
    }
}

/// Skip a validated body without allocating it, while still detecting truncation.
fn skip_exact<R: Read + ?Sized>(inner: &mut R, mut count: u64, what: &str) -> Result<()> {
    let mut buffer = [0u8; 1024];
    while count > 0 {
        let chunk = usize::try_from(count.min(buffer.len() as u64)).unwrap_or(buffer.len());
        read_full(inner, &mut buffer[..chunk], what)?;
        count -= chunk as u64;
    }
    Ok(())
}

fn read_u32(bytes: &[u8], order: ByteOrder) -> u32 {
    match order {
        ByteOrder::LittleEndian => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        ByteOrder::BigEndian => u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
    }
}

fn read_u16(bytes: &[u8], order: ByteOrder) -> u16 {
    match order {
        ByteOrder::LittleEndian => u16::from_le_bytes([bytes[0], bytes[1]]),
        ByteOrder::BigEndian => u16::from_be_bytes([bytes[0], bytes[1]]),
    }
}
