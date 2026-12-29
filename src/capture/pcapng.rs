//! PCAPNG capture reader.
//!
//! Format reference: https://pcapng.sourceforge.net/
//!
//! This release reads Section Header Blocks, Interface Description Blocks and
//! Enhanced Packet Blocks; every other block type is skipped after its length
//! is validated. The SHB byte-order magic (0x1A2B3C4D) selects the byte order
//! of every following field in the section, block headers included; a later
//! SHB starts a new section (interface IDs restart) and may switch byte order.
//! Retained diagnostics and interfaces are capped so a hostile file cannot
//! grow memory without bound.

use std::io::{Read, Seek};

use super::reader::{ByteOrder, MAX_DIAGNOSTICS, PacketRecord};
use crate::config::Limits;
use crate::domain::Diagnostic;
use crate::error::{Error, Result};

const BLOCK_HEADER_LEN: usize = 8;

const SHB: u32 = 0x0A0D0D0A;
const IDB: u32 = 0x00000001;
const EPB: u32 = 0x00000006;
/// Byte-order magic stored at the start of every Section Header Block body.
const BYTE_ORDER_MAGIC: u32 = 0x1A2B3C4D;
/// Cap on retained interfaces per section (see module docs).
const MAX_INTERFACES: usize = 1024;

/// One interface advertised by a PCAPNG Interface Description Block.
#[derive(Debug)]
pub(crate) struct Interface {
    pub link_type: u32,
}

#[derive(Debug)]
pub(crate) struct PcapngStream<R: Read + Seek> {
    pub(crate) interfaces: Vec<Interface>,
    inner: R,
    order: ByteOrder,
    read_bytes: u64,
    packet_index: u64,
    packet_limit: u32,
    block_limit: u32,
    pub(crate) diagnostics: Vec<Diagnostic>,
}

impl<R: Read + Seek> PcapngStream<R> {
    pub(crate) fn new(mut inner: R, limits: &Limits) -> Result<Self> {
        let packet_limit = if limits.max_packet_size > u32::MAX as u64 {
            u32::MAX
        } else {
            limits.max_packet_size as u32
        };
        let block_limit = if limits.max_block_size > u32::MAX as u64 {
            u32::MAX
        } else {
            limits.max_block_size as u32
        };

        // A PCAPNG file must open with a Section Header Block. Its byte
        // order is unknown until the byte-order magic inside it is read.
        let Some((block_type, _total, body, order)) =
            read_block(&mut inner, block_limit, ByteOrder::LittleEndian)?
        else {
            return Err(Error::MalformedCapture {
                message: "empty PCAPNG file".to_string(),
            });
        };
        if block_type != SHB {
            return Err(Error::MalformedCapture {
                message: "PCAPNG file does not start with a Section Header Block".to_string(),
            });
        }
        parse_shb(&body, order)?;

        let read_bytes = BLOCK_HEADER_LEN as u64 + body.len() as u64;

        Ok(Self {
            interfaces: Vec::new(),
            inner,
            order,
            read_bytes,
            packet_index: 0,
            packet_limit,
            block_limit,
            diagnostics: Vec::new(),
        })
    }

    /// Read the next packet record; `Ok(None)` at a clean end of file.
    pub(crate) fn next_packet(&mut self) -> Result<Option<PacketRecord>> {
        loop {
            let Some((block_type, total, body, block_order)) =
                read_block(&mut self.inner, self.block_limit, self.order)?
            else {
                return Ok(None);
            };
            self.read_bytes += total;

            match block_type {
                SHB => {
                    // A new section: byte order may change and interface
                    // IDs restart, so previous interfaces no longer apply.
                    parse_shb(&body, block_order)?;
                    self.order = block_order;
                    self.interfaces.clear();
                }
                IDB => {
                    if self.interfaces.len() >= MAX_INTERFACES {
                        return Err(Error::LimitExceeded {
                            message: format!(
                                "PCAPNG section declares more than {MAX_INTERFACES} interfaces"
                            ),
                        });
                    }
                    match parse_idb(&body, self.order) {
                        Some(iface) => self.interfaces.push(iface),
                        None => {
                            return Err(Error::MalformedCapture {
                                message: format!(
                                    "Interface Description Block body too small ({} bytes, need 12)",
                                    body.len()
                                ),
                            });
                        }
                    }
                }
                EPB => return self.parse_epb(&body),
                other => {
                    self.push_diagnostic(Diagnostic {
                        offset: None,
                        kind: crate::domain::DiagnosticKind::UnknownBlock { block_type: other },
                        message: format!("skipped block type {other}"),
                    });
                }
            }
        }
    }

    fn push_diagnostic(&mut self, diagnostic: Diagnostic) {
        if self.diagnostics.len() < MAX_DIAGNOSTICS {
            self.diagnostics.push(diagnostic);
        }
    }

    fn parse_epb(&mut self, body: &[u8]) -> Result<Option<PacketRecord>> {
        if body.len() < 24 {
            return Err(Error::MalformedCapture {
                message: format!(
                    "Enhanced Packet Block body too small ({} bytes, need 24)",
                    body.len()
                ),
            });
        }

        let interface_id = read_u32(&body[0..4], self.order);
        let ts_high = read_u32(&body[4..8], self.order);
        let ts_low = read_u32(&body[8..12], self.order);
        let caplen = read_u32(&body[12..16], self.order);
        let orig_len = read_u32(&body[16..20], self.order);

        let link_type = self
            .interfaces
            .get(interface_id as usize)
            .map(|iface| iface.link_type)
            .unwrap_or(0);
        if link_type == 0 {
            self.push_diagnostic(Diagnostic {
                offset: None,
                kind: crate::domain::DiagnosticKind::UnknownInterface { interface_id },
                message: format!(
                    "packet {} references unknown interface {interface_id}",
                    self.packet_index
                ),
            });
        }

        // Fixed prefix, then the captured packet, then options/padding, then
        // the trailing copy of `block_total_length` (4 bytes).
        const PREFIX: usize = 20;
        let payload_end =
            PREFIX
                .checked_add(caplen as usize)
                .ok_or_else(|| Error::MalformedCapture {
                    message: "Enhanced Packet Block packet length overflow".to_string(),
                })?;
        if payload_end
            .checked_add(4)
            .is_none_or(|end| body.len() < end)
        {
            return Err(Error::MalformedCapture {
                message: format!(
                    "Enhanced Packet Block truncates packet payload (have {} bytes, need {})",
                    body.len().saturating_sub(PREFIX),
                    caplen
                ),
            });
        }
        // Enforce the per-packet limit before extracting the payload bytes.
        if caplen > self.packet_limit {
            return Err(Error::LimitExceeded {
                message: format!(
                    "packet of {caplen} bytes exceeds max_packet_size {}",
                    self.packet_limit
                ),
            });
        }
        let payload = body[PREFIX..payload_end].to_vec();

        let timestamp = ((ts_high as u64) << 32) | (ts_low as u64);
        self.packet_index += 1;
        // `orig_len` is retained as metadata; the payload itself is capped
        // by `packet_limit`, so `orig_len` is never used for allocation.
        let _ = orig_len;
        Ok(Some(PacketRecord {
            index: self.packet_index - 1,
            timestamp,
            caplen,
            orig_len,
            payload,
            link_type,
        }))
    }
}

/// One PCAPNG block: type, total length, body, section byte order.
type Block = (u32, u64, Vec<u8>, ByteOrder);

/// Read one block (header plus body), validating `block_total_length`
/// (and the block-size limit) before any allocation.
///
/// Block fields use the current section byte order, except a Section
/// Header Block: its type (0x0A0D0D0A) is byte-order palindromic and the
/// byte-order magic right after the total length reveals the new
/// section's order, which is how the total length itself must be read.
/// Returns the block type, total length, body (including the trailing
/// total-length copy), and the byte order the block was written in.
fn read_block<R: Read + ?Sized>(
    inner: &mut R,
    block_limit: u32,
    section_order: ByteOrder,
) -> Result<Option<Block>> {
    let mut header = [0u8; BLOCK_HEADER_LEN];
    let n = read_partial(inner, &mut header)?;
    match n {
        0 => return Ok(None),
        n if n < BLOCK_HEADER_LEN => {
            return Err(Error::MalformedCapture {
                message: format!("truncated PCAPNG block header ({n} bytes present)"),
            });
        }
        _ => {}
    }

    let is_shb = header[0..4] == SHB.to_le_bytes();
    let mut prefix = Vec::new();
    let order = if is_shb {
        // Peek at the byte-order magic to learn this section's order
        // before interpreting the total length that precedes it.
        let mut magic = [0u8; 4];
        read_full(inner, &mut magic, "PCAPNG byte-order magic")?;
        prefix.extend_from_slice(&magic);
        match magic {
            bytes if bytes == BYTE_ORDER_MAGIC.to_le_bytes() => ByteOrder::LittleEndian,
            bytes if bytes == BYTE_ORDER_MAGIC.to_be_bytes() => ByteOrder::BigEndian,
            other => {
                return Err(Error::HeaderValidation {
                    message: format!(
                        "unknown PCAPNG byte-order magic {:02X}{:02X}{:02X}{:02X}",
                        other[0], other[1], other[2], other[3]
                    ),
                });
            }
        }
    } else {
        section_order
    };

    let block_type = read_u32(&header[0..4], order);
    let total = u64::from(read_u32(&header[4..8], order));

    #[allow(clippy::manual_is_multiple_of)]
    if total < BLOCK_HEADER_LEN as u64 + 4 || total % 4 != 0 {
        return Err(Error::MalformedCapture {
            message: format!(
                "invalid PCAPNG block total_length {total} for block type {block_type}"
            ),
        });
    }
    let total_u32 = total as u32;

    // Enforce the block-size limit before allocating the body buffer.
    if total_u32 > block_limit {
        return Err(Error::LimitExceeded {
            message: format!(
                "PCAPNG block of {total_u32} bytes exceeds max_block_size {block_limit}"
            ),
        });
    }

    let body_len = total_u32 - BLOCK_HEADER_LEN as u32;
    if (body_len as usize) < prefix.len() {
        return Err(Error::MalformedCapture {
            message: "PCAPNG Section Header Block too small for byte-order magic".to_string(),
        });
    }
    let mut body = prefix;
    body.resize(body_len as usize, 0);
    read_full(
        inner,
        &mut body[if is_shb { 4 } else { 0 }..],
        "PCAPNG block body",
    )?;

    // Every block ends with a copy of block_total_length, in section order.
    let expected = read_u32(&body[body.len() - 4..], order);
    if expected != total_u32 {
        return Err(Error::MalformedCapture {
            message: format!(
                "PCAPNG block type {block_type}: trailing total_length {expected} != {total_u32}"
            ),
        });
    }

    Ok(Some((block_type, total, body, order)))
}

/// Parse the Section Header Block body in its section byte order.
fn parse_shb(body: &[u8], order: ByteOrder) -> Result<()> {
    if body.len() < 20 {
        return Err(Error::MalformedCapture {
            message: format!(
                "Section Header Block body too small ({} bytes, need 20)",
                body.len()
            ),
        });
    }
    if read_u32(&body[0..4], order) != BYTE_ORDER_MAGIC {
        return Err(Error::HeaderValidation {
            message: "unknown PCAPNG byte-order magic".to_string(),
        });
    }
    let major = read_u16(&body[4..6], order);
    let minor = read_u16(&body[6..8], order);
    if (major, minor) != (1, 0) {
        return Err(Error::HeaderValidation {
            message: format!("unsupported PCAPNG version {major}.{minor}"),
        });
    }
    // Section length (bytes 8..16) and options (16..) are not interpreted;
    // time resolution is reported as raw ticks.
    Ok(())
}

/// Parse an Interface Description Block body.
fn parse_idb(body: &[u8], order: ByteOrder) -> Option<Interface> {
    if body.len() < 12 {
        return None;
    }
    let link_type = read_u16(&body[0..2], order);
    // bytes 2..4: reserved; bytes 4..8: snaplen (not interpreted here).
    let _ = read_u32(&body[4..8], order);
    Some(Interface { link_type })
}

/// Read up to `buf.len()` bytes from a stream; returns the count (0 = EOF).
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

/// Read exactly `buf.len()` bytes, or report truncation.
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

/// 4-byte value in the stream's byte order; caller guarantees `bytes.len() >= 4`.
fn read_u32(bytes: &[u8], order: ByteOrder) -> u32 {
    match order {
        ByteOrder::LittleEndian => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        ByteOrder::BigEndian => u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
    }
}

/// 2-byte value in the stream's byte order; caller guarantees `bytes.len() >= 2`.
fn read_u16(bytes: &[u8], order: ByteOrder) -> u32 {
    match order {
        ByteOrder::LittleEndian => u16::from_le_bytes([bytes[0], bytes[1]]) as u32,
        ByteOrder::BigEndian => u16::from_be_bytes([bytes[0], bytes[1]]) as u32,
    }
}
