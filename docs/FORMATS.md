# Capture Formats

## PCAP
Little- and big-endian, microsecond and nanosecond magics, version 2.x.
Magic, snap length, packet-header lengths, and truncation are validated;
every length is checked against the configured limits before allocation.

## PCAPNG
Section Header, Interface Description, and Enhanced Packet Blocks are
read; other block types are skipped after their length is validated.
Both section byte orders are supported (SHB byte-order magic
0x1A2B3C4D), including a later section that switches byte order —
interface IDs restart at each section. Interface references, captured
length, and original length are validated. Simple Packet Blocks are
not read (they carry no interface or timestamp); such packets are
skipped with a diagnostic. At most 1024 interfaces per section and
128 retained parser diagnostics are kept, so a hostile file cannot
grow memory without bound.

## Link types
Handshake extraction decodes Ethernet (1), raw IEEE 802.11 (105), and
radiotap (127). Unknown link types are retained as opaque metadata
records and are never misinterpreted as 802.11. The SSID is learned
from beacons and probe responses (105/127); Ethernet captures need
`--ssid`.

## Handshakes
EAPOL-Key descriptor types 2 (RSN) and 254 (WPA) with key descriptor
versions 1 (HMAC-MD5/TKIP), 2 (HMAC-SHA1/CCMP), and 3
(AES-128-CMAC, KDF-SHA256 PTK) are verifiable. Other versions (for
example version 0, AKM-defined SHA384 suites) and fast-transition
(802.11r) AKMs are named as unsupported instead of reporting NOT FOUND.

## Resource limits
Check limits before allocation. Bound file size, block size, packet
size, record count, and retained metadata (`--max-file-size`,
`--max-memory`). Prefer streaming over loading entire captures.

## Fixtures
Commit only synthetic or explicitly redistributable files. Never commit private user captures.
