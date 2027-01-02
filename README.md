# StreamCrack

StreamCrack is a Rust TUI project focused on WPA2 Wi-Fi password auditing and recovery.

Its product objective is to help authorized users assess the security of their own wireless networks and recover access credentials in legitimate, controlled contexts. It is not merely a capture-metadata viewer.

## Product direction
- WPA2-focused wireless security auditing and password recovery.
- Offline workflows and local processing.
- A keyboard-driven terminal interface (TUI).
- Efficient operation on resource-constrained computers.
- Clear reporting, predictable resource usage, and safe handling of input files.

## Technology
- Language: Rust
- Target protocol: WPA2
- Interface: TUI

Exact implementation choices and supported workflows are tracked in the technical specification and roadmap.

## Usage

Build from source with Cargo (a Debian package is also published with each
[GitHub Release](https://github.com/sudomarc/stream-crack/releases)):

    cargo build --release
    ./target/release/streamcrack --help

Inspect a capture file (PCAP/PCAPNG) and print a sanitized summary:

    streamcrack capture.pcap

Open the keyboard-driven terminal interface:

    streamcrack --tui capture.pcap

Export a sanitized JSON report:

    streamcrack --output report.json capture.pcap

Run an offline password audit against a capture you are authorized to assess,
using exactly one candidate source:

    # Dictionary
    streamcrack --crack --wordlist words.txt capture.pcap

    # Capture with no beacon/probe response (or Ethernet encapsulation):
    # supply the network name explicitly
    streamcrack --crack --wordlist words.txt --ssid MyNetwork capture.cap

    # Character set and length range
    streamcrack --crack --charset '[a-z,0-9]' --length 8-12 capture.pcap

    # Mask configuration file (see --help-mask)
    streamcrack --crack --mask-file password.mask capture.pcap

Search is capped at 10,000,000 tested candidates, progress is reported while
running, and Ctrl+C or SIGTERM stops gracefully between candidate
verifications (a second Ctrl+C exits immediately with status 130).

Long jobs can be resumed. `--checkpoint <FILE>` (explicit path, no default)
saves non-secret job state — counters, source offset/ordinal, and SHA-256
identity hashes of the capture, candidate source, SSID override, and
handshake set; never candidates, passwords, keys, SSIDs, or MACs — every
50,000 candidates or 30 seconds, on graceful abort, and at handshake
transitions:

    streamcrack --crack --wordlist words.txt --checkpoint job.json capture.pcap
    # after Ctrl+C, re-run with the same capture/source options:
    streamcrack --crack --wordlist words.txt --checkpoint job.json --resume capture.pcap

Resume re-validates the job identity and continues at the next untested
candidate without skipping or retesting completed work; the tested total
stays charged against the 10,000,000 cap across resumes. An existing
checkpoint without `--resume` or `--fresh` is an error (never a silent
resume or overwrite); `--fresh` discards it explicitly. A corrupt
checkpoint is quarantined aside and named, never silently restarted over.
Found and exhausted jobs delete the checkpoint; a reached candidate limit
keeps it. Candidates are
verified in parallel batches: when a match is found no new batch starts,
but verifications already in flight finish, so the reported tested count
can exceed the password's position in the candidate source. Exit status
is 0 only when the password is found (or an inspection/TUI run succeeds);
NOT FOUND, INCOMPLETE, NO USABLE HANDSHAKE, ABORTED, and errors exit 1. Run
`streamcrack --help` for all options and `streamcrack --help-mask` for the mask
syntax guide. Only audit networks and captures you own or are authorized to
assess; verification is local.

At first startup the tool asks once whether to save an access key for
optional plain-language help (for example, explaining why a capture has
no usable handshake, preparing a wordlist job by ordering and
extending its candidates, phrasing the capture diagnostics described
below, or explaining an exhausted search). With a key, only limited statistics —
diagnostic codes, aggregate counts, pattern shapes, and the network
name when `--ssid` is given; never the capture, never a found password,
never your files or wordlist contents — are sent to NVIDIA. Candidate
preparation is skipped with `--checkpoint`, so resumable jobs keep
their exact source identity. Without a key, or in a build made
with `--no-default-features`, nothing leaves the machine and everything
works exactly as before. `--replace-saved-key` and `--remove-saved-key`
manage the saved key; it is stored in the OS keyring where available,
otherwise in a 0600 file in the user config directory.

Inspection also prints local capture diagnostics, computed on-device:
announced networks ranked weakest-first by advertised security,
anomalies such as PMKID presence, WPS, or TKIP, and observed
connections with local labels (never MAC addresses) and relative
times. This part needs no key and sends nothing.

Supported 4-way handshakes, by EAPOL-Key descriptor version: version 1
(WPA/TKIP, HMAC-MD5 MIC, descriptor type 254 or 2), version 2 (WPA2/CCMP,
HMAC-SHA1 MIC), and version 3 (PSK-SHA256, AES-128-CMAC MIC with KDF-SHA256
PTK derivation). Other descriptor versions (for example version 0,
AKM-defined SHA384 suites) and fast-transition (802.11r) PTK derivation are
not supported; when a capture contains only unsupported handshakes, the tool
names the unsupported descriptor (or the 802.11r AKM) instead of reporting
NOT FOUND. Captures may be PCAP or PCAPNG (either byte order) with
Ethernet (link type 1), raw 802.11 (105), or radiotap (127) frames; see
docs/FORMATS.md.

## Development checks
    cargo fmt --all -- --check
    cargo clippy --all-targets --all-features -- -D warnings
    cargo test --all-targets
    cargo build --release

## Documentation
- Changelog: [CHANGELOG.md](CHANGELOG.md) and the [website version history](https://sudomarc.github.io/stream-crack/changelog.html)
- Technical specification: docs/SPECIFICATION.md
- Architecture: docs/ARCHITECTURE.md
- Roadmap: docs/ROADMAP.md
- Mask syntax: docs/MASK_SYNTAX.md
- Supported formats: docs/FORMATS.md
- Threat model: docs/THREAT_MODEL.md
- Resumable jobs design (#49): docs/design/resumable_jobs.md
- Backend assist design (#74): docs/design/ai_assist.md
- Testing strategy: docs/TESTING.md
- Contributing: CONTRIBUTING.md
- Security: SECURITY.md
- Agent instructions: AGENTS.md

## License
MIT License — see [LICENSE](LICENSE) for details.
