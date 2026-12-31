//! Command-line interface. Arguments are parsed by hand to keep the
//! dependency surface minimal.

use std::env;
use std::path::PathBuf;

use crate::config::{Config, Limits};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "StreamCrack — Offline WPA2 auditing

USAGE:
    streamcrack [OPTIONS] <FILE>

OPTIONS:
    -c, --crack              Enable offline password verification
    -w, --wordlist <FILE>    Read candidates from a wordlist
    -m, --mask <MASK>        Use the legacy mask syntax
        --charset <SET>      Define allowed characters
        --length <RANGE>     Define password length (N or MIN-MAX)
        --mask-file <FILE>   Read charset and length from a config file
        --ssid <NAME>        Network SSID, if the capture has no beacon/probe response
        --checkpoint <FILE>  Save resumable job state to FILE (explicit path, no default)
        --resume             Resume from the --checkpoint file (required to exist)
        --fresh              Discard any existing --checkpoint file and start over
        --replace-saved-key  Replace the saved access key (asked once at first startup)
        --remove-saved-key   Remove the saved access key and continue without
    -o, --output <FILE>      Export a sanitized JSON report
        --max-file-size <N>  Maximum capture size in bytes
        --max-memory <N>     Maximum memory budget in bytes
    -t, --tui                Launch the terminal interface
    -h, --help               Show this help
        --help-mask          Show the short mask syntax guide
    -V, --version            Show version

MASK EXAMPLES:
    --charset '[a-z,0-9]' --length 8-12
    --charset '[a-z,A-Z,0-9,@,#]' --length 8-32
    charset = [a-z,A-Z,0-9,@,#]; length = 8-32

CHARACTERS: a-z lowercase, A-Z uppercase, 0-9 digits; list symbols explicitly.
LENGTH: 8 means exactly 8 characters; 8-32 means any length in that range.
LEGACY TOKENS: ?l lowercase, ?u uppercase, ?d digits, ?s symbols, ?a all, ?? literal ?.\nMask length is 8-63 positions.

EXAMPLE:
    streamcrack -c --charset '[a-z,0-9]' --length 8-12 capture.pcap

Captures: PCAP/PCAPNG (either byte order), Ethernet/raw 802.11/radiotap frames. Descriptor versions 1 (TKIP), 2 (CCMP) and 3 (AES-CMAC) are verifiable; other versions and 802.11r are named as unsupported. Exit status 0 means found (or inspection ok); NOT FOUND/INCOMPLETE/NO USABLE HANDSHAKE/ABORTED/errors exit 1. Verification is parallel: in-flight candidates finish after a match, so the tested count can exceed the password position. Search is capped at 10,000,000 tested candidates. The final status distinguishes a match, exhausted candidates, a reached limit, and a missing handshake. Large spaces may remain incomplete. Progress refreshes every second with the tested count, speed, and elapsed time. Ctrl+C or SIGTERM stops gracefully, saves the checkpoint if --checkpoint was given, and reports ABORTED; a second Ctrl+C exits immediately (130) keeping the previous checkpoint. With --checkpoint, job state (non-secret counters, offsets and SHA-256 identity hashes only) is saved every 50,000 candidates or 30 s, on abort, and at handshake transitions; re-run with the same capture/source options plus --checkpoint <FILE> --resume to continue without retesting completed candidates. An existing checkpoint without --resume or --fresh is an error; --fresh discards it. Found and exhausted jobs delete the checkpoint; a reached candidate limit keeps it. \"NO RECENT PROGRESS\" means no candidate has completed in five seconds; it does not prove a deadlock. Verification is local. Optional plain-language help, if you saved a key at first startup, sends only limited statistics to NVIDIA; without a key nothing leaves the machine and everything works as before.
";

const MASK_HELP: &str = "MASK SYNTAX

Inline:
    streamcrack -c --charset '[a-z,A-Z,0-9,@,#]' --length 8-32 capture.pcap

Config file (one line):
    charset = [a-z,A-Z,0-9,@,#]; length = 8-32

Use comma-separated ASCII characters or ascending ranges inside brackets.
Use N for an exact length or MIN-MAX for an inclusive range.
Supported password lengths are 8-63 characters. Duplicate characters are ignored.

Legacy --mask tokens remain supported: ?l, ?u, ?d, ?s, ?a and ?? (literal ?).\nA mask is 8-63 positions; each token is one position.
";

/// Command-line arguments parsed from `std::env::args`.
#[derive(Clone, Debug)]
pub struct Cli {
    pub input: PathBuf,
    pub output: Option<PathBuf>,
    pub max_file_size: Option<u64>,
    pub max_memory: Option<usize>,
    pub tui: bool,
    pub crack: bool,
    pub wordlist: Option<PathBuf>,
    pub mask: Option<String>,
    pub charset: Option<String>,
    pub length: Option<String>,
    pub mask_file: Option<PathBuf>,
    pub ssid: Option<String>,
    pub checkpoint: Option<PathBuf>,
    pub resume: bool,
    pub fresh: bool,
    pub replace_saved_key: bool,
    pub remove_saved_key: bool,
}

impl Cli {
    pub fn parse() -> Result<Self, String> {
        Self::parse_from(env::args().skip(1))
    }

    pub fn parse_from(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut args = args.into_iter().peekable();
        let mut input: Option<PathBuf> = None;
        let mut output: Option<PathBuf> = None;
        let mut max_file_size: Option<u64> = None;
        let mut max_memory: Option<usize> = None;
        let mut tui = false;
        let mut crack = false;
        let mut wordlist: Option<PathBuf> = None;
        let mut mask: Option<String> = None;
        let mut charset: Option<String> = None;
        let mut length: Option<String> = None;
        let mut mask_file: Option<PathBuf> = None;
        let mut ssid: Option<String> = None;
        let mut checkpoint: Option<PathBuf> = None;
        let mut resume = false;
        let mut fresh = false;
        let mut replace_saved_key = false;
        let mut remove_saved_key = false;

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-o" | "--output" => {
                    output = Some(PathBuf::from(take_value(&mut args, "--output")?))
                }
                s if s.starts_with("--output=") => output = Some(PathBuf::from(&s[9..])),
                "--max-file-size" => {
                    max_file_size = Some(parse_size(&take_value(&mut args, "--max-file-size")?)?)
                }
                s if s.starts_with("--max-file-size=") => {
                    max_file_size = Some(parse_size(&s[16..])?)
                }
                "--max-memory" => {
                    max_memory = Some(parse_size(&take_value(&mut args, "--max-memory")?)? as usize)
                }
                s if s.starts_with("--max-memory=") => {
                    max_memory = Some(parse_size(&s[13..])? as usize)
                }
                "-h" | "--help" => {
                    print!("{USAGE}");
                    std::process::exit(0);
                }
                "--help-mask" => {
                    print!("{MASK_HELP}");
                    std::process::exit(0);
                }
                "-V" | "--version" => {
                    println!("streamcrack {VERSION}");
                    std::process::exit(0);
                }
                "-t" | "--tui" => tui = true,
                "-c" | "--crack" => crack = true,
                "-w" | "--wordlist" => {
                    wordlist = Some(PathBuf::from(take_value(&mut args, "--wordlist")?))
                }
                s if s.starts_with("--wordlist=") => wordlist = Some(PathBuf::from(&s[11..])),
                "-m" | "--mask" => mask = Some(take_value(&mut args, "--mask")?),
                s if s.starts_with("--mask=") => mask = Some(s[7..].to_string()),
                "--charset" => charset = Some(take_value(&mut args, "--charset")?),
                s if s.starts_with("--charset=") => charset = Some(s[10..].to_string()),
                "--length" => length = Some(take_value(&mut args, "--length")?),
                s if s.starts_with("--length=") => length = Some(s[9..].to_string()),
                "--mask-file" => {
                    mask_file = Some(PathBuf::from(take_value(&mut args, "--mask-file")?))
                }
                s if s.starts_with("--mask-file=") => mask_file = Some(PathBuf::from(&s[12..])),
                "--ssid" => ssid = Some(take_value(&mut args, "--ssid")?),
                s if s.starts_with("--ssid=") => ssid = Some(s[7..].to_string()),
                "--checkpoint" => {
                    checkpoint = Some(PathBuf::from(take_value(&mut args, "--checkpoint")?))
                }
                s if s.starts_with("--checkpoint=") => checkpoint = Some(PathBuf::from(&s[13..])),
                "--resume" => resume = true,
                "--fresh" => fresh = true,
                "--replace-saved-key" => replace_saved_key = true,
                "--remove-saved-key" => remove_saved_key = true,
                s if s.starts_with('-') => {
                    return Err(format!("unrecognized argument: {arg}"));
                }
                _ => {
                    if input.is_some() {
                        return Err("unexpected positional argument".to_string());
                    }
                    input = Some(PathBuf::from(arg));
                }
            }
        }

        // Saved-key actions run alone, without a capture file.
        if replace_saved_key && remove_saved_key {
            return Err(
                "--replace-saved-key and --remove-saved-key cannot be combined".to_string(),
            );
        }
        if (replace_saved_key || remove_saved_key)
            && (input.is_some() || crack || tui || output.is_some() || checkpoint.is_some())
        {
            return Err(
                "saved-key actions run alone, without a capture file or other modes".to_string(),
            );
        }
        let input = match input {
            Some(input) => input,
            None if replace_saved_key || remove_saved_key => PathBuf::new(),
            None => return Err("missing input FILE".to_string()),
        };
        let inline_charset = charset.is_some() || length.is_some();
        if inline_charset && (charset.is_none() || length.is_none()) {
            return Err("--charset and --length must be used together".to_string());
        }
        let source_count = [
            wordlist.is_some(),
            mask.is_some(),
            mask_file.is_some(),
            inline_charset,
        ]
        .into_iter()
        .filter(|enabled| *enabled)
        .count();

        if crack && source_count != 1 {
            return Err(
                "--crack requires exactly one source: --wordlist, --mask, --mask-file, or --charset with --length"
                    .to_string(),
            );
        }
        if !crack && source_count != 0 {
            return Err("candidate source options require --crack".to_string());
        }
        if tui && crack {
            return Err("--tui and --crack cannot be combined".to_string());
        }
        if output.is_some() && (tui || crack) {
            return Err("--output exports an inspection report and cannot be combined with --tui or --crack".to_string());
        }
        if checkpoint.is_some() && !crack {
            return Err("--checkpoint requires --crack".to_string());
        }
        if resume && checkpoint.is_none() {
            return Err(
                "--resume requires --checkpoint <FILE> (no default checkpoint path)".to_string(),
            );
        }
        if fresh && checkpoint.is_none() {
            return Err(
                "--fresh requires --checkpoint <FILE> (no default checkpoint path)".to_string(),
            );
        }
        if resume && fresh {
            return Err("--resume and --fresh cannot be combined".to_string());
        }
        if let Some(name) = &ssid {
            if !crack {
                return Err("--ssid requires --crack".to_string());
            }
            if name.is_empty() || name.len() > 32 {
                return Err("--ssid must be 1-32 bytes".to_string());
            }
        }

        Ok(Self {
            input,
            output,
            max_file_size,
            max_memory,
            tui,
            crack,
            wordlist,
            mask,
            charset,
            length,
            mask_file,
            ssid,
            checkpoint,
            resume,
            fresh,
            replace_saved_key,
            remove_saved_key,
        })
    }

    pub fn into_config(self) -> Config {
        let mut limits = Limits::default();
        if let Some(max_file_size) = self.max_file_size {
            limits.max_file_size = max_file_size;
        }
        if let Some(max_memory) = self.max_memory {
            limits.max_memory = max_memory;
        }
        Config {
            input: self.input,
            output: self.output,
            limits,
        }
    }
}

fn take_value<I: Iterator<Item = String>>(
    args: &mut std::iter::Peekable<I>,
    flag: &str,
) -> Result<String, String> {
    args.next()
        .map(|value| {
            if value.starts_with('-') {
                Err(format!("{flag} requires a value"))
            } else {
                Ok(value)
            }
        })
        .unwrap_or_else(|| Err(format!("{flag} requires a value")))
}

fn parse_size(text: &str) -> Result<u64, String> {
    text.parse::<u64>()
        .map_err(|_| format!("invalid byte count: {text}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing_requires_positional_input() {
        assert!(Cli::parse_from(vec![]).is_err());
    }

    #[test]
    fn parsing_accepts_input_and_flags() {
        let cli = Cli::parse_from(vec![
            "capture.pcap".into(),
            "-o".into(),
            "report.json".into(),
        ])
        .unwrap();
        assert_eq!(cli.input, PathBuf::from("capture.pcap"));
        assert_eq!(cli.output, Some(PathBuf::from("report.json")));
    }

    #[test]
    fn parsing_accepts_equals_form() {
        let cli =
            Cli::parse_from(vec!["capture.pcap".into(), "--max-file-size=2048".into()]).unwrap();
        assert_eq!(cli.max_file_size, Some(2048));
    }

    #[test]
    fn parsing_accepts_both_readable_mask_inputs() {
        let inline = Cli::parse_from(vec![
            "capture.pcap".into(),
            "-c".into(),
            "--charset".into(),
            "[a-z,0-9]".into(),
            "--length".into(),
            "8-12".into(),
        ])
        .unwrap();
        assert_eq!(inline.charset.as_deref(), Some("[a-z,0-9]"));
        assert_eq!(inline.length.as_deref(), Some("8-12"));

        let file = Cli::parse_from(vec![
            "capture.pcap".into(),
            "-c".into(),
            "--mask-file".into(),
            "password.mask".into(),
        ])
        .unwrap();
        assert_eq!(file.mask_file, Some(PathBuf::from("password.mask")));
    }

    #[test]
    fn parsing_rejects_incomplete_or_conflicting_mask_options() {
        assert!(
            Cli::parse_from(vec![
                "capture.pcap".into(),
                "-c".into(),
                "--charset".into(),
                "[a-z]".into(),
            ])
            .is_err()
        );
        assert!(
            Cli::parse_from(vec![
                "capture.pcap".into(),
                "-c".into(),
                "--mask".into(),
                "?d".into(),
                "--wordlist".into(),
                "words.txt".into(),
            ])
            .is_err()
        );
    }

    #[test]
    fn parsing_accepts_ssid_with_crack_only() {
        let cli = Cli::parse_from(vec![
            "capture.cap".into(),
            "-c".into(),
            "--wordlist".into(),
            "words.txt".into(),
            "--ssid".into(),
            "TestNet".into(),
        ])
        .unwrap();
        assert_eq!(cli.ssid.as_deref(), Some("TestNet"));
        assert!(
            Cli::parse_from(vec![
                "capture.cap".into(),
                "--ssid".into(),
                "TestNet".into()
            ])
            .is_err()
        );
    }

    #[test]
    fn parsing_rejects_conflicting_modes() {
        // These combinations previously ran one mode and silently
        // ignored the other flag.
        assert!(
            Cli::parse_from(vec![
                "capture.pcap".into(),
                "--tui".into(),
                "--crack".into(),
                "--wordlist".into(),
                "words.txt".into(),
            ])
            .is_err()
        );
        assert!(
            Cli::parse_from(vec![
                "capture.pcap".into(),
                "--crack".into(),
                "--wordlist".into(),
                "words.txt".into(),
                "--output".into(),
                "report.json".into(),
            ])
            .is_err()
        );
    }

    #[test]
    fn parsing_accepts_checkpoint_flags_with_crack_only() {
        let cli = Cli::parse_from(vec![
            "capture.cap".into(),
            "-c".into(),
            "--wordlist".into(),
            "words.txt".into(),
            "--checkpoint".into(),
            "job.json".into(),
            "--resume".into(),
        ])
        .unwrap();
        assert_eq!(cli.checkpoint, Some(PathBuf::from("job.json")));
        assert!(cli.resume);
        assert!(!cli.fresh);

        let fresh = Cli::parse_from(vec![
            "capture.cap".into(),
            "-c".into(),
            "--wordlist".into(),
            "words.txt".into(),
            "--checkpoint=job.json".into(),
            "--fresh".into(),
        ])
        .unwrap();
        assert!(fresh.fresh);

        // No default checkpoint path (decision D1): --resume/--fresh alone,
        // checkpointing without --crack, and --resume with --fresh all fail.
        for args in [
            vec!["capture.cap", "-c", "--wordlist", "words.txt", "--resume"],
            vec!["capture.cap", "-c", "--wordlist", "words.txt", "--fresh"],
            vec!["capture.cap", "--checkpoint", "job.json"],
            vec![
                "capture.cap",
                "-c",
                "--wordlist",
                "words.txt",
                "--checkpoint",
                "job.json",
                "--resume",
                "--fresh",
            ],
        ] {
            assert!(
                Cli::parse_from(args.into_iter().map(String::from).collect::<Vec<_>>()).is_err()
            );
        }
    }

    #[test]
    fn parsing_accepts_saved_key_actions_alone_only() {
        let cli = Cli::parse_from(vec!["--remove-saved-key".into()]).unwrap();
        assert!(cli.remove_saved_key);
        let cli = Cli::parse_from(vec!["--replace-saved-key".into()]).unwrap();
        assert!(cli.replace_saved_key);
        for args in [
            vec!["--replace-saved-key", "--remove-saved-key"],
            vec!["capture.pcap", "--remove-saved-key"],
            vec!["--remove-saved-key", "--crack"],
        ] {
            assert!(
                Cli::parse_from(args.into_iter().map(String::from).collect::<Vec<_>>()).is_err()
            );
        }
    }

    #[test]
    fn parsing_rejects_unrecognized_flags_and_missing_values() {
        assert!(Cli::parse_from(vec!["capture.pcap".into(), "--bogus".into()]).is_err());
        assert!(Cli::parse_from(vec!["capture.pcap".into(), "-o".into()]).is_err());
    }
}
