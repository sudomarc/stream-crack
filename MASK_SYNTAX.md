# Mask syntax

StreamCrack accepts readable character sets in addition to legacy mask tokens.

Inline CLI:
```sh
streamcrack -c --charset '[a-z,A-Z,0-9,@,#]' --length 8-32 capture.pcap
```

Configuration file (one line):
```ini
charset = [a-z,A-Z,0-9,@,#]; length = 8-32
```

Use comma-separated printable ASCII characters and ascending ranges such as `a-z`, `A-Z`, and `0-9`. Repeated characters are ignored. Length accepts an exact value or an inclusive `MIN-MAX` range; WPA2 passphrases are 8–63 characters.

Legacy `--mask` placeholders `?l`, `?u`, `?d`, `?s`, and `?a` remain supported.

The readable charset source streams candidates and is bounded by the pipeline's 10,000,000-candidate limit. A large keyspace is not exhausted automatically; the configured limit may stop the run first.

## Result reporting

During verification, progress refreshes once per second with the tested-candidate count, recent throughput, and elapsed time. If no candidate completes for five seconds, the display says `NO RECENT PROGRESS`; this reports an idle interval, not proof of a deadlock.

Press `Ctrl+C` to request a controlled stop. The in-flight candidate verification is allowed to finish, then no further candidate is tested and the CLI reports `RESULT: ABORTED`.

At completion, the CLI prints an explicit final status: password found, candidates exhausted without a match, candidate limit reached (incomplete search), no usable handshake found, or aborted. A limit-reached result is not reported as an exhaustive failure.
