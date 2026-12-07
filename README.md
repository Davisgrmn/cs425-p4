# Project 4 - Packet Capture and Analysis

- Name: Davis Garman
- Email: davisgarman@u.boisestate.edu
- Class: CS425-001

This program reads classic Ethernet pcap files in either byte order, decodes
Ethernet, ARP, IPv4, TCP, and UDP headers, validates checksums, and summarizes
bidirectional transport flows. It uses only the C standard library and POSIX
`getopt`; libpcap and Wireshark are not needed to build or run it.

## Build and Run

```bash
make all
./build/release/myapp day-in-the-life.pcap
./build/release/myapp -s day-in-the-life.pcap
```

The supplied captures and `malformed.txt` are included in the repository.
Running with no arguments prints usage and exits 0. Invalid arguments exit 1.
File errors exit 2, identify the failing frame on stderr, retain already decoded
frame lines, and suppress the flow summary. `-s` prints only flow lines.

## Design

`src/lab.h` exposes three layers:

1. **In-memory pcap reader:** `pcap_open` validates the file header;
   `pcap_next` returns bounded record views. Every multibyte pcap field is
   assembled with shifts in the file's detected byte order. The reader performs
   no file I/O or allocation and checks record lengths before advancing.
2. **Header parsers and helpers:** separate Ethernet, ARP, IPv4, TCP, and UDP
   parsers take byte pointers and captured lengths. They copy validated fields
   into structs. Checksums include odd final bytes and end-around carries;
   TCP/UDP verification includes the IPv4 pseudo header. These functions have
   no allocation or I/O. Address and TCP flag formatting are also in this layer.
3. **Decoding and reporting:** `decode_frame` follows the specified validation
   order, checks the IPv4 header before transport decoding, and stops at
   fragments. It bounds transport parsing by the IPv4 total length, excluding
   Ethernet padding. `flow_record` maintains an ordered linked list keyed by
   protocol and both IP/port endpoints, recognizing both directions.
   `report_capture` writes frame lines and summaries to caller-provided
   streams, frees the table on success or failure, and reports pcap errors.

`main.c` handles `getopt`, reads the file into owned memory, calls the reporting
layer, and releases the input buffer. No parser casts packet bytes to structs.
Timestamps use signed integer microseconds, preserving six decimal places
without floating-point rounding, including captures whose timestamps go backward.

TCP/UDP payload lengths come from their headers. A snaplen-truncated segment
with a complete transport header still contributes to its flow, using its
original wire length, but its checksum is `partial`. UDP checksum zero prints
`none`, including when the payload was not fully captured. A shortened header
still prints `malformed` because there are insufficient bytes to decode it.

## Testing and Coverage

```bash
make clean
make all
make check
make integration
make report
make leak
make leak-test
```

There are 14 Unity test groups. They exercise every function in `lab.h`, both
pcap byte orders, every malformed header rule, all three truncation locations,
IPv4/TCP options, Ethernet padding, odd and repeated-carry checksums,
bidirectional flow keys, original-length byte accounting, negative timestamps,
empty captures, failed output streams, and reports written through `tmpfile()`.
Test builds use GNU ld's `--wrap=calloc` to verify allocation failures and
cleanup of a partially built flow table without changing production allocation.

The tests run all five supplied captures and compare `malformed.pcap` against
`malformed.txt` byte for byte. The normal and big endian reports are identical;
snaplen preserves all flow totals; `truncated.pcap` reports exactly frames 1-12
before an error at frame 13 and no summary. `tests/cli-test.py` also checks the
actual executable's options, exit statuses, stderr, pcapng detection, and file
error handling.

Coverage is **100% of executable lines, 100% of branches, and 100% of
functions** in `src/lab.c`, including allocation failures. No library code
branches are excluded. `main.c` and the Unity/test harness are excluded from library
coverage. `make report` enforces all three 100% thresholds and writes HTML to
`build/report/html/coverage_report.html`. Both AddressSanitizer leak checks pass.

## Wireshark

The main capture was opened in Wireshark 4.2.2 and checked through
Statistics → Conversations, using the TCP and UDP tabs. The GUI abbreviates
the TCP byte total as `4 kB`; TShark 4.2.2, using the same Wireshark analysis
engine, provided the exact byte totals below.

| Flow (first observed source on the left) | Program packets | Program bytes | Wireshark packets | Wireshark bytes |
| --- | ---: | ---: | ---: | ---: |
| UDP 0.0.0.0:68 ↔ 255.255.255.255:67 | 2 | 684 | 2 | 684 |
| UDP 68.85.2.1:67 ↔ 255.255.255.255:68 | 2 | 684 | 2 | 684 |
| UDP 68.85.2.101:51334 ↔ 68.87.71.226:53 | 2 | 164 | 2 | 164 |
| TCP 68.85.2.101:49152 ↔ 64.233.169.105:80 | 13 | 4403 | 13 | 4403 |
| UDP 68.85.2.101:41337 ↔ 64.233.169.105:33434 | 1 | 82 | 1 | 82 |

The final flow totals and checked header values agreed. No parser discrepancy
was found during this comparison. An early flow unit test did have an incorrect
expectation: several reverse-direction variants represented conversations
already present in the table. Correcting the expected count to six confirmed
that reversing both endpoints does not create another flow. Separate regression
tests verify that Ethernet padding does not add TCP payload and that snaplen
uses original lengths for byte totals.

Evidence: [TCP Conversations screenshot](docs/wireshark-tcp-conversations.png),
[UDP Conversations screenshot](docs/wireshark-udp-conversations.png),
[exact conversation statistics](docs/wireshark-conversations.txt),
[raw sequence/checksum/ICMP fields](docs/wireshark-frame-checks.tsv), and
[snaplen frame 15 details](docs/wireshark-snaplen-frame15.txt).

With TCP and UDP checksum validation enabled, Wireshark identifies **frame 15**
as bad. **Frame 18** carries the same TCP sequence number, 2215467234, with a
valid checksum and is identified as a retransmission. Raw sequence and
acknowledgment numbers match the program, for example:

| Frame | Sequence (raw) | Acknowledgment (raw) | Window (raw) |
| --- | ---: | ---: | ---: |
| 10 | 3127851020 | 0 | 64240 |
| 11 | 2215467233 | 3127851021 | 1050 |
| 13 | 3127851021 | 2215467234 | 502 |

In `snaplen.pcap`, frame 15 has **1514 bytes on the wire and 96 captured**.
Wireshark reports a 1460-byte TCP segment payload, an unverified checksum, and
`Packet size limited during capture: HTTP truncated`. The program likewise
prints `len=1460 cksum=partial`: all headers are present, but most payload bytes
needed to verify the checksum are missing.

### Capture Analysis

1. **Initial DHCP addressing:** frames **1** (Discover) and **3** (Request)
   originate from `0.0.0.0:68` because the laptop does not yet have a configured
   IPv4 address. They go to `255.255.255.255:67` to reach DHCP servers by local
   broadcast before the client has usable network configuration. Frames **2**
   and **4** are the server's broadcast Offer and ACK.
2. **ARP frame sizes:** request **6** is 42 bytes: 14 bytes Ethernet plus 28
   bytes ARP. It was captured on the sending laptop before NIC padding.
   Reply **7** arrived after padding to the Ethernet minimum of 60 captured
   bytes, excluding the four-byte FCS. The extra 18 bytes are padding.
3. **Corruption and TCP recovery:** frame **15** has the bad TCP checksum, so
   its payload cannot be accepted. Frame **16** contains the following segment,
   while ACK **17** still requests sequence 2215467234. The server retransmits
   that missing segment in **18**. ACK **19** advances to 2215469350, acknowledging
   both the replacement and the following data. Frames **20-22** close TCP.
4. **Router response:** frame **24** is IPv4 protocol 1, an ICMP Time Exceeded
   message (type 11, code 0) from gateway `68.85.2.1` to `68.85.2.101`.
   Traceroute's UDP probe in **23** had TTL 1. The router decremented TTL to
   zero, discarded the probe, and sent the ICMP error back to the laptop.

## Known Bugs or Issues

No known parser failures on the supplied captures or regression tests.
Classic microsecond pcap with Ethernet link type 1 is supported, as required;
pcapng and other link types are rejected. IPv4 fragments are reported without
reassembly. The flow table uses a linear lookup, appropriate for these captures.

The code has been built and tested locally with GCC. A build on Onyx has not
been run from this workspace. LeakSanitizer requires execution outside this
workspace's process-tracing sandbox; both leak checks passed there.

## Experience

The main implementation challenge was keeping three lengths separate: captured
frame bytes, original wire bytes, and protocol-declared payload bytes. Giving
each layer a bounded view made it possible to reject malformed headers while
still accepting incomplete snaplen payloads. Byte-for-byte fixture checks and
Wireshark's independent results verified the output formatting, checksum
handling, and flow accounting.

## Continuous Integration and Submission

The CI workflow builds all configurations, runs Unity and CLI tests, enforces
100% library coverage, and runs both sanitizer checks. The Create Submission
Report Via GitHub Action workflow generates Markdown and DOCX reports, uploads
them as the `submission-report` artifact, and commits the reports to the repo.

To regenerate locally with GCC, GNU Make, Python 3, gcovr, and pandoc installed:

```bash
./scripts/create-submission-report.sh
# Or Markdown only:
./scripts/create-submission-report.sh -m
```

The report generator stops on failed checks. Submit the generated
`submission-report.docx` to Canvas and verify the upload there.
