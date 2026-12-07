# Submission Report

- Submission generated at 2026-12-06 23:53:33 MST

- Machine info: Linux runnervm5g69j 7.0.0-1020-azure #21-Ubuntu SMP PREEMPT Tue Oct 27 22:34:38 UTC 2026 x86_64 GNU/Linux

## Note to Students

Review all sections before submitting.

---

## README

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

---

## make all

```text
make BUILD=debug
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -MMD -MP -c src/main.c -o build/debug/main.c.o
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -MMD -MP -c src/lab.c -o build/debug/lab.c.o
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -MMD -MP build/debug/main.c.o build/debug/lab.c.o -o build/debug/myapp_d -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make BUILD=release
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -MMD -MP -c src/main.c -o build/release/main.c.o
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -MMD -MP -c src/lab.c -o build/release/lab.c.o
cc -Wall -Wextra -O2 -fPIE -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -MMD -MP build/release/main.c.o build/release/lab.c.o -o build/release/myapp
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make BUILD=test
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -MMD -MP -c src/main.c -o build/tests/main.c.o
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -MMD -MP -c src/lab.c -o build/tests/lab.c.o
mkdir -p build/tests/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -MMD -MP -c tests/lab-test.c -o build/tests/lab-test.c.o
mkdir -p build/tests/harness/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -MMD -MP -c tests/harness/unity.c -o build/tests/harness/unity.c.o
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -MMD -MP build/tests/main.c.o build/tests/lab.c.o build/tests/lab-test.c.o build/tests/harness/unity.c.o -o build/tests/myapp_t -fprofile-arcs -ftest-coverage -Wl,--wrap=calloc
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make BUILD=debug-test
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -MMD -MP -c src/main.c -o build/debug-test/main.c.o
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -MMD -MP -c src/lab.c -o build/debug-test/lab.c.o
mkdir -p build/debug-test/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -MMD -MP -c tests/lab-test.c -o build/debug-test/lab-test.c.o
mkdir -p build/debug-test/harness/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -MMD -MP -c tests/harness/unity.c -o build/debug-test/harness/unity.c.o
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -MMD -MP build/debug-test/main.c.o build/debug-test/lab.c.o build/debug-test/lab-test.c.o build/debug-test/harness/unity.c.o -o build/debug-test/myapp_td -fsanitize=address -Wl,--wrap=calloc
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
```

---

## make integration

```text
make BUILD=release
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: 'build/release/myapp' is up to date.
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
python3 tests/cli-test.py ./build/release/myapp
CLI and all five capture checks passed
```

---

## make report

```text
make BUILD=test
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: 'build/tests/myapp_t' is up to date.
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
tests/lab-test.c:561:test_pcap_byte_orders_and_records:PASS
tests/lab-test.c:562:test_pcap_invalid_headers:PASS
tests/lab-test.c:563:test_pcap_truncated_records:PASS
tests/lab-test.c:564:test_ethernet_and_arp:PASS
tests/lab-test.c:565:test_ipv4_validation:PASS
tests/lab-test.c:566:test_tcp_and_udp_validation:PASS
tests/lab-test.c:567:test_checksums_and_formatting:PASS
tests/lab-test.c:568:test_decode_options_padding_and_partial:PASS
tests/lab-test.c:569:test_flow_directions_and_keys:PASS
tests/lab-test.c:570:test_report_malformed_fixture:PASS
tests/lab-test.c:571:test_report_supplied_captures:PASS
tests/lab-test.c:572:test_report_truncated_and_invalid:PASS
tests/lab-test.c:573:test_report_negative_time_and_write_failure:PASS
tests/lab-test.c:574:test_flow_and_report_allocation_failure:PASS

-----------------------
14 Tests 0 Failures 0 Ignored
OK
mkdir -p ./build/report/html
mkdir -p ./build/report/txt
gcovr -r . --html --html-details --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$' -o ./build/report/html/coverage_report.html
gcovr -r . --txt --fail-under-line 100 --fail-under-branch 100 --fail-under-function 100 --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$' -o ./build/report/txt/coverage_report.txt
cat ./build/report/txt/coverage_report.txt
------------------------------------------------------------------------------
                           GCC Code Coverage Report
Directory: .
------------------------------------------------------------------------------
File                                         Lines     Exec  Cover   Missing
------------------------------------------------------------------------------
src/lab.c                                      279      279   100%
------------------------------------------------------------------------------
TOTAL                                          279      279   100%
------------------------------------------------------------------------------
gcovr -r . --txt-metric branch --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$'
------------------------------------------------------------------------------
                           GCC Code Coverage Report
Directory: .
------------------------------------------------------------------------------
File                                      Branches    Taken  Cover   Missing
------------------------------------------------------------------------------
src/lab.c                                      172      172   100%
------------------------------------------------------------------------------
TOTAL                                          172      172   100%
------------------------------------------------------------------------------
```

---

## make leak

```text
make BUILD=debug
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: 'build/debug/myapp_d' is up to date.
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
Usage: myapp [-s] <capture>

  -s         print only the flow summary
  <capture>  a pcap file of Ethernet frames
```

---

## make leak-test

```text
make BUILD=debug-test
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: 'build/debug-test/myapp_td' is up to date.
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
tests/lab-test.c:561:test_pcap_byte_orders_and_records:PASS
tests/lab-test.c:562:test_pcap_invalid_headers:PASS
tests/lab-test.c:563:test_pcap_truncated_records:PASS
tests/lab-test.c:564:test_ethernet_and_arp:PASS
tests/lab-test.c:565:test_ipv4_validation:PASS
tests/lab-test.c:566:test_tcp_and_udp_validation:PASS
tests/lab-test.c:567:test_checksums_and_formatting:PASS
tests/lab-test.c:568:test_decode_options_padding_and_partial:PASS
tests/lab-test.c:569:test_flow_directions_and_keys:PASS
tests/lab-test.c:570:test_report_malformed_fixture:PASS
tests/lab-test.c:571:test_report_supplied_captures:PASS
tests/lab-test.c:572:test_report_truncated_and_invalid:PASS
tests/lab-test.c:573:test_report_negative_time_and_write_failure:PASS
tests/lab-test.c:574:test_flow_and_report_allocation_failure:PASS

-----------------------
14 Tests 0 Failures 0 Ignored
OK
```

## src Files

### src/lab.c

```c
#include "lab.h"
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

/* Explicit byte assembly is independent of host endian and alignment. */
static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] << 8 | p[1]);
}

static uint32_t read32(const uint8_t *p, bool little)
{
    if (little)
        return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

bool pcap_open(const uint8_t *data, size_t length, pcap_reader *reader)
{
    *reader = (pcap_reader){.data = data, .length = length, .offset = 24};
    if (length < 24) {
        reader->error = "incomplete pcap file header";
        return false;
    }
    if (read32(data, false) == UINT32_C(0x0a0d0d0a)) {
        reader->error = "pcapng is not supported; save as classic pcap";
        return false;
    }
    reader->little_endian = read32(data, true) == UINT32_C(0xa1b2c3d4);
    if (!reader->little_endian && read32(data, false) != UINT32_C(0xa1b2c3d4)) {
        reader->error = "invalid pcap magic number";
        return false;
    }
    uint16_t major = reader->little_endian ?
        (uint16_t)((uint16_t)data[5] << 8 | data[4]) : be16(data + 4);
    if (major != 2) {
        reader->error = "unsupported pcap major version";
        return false;
    }
    if (read32(data + 20, reader->little_endian) != 1) {
        reader->error = "pcap link type is not Ethernet";
        return false;
    }
    return true;
}

int pcap_next(pcap_reader *reader, pcap_record *record)
{
    size_t remaining = reader->length - reader->offset;
    if (remaining == 0)
        return 0;
    if (remaining < 16) {
        reader->error = "incomplete pcap record header";
        return -1;
    }
    const uint8_t *p = reader->data + reader->offset;
    *record = (pcap_record){.data = p + 16,
        .seconds = read32(p, reader->little_endian),
        .microseconds = read32(p + 4, reader->little_endian),
        .captured_length = read32(p + 8, reader->little_endian),
        .original_length = read32(p + 12, reader->little_endian)};
    if (record->captured_length > record->original_length) {
        reader->error = "captured length exceeds original length";
        return -1;
    }
    if (record->captured_length > remaining - 16) {
        reader->error = "incomplete pcap record data";
        return -1;
    }
    reader->offset += 16 + (size_t)record->captured_length;
    return 1;
}

bool parse_ethernet(const uint8_t *data, size_t length, ethernet_header *header)
{
    if (length < 14)
        return false;
    header->type = be16(data + 12);
    return true;
}

bool parse_arp(const uint8_t *data, size_t length, arp_header *header)
{
    if (length < 28 || be16(data) != 1 || be16(data + 2) != 0x0800 || data[4] != 6 || data[5] != 4)
        return false;
    header->opcode = be16(data + 6);
    memcpy(header->sender_mac, data + 8, 6);
    memcpy(header->sender_ip, data + 14, 4);
    memcpy(header->target_ip, data + 24, 4);
    return true;
}

bool parse_ipv4(const uint8_t *data, size_t length, bool snap_truncated, ipv4_header *header)
{
    if (length < 20 || data[0] >> 4 != 4 || (data[0] & 15) < 5)
        return false;
    size_t ihl = (size_t)(data[0] & 15) * 4;
    uint16_t total = be16(data + 2);
    if (ihl > length || total < ihl || (total > length && !snap_truncated))
        return false;
    *header = (ipv4_header){.protocol = data[9], .total_length = total,
        .fragments = be16(data + 6), .header_length = ihl,
        .captured_length = total < length ? total : length};
    memcpy(header->source, data + 12, 4);
    memcpy(header->destination, data + 16, 4);
    return true;
}

bool parse_tcp(const uint8_t *data, size_t length, tcp_header *header)
{
    if (length < 20 || data[12] >> 4 < 5)
        return false;
    size_t offset = (size_t)(data[12] >> 4) * 4;
    if (offset > length)
        return false;
    *header = (tcp_header){.source_port = be16(data), .destination_port = be16(data + 2),
        .sequence = read32(data + 4, false), .acknowledgment = read32(data + 8, false),
        .flags = data[13], .window = be16(data + 14), .header_length = offset};
    return true;
}

bool parse_udp(const uint8_t *data, size_t length, size_t ip_payload_length, udp_header *header)
{
    if (length < 8)
        return false;
    uint16_t udp_length = be16(data + 4);
    if (udp_length < 8 || udp_length > ip_payload_length)
        return false;
    *header = (udp_header){.source_port = be16(data), .destination_port = be16(data + 2),
        .length = udp_length, .checksum = be16(data + 6)};
    return true;
}

/* Fold after each word so even a very large input cannot overflow the sum. */
static uint32_t checksum_sum(const uint8_t *data, size_t length, uint32_t sum)
{
    while (length >= 2) {
        sum += be16(data);
        sum = (sum & 0xffff) + (sum >> 16);
        data += 2;
        length -= 2;
    }
    if (length != 0)
        sum += (uint32_t)data[0] << 8;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return sum;
}

uint16_t internet_checksum(const uint8_t *data, size_t length)
{
    return (uint16_t)~checksum_sum(data, length, 0);
}

uint16_t transport_checksum(const uint8_t source[4], const uint8_t destination[4],
                            uint8_t protocol, const uint8_t *data, size_t length)
{
    uint8_t pseudo[12];
    memcpy(pseudo, source, 4);
    memcpy(pseudo + 4, destination, 4);
    pseudo[8] = 0;
    pseudo[9] = protocol;
    pseudo[10] = (uint8_t)(length >> 8);
    pseudo[11] = (uint8_t)length;
    return (uint16_t)~checksum_sum(data, length, checksum_sum(pseudo, 12, 0));
}

void format_ip(const uint8_t address[4], char output[16])
{
    snprintf(output, 16, "%u.%u.%u.%u", (unsigned)address[0], (unsigned)address[1],
             (unsigned)address[2], (unsigned)address[3]);
}

void format_mac(const uint8_t address[6], char output[18])
{
    snprintf(output, 18, "%02x:%02x:%02x:%02x:%02x:%02x", (unsigned)address[0],
             (unsigned)address[1], (unsigned)address[2], (unsigned)address[3],
             (unsigned)address[4], (unsigned)address[5]);
}

void format_flags(uint8_t flags, char output[9])
{
    static const uint8_t masks[] = {1, 2, 4, 8, 32, 64, 128, 16};
    static const char letters[] = "FSRPUEW.";
    size_t n = 0;
    for (size_t i = 0; i < sizeof masks; ++i)
        if (flags & masks[i])
            output[n++] = letters[i];
    output[n] = '\0';
    if (n == 0)
        memcpy(output, "none", 5);
}

static void malformed(decoded_frame *frame, const char *protocol)
{
    snprintf(frame->description, sizeof frame->description, "malformed %s", protocol);
}

void decode_frame(const uint8_t *data, size_t length, uint32_t original_length, decoded_frame *frame)
{
    *frame = (decoded_frame){0};
    ethernet_header eth;
    if (!parse_ethernet(data, length, &eth)) {
        malformed(frame, "Ethernet");
        return;
    }
    data += 14;
    size_t available = length - 14;
    char source[16], destination[16];
    if (eth.type == 0x0806) {
        arp_header arp;
        if (!parse_arp(data, available, &arp)) {
            malformed(frame, "ARP");
            return;
        }
        format_ip(arp.sender_ip, source);
        format_ip(arp.target_ip, destination);
        if (arp.opcode == 1)
            snprintf(frame->description, sizeof frame->description,
                     "ARP request who-has %s tell %s", destination, source);
        else if (arp.opcode == 2) {
            char mac[18];
            format_mac(arp.sender_mac, mac);
            snprintf(frame->description, sizeof frame->description, "ARP reply %s is-at %s", source, mac);
        } else
            snprintf(frame->description, sizeof frame->description, "ARP op=%u", (unsigned)arp.opcode);
        return;
    }
    if (eth.type != 0x0800) {
        snprintf(frame->description, sizeof frame->description, "Ethernet type=0x%04x", (unsigned)eth.type);
        return;
    }
    ipv4_header ip;
    if (!parse_ipv4(data, available, length < original_length, &ip)) {
        malformed(frame, "IPv4");
        return;
    }
    format_ip(ip.source, source);
    format_ip(ip.destination, destination);
    const char *suffix = "";
    if (internet_checksum(data, ip.header_length) != 0)
        suffix = " bad-header-cksum";
    else if (ip.fragments & 0x3fff)
        suffix = " fragment";
    if (suffix[0] || (ip.protocol != 6 && ip.protocol != 17)) {
        snprintf(frame->description, sizeof frame->description, "IPv4 %s > %s proto=%u%s",
                 source, destination, (unsigned)ip.protocol, suffix);
        return;
    }
    const uint8_t *segment = data + ip.header_length;
    size_t captured = ip.captured_length - ip.header_length;
    size_t payload = (size_t)ip.total_length - ip.header_length;
    const char *status;
    if (ip.protocol == 6) {
        tcp_header tcp;
        if (!parse_tcp(segment, captured, &tcp)) {
            malformed(frame, "TCP");
            return;
        }
        status = captured < payload ? "partial" :
            (transport_checksum(ip.source, ip.destination, 6, segment, payload) == 0 ? "ok" : "bad");
        char flags[9];
        format_flags(tcp.flags, flags);
        frame->source_port = tcp.source_port;
        frame->destination_port = tcp.destination_port;
        snprintf(frame->description, sizeof frame->description,
                 "TCP %s:%u > %s:%u [%s] seq=%" PRIu32 " ack=%" PRIu32 " win=%u len=%zu cksum=%s",
                 source, (unsigned)tcp.source_port, destination, (unsigned)tcp.destination_port,
                 flags, tcp.sequence, tcp.acknowledgment, (unsigned)tcp.window,
                 payload - tcp.header_length, status);
    } else {
        udp_header udp;
        if (!parse_udp(segment, captured, payload, &udp)) {
            malformed(frame, "UDP");
            return;
        }
        status = udp.checksum == 0 ? "none" : (captured < udp.length ? "partial" :
            (transport_checksum(ip.source, ip.destination, 17, segment, udp.length) == 0 ? "ok" : "bad"));
        frame->source_port = udp.source_port;
        frame->destination_port = udp.destination_port;
        snprintf(frame->description, sizeof frame->description,
                 "UDP %s:%u > %s:%u len=%u cksum=%s", source, (unsigned)udp.source_port,
                 destination, (unsigned)udp.destination_port, (unsigned)udp.length - 8, status);
    }
    frame->has_flow = true;
    frame->protocol = ip.protocol;
    memcpy(frame->source, ip.source, 4);
    memcpy(frame->destination, ip.destination, 4);
}

bool flow_record(flow_table *table, const decoded_frame *frame, uint32_t original_length)
{
    if (!frame->has_flow)
        return true;
    flow *entry;
    for (entry = table->head; entry != NULL; entry = entry->next) {
        if (entry->protocol != frame->protocol)
            continue;
        bool forward = entry->source_port == frame->source_port &&
            entry->destination_port == frame->destination_port &&
            memcmp(entry->source, frame->source, 4) == 0 && memcmp(entry->destination, frame->destination, 4) == 0;
        bool reverse = entry->source_port == frame->destination_port &&
            entry->destination_port == frame->source_port &&
            memcmp(entry->source, frame->destination, 4) == 0 && memcmp(entry->destination, frame->source, 4) == 0;
        if (forward || reverse)
            break;
    }
    if (entry == NULL) {
        entry = calloc(1, sizeof *entry);
        if (entry == NULL) {
            return false;
        }
        entry->protocol = frame->protocol;
        memcpy(entry->source, frame->source, 4);
        memcpy(entry->destination, frame->destination, 4);
        entry->source_port = frame->source_port;
        entry->destination_port = frame->destination_port;
        if (table->tail != NULL)
            table->tail->next = entry;
        else
            table->head = entry;
        table->tail = entry;
    }
    ++entry->packets;
    entry->bytes += original_length;
    return true;
}

void flow_destroy(flow_table *table)
{
    flow *entry = table->head;
    while (entry != NULL) {
        flow *next = entry->next;
        free(entry);
        entry = next;
    }
    *table = (flow_table){0};
}

int report_capture(const uint8_t *data, size_t length, bool summary_only, FILE *output, FILE *errors)
{
    pcap_reader reader;
    flow_table table = {0};
    size_t number = 1;
    if (!pcap_open(data, length, &reader))
        goto pcap_error;
    pcap_record record;
    int next;
    int64_t start = 0;
    while ((next = pcap_next(&reader, &record)) == 1) {
        int64_t now = (int64_t)record.seconds * 1000000 + record.microseconds;
        if (number == 1)
            start = now;
        int64_t elapsed = now - start;
        const char *sign = elapsed < 0 ? "-" : "";
        if (elapsed < 0)
            elapsed = -elapsed;
        decoded_frame frame;
        decode_frame(record.data, record.captured_length, record.original_length, &frame);
        if (!summary_only)
            fprintf(output, "%zu %s%" PRId64 ".%06" PRId64 " %s\n", number,
                    sign, elapsed / 1000000, elapsed % 1000000, frame.description);
        if (!flow_record(&table, &frame, record.original_length)) {
            reader.error = "cannot allocate flow table";
            goto pcap_error;
        }
        ++number;
    }
    if (next == -1)
        goto pcap_error;
    if (!summary_only)
        fputc('\n', output);
    for (flow *entry = table.head; entry != NULL; entry = entry->next) {
        char source[16], destination[16];
        format_ip(entry->source, source);
        format_ip(entry->destination, destination);
        fprintf(output, "%s %s:%u <> %s:%u packets=%" PRIu64 " bytes=%" PRIu64 "\n",
                entry->protocol == 6 ? "TCP" : "UDP", source, (unsigned)entry->source_port,
                destination, (unsigned)entry->destination_port, entry->packets, entry->bytes);
    }
    flow_destroy(&table);
    if (ferror(output)) {
        fprintf(errors, "frame %zu: cannot write report\n", number);
        return 2;
    }
    return 0;

pcap_error:
    fprintf(errors, "frame %zu: %s\n", number, reader.error);
    flow_destroy(&table);
    return 2;
}

```

### src/lab.h

```c
#ifndef LAB_H
#define LAB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* Layer 1: borrowed, bounded views into an in-memory classic pcap file.
 * Input buffers and output structs must be valid for their stated lengths.
 * The caller owns the input for the lifetime of the reader and its records. */
typedef struct {
    const uint8_t *data;
    size_t length, offset;
    bool little_endian;
    const char *error;
} pcap_reader;
typedef struct {
    const uint8_t *data;
    uint32_t seconds, microseconds, captured_length, original_length;
} pcap_record;
bool pcap_open(const uint8_t *data, size_t length, pcap_reader *reader);
/* Call only after successful open; returns 1: record, 0: EOF, -1: error. */
int pcap_next(pcap_reader *reader, pcap_record *record);

/* Layer 2: pure bounded parsers; no allocation or I/O. Lengths bound captured
 * bytes, never wire lengths. Successful parses copy fields into the output. */
typedef struct { uint16_t type; } ethernet_header;
typedef struct {
    uint16_t opcode;
    uint8_t sender_mac[6], sender_ip[4], target_ip[4];
} arp_header;
typedef struct {
    uint8_t source[4], destination[4], protocol;
    uint16_t total_length, fragments;
    size_t header_length, captured_length;
} ipv4_header;
typedef struct {
    uint16_t source_port, destination_port, window;
    uint32_t sequence, acknowledgment;
    uint8_t flags;
    size_t header_length;
} tcp_header;
typedef struct { uint16_t source_port, destination_port, length, checksum; } udp_header;
bool parse_ethernet(const uint8_t *data, size_t length, ethernet_header *header);
bool parse_arp(const uint8_t *data, size_t length, arp_header *header);
bool parse_ipv4(const uint8_t *data, size_t length, bool snap_truncated, ipv4_header *header);
bool parse_tcp(const uint8_t *data, size_t length, tcp_header *header);
bool parse_udp(const uint8_t *data, size_t length, size_t ip_payload_length, udp_header *header);
/* Return zero for a valid header/segment including its checksum field. */
uint16_t internet_checksum(const uint8_t *data, size_t length);
uint16_t transport_checksum(const uint8_t source[4], const uint8_t destination[4],
                            uint8_t protocol, const uint8_t *data, size_t length);
void format_ip(const uint8_t address[4], char output[16]);
void format_mac(const uint8_t address[6], char output[18]);
void format_flags(uint8_t flags, char output[9]);

/* Layer 3: decode one frame, aggregate bidirectional flows, write a report. */
typedef struct {
    char description[512];
    bool has_flow;
    uint8_t protocol, source[4], destination[4];
    uint16_t source_port, destination_port;
} decoded_frame;
typedef struct flow {
    struct flow *next;
    uint8_t protocol, source[4], destination[4];
    uint16_t source_port, destination_port;
    uint64_t packets, bytes;
} flow;
/* Initialize to {0}; destroy releases nodes and resets the table. */
typedef struct { flow *head, *tail; } flow_table;
void decode_frame(const uint8_t *data, size_t length, uint32_t original_length, decoded_frame *frame);
bool flow_record(flow_table *table, const decoded_frame *frame, uint32_t original_length);
void flow_destroy(flow_table *table);
/* Returns 0 on success, 2 on pcap, allocation, or output error.
 * Diagnostics identify the failing frame; pcap errors suppress the summary. */
int report_capture(const uint8_t *data, size_t length, bool summary_only, FILE *output, FILE *errors);

#endif

```

### src/main.c

```c
#define _POSIX_C_SOURCE 200809L
#include "lab.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef TEST
static void usage(FILE *output)
{
    fputs("Usage: myapp [-s] <capture>\n\n"
          "  -s         print only the flow summary\n"
          "  <capture>  a pcap file of Ethernet frames\n", output);
}

int main(int argc, char **argv)
{
    if (argc == 1) {
        usage(stdout);
        return 0;
    }
    bool summary_only = false;
    int option;
    opterr = 0;
    while ((option = getopt(argc, argv, "s")) != -1) {
        if (option != 's') {
            usage(stderr);
            return 1;
        }
        summary_only = true;
    }
    if (optind != argc - 1) {
        usage(stderr);
        return 1;
    }
    FILE *input = fopen(argv[optind], "rb");
    if (input == NULL) {
        fprintf(stderr, "frame 1: cannot open %s: %s\n", argv[optind], strerror(errno));
        return 2;
    }
    if (fseek(input, 0, SEEK_END) != 0) {
        fprintf(stderr, "frame 1: cannot seek capture\n");
        fclose(input);
        return 2;
    }
    long file_length = ftell(input);
    if (file_length < 0 || (uintmax_t)file_length > SIZE_MAX || fseek(input, 0, SEEK_SET) != 0) {
        fprintf(stderr, "frame 1: cannot determine capture length\n");
        fclose(input);
        return 2;
    }
    size_t length = (size_t)file_length;
    uint8_t *data = malloc(length == 0 ? 1 : length);
    if (data == NULL) {
        fprintf(stderr, "frame 1: cannot allocate capture buffer\n");
        fclose(input);
        return 2;
    }
    size_t bytes_read = fread(data, 1, length, input);
    bool read_failed = ferror(input) != 0;
    int close_status = fclose(input);
    int status;
    if (read_failed || bytes_read != length || close_status != 0) {
        fprintf(stderr, "frame 1: cannot read capture\n");
        status = 2;
    } else {
        status = report_capture(data, length, summary_only, stdout, stderr);
        if (fflush(stdout) == EOF) {
            fprintf(stderr, "cannot flush report\n");
            status = 2;
        }
    }
    free(data);
    return status;
}
#endif

```


## tests Files

### tests/cli-test.py

```python
#!/usr/bin/env python3
"""Exercise the executable's CLI, supplied fixtures, and file error handling."""
from pathlib import Path
import subprocess
import sys
import tempfile

APP = str(Path(sys.argv[1]).resolve())


def run(*args, status=0):
    result = subprocess.run([APP, *map(str, args)], capture_output=True, text=True)
    assert result.returncode == status, (args, result.returncode, result.stderr)
    return result


assert run().stdout.startswith("Usage: myapp [-s] <capture>\n")
for args in [("-x",), ("-s",), ("a", "b"), ("-s", "a", "b")]:
    assert "Usage:" in run(*args, status=1).stderr
assert "frame 1:" in run("/no/such/cs425-capture.pcap", status=2).stderr

normal = run("day-in-the-life.pcap")
assert not normal.stderr
assert normal.stdout == run("day-in-the-life-be.pcap").stdout
assert normal.stdout.count("cksum=bad") == 1
assert "15 0.097004 TCP" in normal.stdout
summary = run("-s", "day-in-the-life.pcap").stdout
assert not summary.startswith("\n") and len(summary.splitlines()) == 5
assert normal.stdout.split("\n\n", 1)[1] == summary
assert run("-s", "day-in-the-life-be.pcap").stdout == summary
assert run("-s", "snaplen.pcap").stdout == summary
assert "len=1460 cksum=partial" in run("snaplen.pcap").stdout
assert run("malformed.pcap").stdout == Path("malformed.txt").read_text()

truncated = run("truncated.pcap", status=2)
assert len(truncated.stdout.splitlines()) == 12
assert "packets=" not in truncated.stdout and "frame 13:" in truncated.stderr
assert run("-s", "truncated.pcap", status=2).stdout == ""

data = Path("day-in-the-life.pcap").read_bytes()
with tempfile.TemporaryDirectory(prefix="cs425-p4-cli-") as temp:
    path = Path(temp) / "input.pcap"
    for length in [0, 7, 23, 25, 39, 41]:
        path.write_bytes(data[:length])
        result = run(path, status=2)
        assert "frame 1:" in result.stderr and result.stdout == ""
    cases = [
        (b"\x0a\x0d\x0d\x0a" + data[4:], "pcapng"),
        (b"bad!" + data[4:], "magic"),
        (data[:4] + b"\x03\x00" + data[6:], "version"),
        (data[:20] + b"\x65\x00\x00\x00" + data[24:], "Ethernet"),
        (data[:32] + b"\xff\xff\xff\xff" + data[36:], "exceeds"),
    ]
    for content, error in cases:
        path.write_bytes(content)
        result = run(path, status=2)
        assert error in result.stderr and result.stdout == ""
    path.write_bytes(data[:24])
    assert run(path).stdout == "\n"
    assert run("-s", path).stdout == ""

print("CLI and all five capture checks passed")

```

### tests/lab-test.c

```c
#include "../src/lab.h"
#include "harness/unity.h"
#include <stdlib.h>
#include <string.h>

/* GNU ld redirects only our calloc calls, allowing deterministic OOM tests.
 * The real allocator (and ASan interceptor) still handles every other call. */
static unsigned fail_calloc_after;
void *__real_calloc(size_t count, size_t size);
void *__wrap_calloc(size_t count, size_t size)
{
    if (fail_calloc_after != 0 && --fail_calloc_after == 0)
        return NULL;
    return __real_calloc(count, size);
}
void setUp(void) { fail_calloc_after = 0; }
void tearDown(void) { fail_calloc_after = 0; }

static void put16(uint8_t *p, uint16_t n)
{
    p[0] = (uint8_t)(n >> 8);
    p[1] = (uint8_t)n;
}

static void put32(uint8_t *p, uint32_t n, bool little)
{
    for (size_t i = 0; i < 4; ++i)
        p[i] = (uint8_t)(n >> (8 * (little ? i : 3 - i)));
}

static void file_header(uint8_t *p, bool little)
{
    memset(p, 0, 24);
    put32(p, 0xa1b2c3d4, little);
    p[little ? 4 : 5] = 2;
    p[little ? 6 : 7] = 4;
    put32(p + 16, 65535, little);
    put32(p + 20, 1, little);
}

static uint8_t *load(const char *name, size_t *length)
{
    FILE *file = fopen(name, "rb");
    TEST_ASSERT_NOT_NULL(file);
    TEST_ASSERT_EQUAL_INT(0, fseek(file, 0, SEEK_END));
    long n = ftell(file);
    TEST_ASSERT_TRUE(n >= 0);
    rewind(file);
    *length = (size_t)n;
    uint8_t *data = malloc(*length + 1);
    TEST_ASSERT_NOT_NULL(data);
    TEST_ASSERT_EQUAL_UINT64(*length, fread(data, 1, *length, file));
    data[*length] = 0;
    fclose(file);
    return data;
}

static char *slurp(FILE *file)
{
    TEST_ASSERT_EQUAL_INT(0, fflush(file));
    TEST_ASSERT_EQUAL_INT(0, fseek(file, 0, SEEK_END));
    long n = ftell(file);
    TEST_ASSERT_TRUE(n >= 0);
    rewind(file);
    char *text = malloc((size_t)n + 1);
    TEST_ASSERT_NOT_NULL(text);
    TEST_ASSERT_EQUAL_UINT64((size_t)n, fread(text, 1, (size_t)n, file));
    text[n] = '\0';
    return text;
}

static char *run_report(const uint8_t *data, size_t length, bool summary,
                        int status, char **diagnostic)
{
    FILE *out = tmpfile(), *err = tmpfile();
    TEST_ASSERT_NOT_NULL(out);
    TEST_ASSERT_NOT_NULL(err);
    TEST_ASSERT_EQUAL_INT(status, report_capture(data, length, summary, out, err));
    char *text = slurp(out);
    *diagnostic = slurp(err);
    fclose(out);
    fclose(err);
    return text;
}

static void test_pcap_byte_orders_and_records(void)
{
    for (int endian = 0; endian < 2; ++endian) {
        bool little = endian != 0;
        uint8_t bytes[43] = {0};
        file_header(bytes, little);
        put32(bytes + 24, 0x12345678, little);
        put32(bytes + 28, 123456, little);
        put32(bytes + 32, 3, little);
        put32(bytes + 36, 60, little);
        memcpy(bytes + 40, "abc", 3);
        pcap_reader reader;
        pcap_record record;
        TEST_ASSERT_TRUE(pcap_open(bytes, sizeof bytes, &reader));
        TEST_ASSERT_EQUAL_INT(little, reader.little_endian);
        TEST_ASSERT_EQUAL_INT(1, pcap_next(&reader, &record));
        TEST_ASSERT_EQUAL_HEX32(0x12345678, record.seconds);
        TEST_ASSERT_EQUAL_UINT32(123456, record.microseconds);
        TEST_ASSERT_EQUAL_UINT32(3, record.captured_length);
        TEST_ASSERT_EQUAL_UINT32(60, record.original_length);
        TEST_ASSERT_EQUAL_MEMORY("abc", record.data, 3);
        TEST_ASSERT_EQUAL_INT(0, pcap_next(&reader, &record));
    }
}

static void test_pcap_invalid_headers(void)
{
    uint8_t bytes[24];
    pcap_reader reader;
    file_header(bytes, true);
    for (size_t n = 0; n < sizeof bytes; ++n)
        TEST_ASSERT_FALSE(pcap_open(bytes, n, &reader));
    put32(bytes, 0x0a0d0d0a, false);
    TEST_ASSERT_FALSE(pcap_open(bytes, sizeof bytes, &reader));
    TEST_ASSERT_NOT_NULL(strstr(reader.error, "pcapng"));
    put32(bytes, 0x11223344, false);
    TEST_ASSERT_FALSE(pcap_open(bytes, sizeof bytes, &reader));
    file_header(bytes, true);
    bytes[4] = 3;
    TEST_ASSERT_FALSE(pcap_open(bytes, sizeof bytes, &reader));
    file_header(bytes, false);
    bytes[5] = 3;
    TEST_ASSERT_FALSE(pcap_open(bytes, sizeof bytes, &reader));
    file_header(bytes, true);
    bytes[20] = 101;
    TEST_ASSERT_FALSE(pcap_open(bytes, sizeof bytes, &reader));
}

static void test_pcap_truncated_records(void)
{
    uint8_t bytes[42] = {0};
    file_header(bytes, true);
    put32(bytes + 32, 2, true);
    put32(bytes + 36, 2, true);
    pcap_reader reader;
    pcap_record record;
    for (size_t n = 25; n < 42; ++n) {
        TEST_ASSERT_TRUE(pcap_open(bytes, n, &reader));
        TEST_ASSERT_EQUAL_INT(-1, pcap_next(&reader, &record));
    }
    put32(bytes + 32, UINT32_MAX, true);
    TEST_ASSERT_TRUE(pcap_open(bytes, sizeof bytes, &reader));
    TEST_ASSERT_EQUAL_INT(-1, pcap_next(&reader, &record));
    TEST_ASSERT_NOT_NULL(strstr(reader.error, "exceeds"));
    put32(bytes + 36, UINT32_MAX, true);
    TEST_ASSERT_TRUE(pcap_open(bytes, sizeof bytes, &reader));
    TEST_ASSERT_EQUAL_INT(-1, pcap_next(&reader, &record));
    TEST_ASSERT_NOT_NULL(strstr(reader.error, "data"));
    /* An empty record is legal and still advances by its record header. */
    put32(bytes + 32, 0, true);
    TEST_ASSERT_TRUE(pcap_open(bytes, 40, &reader));
    TEST_ASSERT_EQUAL_INT(1, pcap_next(&reader, &record));
    TEST_ASSERT_EQUAL_INT(0, pcap_next(&reader, &record));
}

static void test_ethernet_and_arp(void)
{
    uint8_t bytes[42] = {0};
    put16(bytes + 12, 0x0806);
    ethernet_header eth;
    TEST_ASSERT_FALSE(parse_ethernet(bytes, 13, &eth));
    TEST_ASSERT_TRUE(parse_ethernet(bytes, 14, &eth));
    TEST_ASSERT_EQUAL_HEX16(0x0806, eth.type);
    uint8_t *arp = bytes + 14;
    put16(arp, 1);
    put16(arp + 2, 0x0800);
    arp[4] = 6;
    arp[5] = 4;
    put16(arp + 6, 1);
    memcpy(arp + 8, "\x00\x22\x5f\x4d\x5e\x6f", 6);
    memcpy(arp + 14, "\x44\x55\x02\x65", 4);
    memcpy(arp + 24, "\x44\x55\x02\x01", 4);
    arp_header h;
    TEST_ASSERT_FALSE(parse_arp(arp, 27, &h));
    TEST_ASSERT_TRUE(parse_arp(arp, 28, &h));
    TEST_ASSERT_EQUAL_UINT16(1, h.opcode);
    TEST_ASSERT_EQUAL_MEMORY(arp + 8, h.sender_mac, 6);
    TEST_ASSERT_EQUAL_MEMORY(arp + 14, h.sender_ip, 4);
    TEST_ASSERT_EQUAL_MEMORY(arp + 24, h.target_ip, 4);
    const size_t invalid[] = {1, 2, 4, 5};
    for (size_t i = 0; i < 4; ++i) {
        arp[invalid[i]] ^= 1;
        TEST_ASSERT_FALSE(parse_arp(arp, 28, &h));
        arp[invalid[i]] ^= 1;
    }
    decoded_frame decoded;
    decode_frame(bytes, 42, 42, &decoded);
    TEST_ASSERT_EQUAL_STRING("ARP request who-has 68.85.2.1 tell 68.85.2.101", decoded.description);
    put16(arp + 6, 2);
    decode_frame(bytes, 42, 42, &decoded);
    TEST_ASSERT_EQUAL_STRING("ARP reply 68.85.2.101 is-at 00:22:5f:4d:5e:6f", decoded.description);
    put16(arp + 6, 3);
    decode_frame(bytes, 42, 42, &decoded);
    TEST_ASSERT_EQUAL_STRING("ARP op=3", decoded.description);
}

static void test_ipv4_validation(void)
{
    uint8_t bytes[60] = {0};
    bytes[0] = 0x45;
    put16(bytes + 2, 20);
    bytes[9] = 17;
    memcpy(bytes + 12, "\x0a\x00\x00\x01\x0a\x00\x00\x02", 8);
    ipv4_header ip;
    TEST_ASSERT_FALSE(parse_ipv4(bytes, 19, false, &ip));
    bytes[0] = 0x65;
    TEST_ASSERT_FALSE(parse_ipv4(bytes, 20, false, &ip));
    bytes[0] = 0x44;
    TEST_ASSERT_FALSE(parse_ipv4(bytes, 20, false, &ip));
    bytes[0] = 0x46;
    TEST_ASSERT_FALSE(parse_ipv4(bytes, 20, true, &ip));
    TEST_ASSERT_FALSE(parse_ipv4(bytes, 24, false, &ip));
    put16(bytes + 2, 60);
    TEST_ASSERT_FALSE(parse_ipv4(bytes, 24, false, &ip));
    TEST_ASSERT_TRUE(parse_ipv4(bytes, 24, true, &ip));
    TEST_ASSERT_EQUAL_UINT64(24, ip.header_length);
    TEST_ASSERT_EQUAL_UINT64(24, ip.captured_length);
    TEST_ASSERT_TRUE(parse_ipv4(bytes, 60, false, &ip));
    TEST_ASSERT_EQUAL_UINT64(60, ip.captured_length);
    put16(bytes + 2, 24);
    TEST_ASSERT_TRUE(parse_ipv4(bytes, 60, false, &ip));
    TEST_ASSERT_EQUAL_UINT64(24, ip.captured_length);
    TEST_ASSERT_EQUAL_UINT8(17, ip.protocol);
    TEST_ASSERT_EQUAL_MEMORY(bytes + 12, ip.source, 4);
    TEST_ASSERT_EQUAL_MEMORY(bytes + 16, ip.destination, 4);
}

static void test_tcp_and_udp_validation(void)
{
    uint8_t bytes[24] = {0};
    put16(bytes, 49152);
    put16(bytes + 2, 80);
    put32(bytes + 4, 3127851020U, false);
    put32(bytes + 8, 2215467233U, false);
    bytes[12] = 0x50;
    bytes[13] = 0x12;
    put16(bytes + 14, 64240);
    tcp_header tcp;
    TEST_ASSERT_FALSE(parse_tcp(bytes, 19, &tcp));
    bytes[12] = 0x40;
    TEST_ASSERT_FALSE(parse_tcp(bytes, 20, &tcp));
    bytes[12] = 0x60;
    TEST_ASSERT_FALSE(parse_tcp(bytes, 20, &tcp));
    TEST_ASSERT_TRUE(parse_tcp(bytes, sizeof bytes, &tcp));
    TEST_ASSERT_EQUAL_UINT64(24, tcp.header_length);
    TEST_ASSERT_EQUAL_UINT16(49152, tcp.source_port);
    TEST_ASSERT_EQUAL_UINT16(80, tcp.destination_port);
    TEST_ASSERT_EQUAL_UINT32(3127851020U, tcp.sequence);
    TEST_ASSERT_EQUAL_UINT32(2215467233U, tcp.acknowledgment);
    TEST_ASSERT_EQUAL_UINT16(64240, tcp.window);
    TEST_ASSERT_EQUAL_HEX8(0x12, tcp.flags);
    udp_header udp;
    TEST_ASSERT_FALSE(parse_udp(bytes, 7, 8, &udp));
    put16(bytes + 4, 7);
    TEST_ASSERT_FALSE(parse_udp(bytes, 8, 8, &udp));
    put16(bytes + 4, 9);
    TEST_ASSERT_FALSE(parse_udp(bytes, 8, 8, &udp));
    TEST_ASSERT_TRUE(parse_udp(bytes, 8, 9, &udp));
    TEST_ASSERT_EQUAL_UINT16(49152, udp.source_port);
    TEST_ASSERT_EQUAL_UINT16(80, udp.destination_port);
    TEST_ASSERT_EQUAL_UINT16(9, udp.length);
}

static void test_checksums_and_formatting(void)
{
    const uint8_t odd[] = {0x00, 0x01, 0xf2, 0x03, 0xf4};
    const uint8_t carries[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    const uint8_t final_carry[] = {0xff, 0xff, 0xff};
    TEST_ASSERT_EQUAL_HEX16(0x19fa, internet_checksum(odd, sizeof odd));
    TEST_ASSERT_EQUAL_HEX16(0x00ff, internet_checksum(carries, sizeof carries));
    TEST_ASSERT_EQUAL_HEX16(0x00ff, internet_checksum(final_carry, sizeof final_carry));
    TEST_ASSERT_EQUAL_HEX16(0xffff, internet_checksum(NULL, 0));
    uint8_t source[] = {192, 0, 2, 1}, destination[] = {198, 51, 100, 2};
    uint8_t udp[] = {0x04, 0xd2, 0x00, 0x35, 0x00, 0x09, 0x00, 0x00, 0x78};
    /* Independently known checksum of this pseudo header and one-byte payload. */
    TEST_ASSERT_EQUAL_HEX16(0x969d, transport_checksum(source, destination, 17, udp, sizeof udp));
    put16(udp + 6, 0x969d);
    TEST_ASSERT_EQUAL_HEX16(0, transport_checksum(source, destination, 17, udp, sizeof udp));
    char ip[16], mac[18], flags[9];
    const uint8_t max_ip[] = {255, 255, 255, 255};
    const uint8_t address[] = {0, 0x22, 0x5f, 0x4d, 0x5e, 0x6f};
    format_ip(max_ip, ip);
    TEST_ASSERT_EQUAL_STRING("255.255.255.255", ip);
    format_mac(address, mac);
    TEST_ASSERT_EQUAL_STRING("00:22:5f:4d:5e:6f", mac);
    format_flags(0, flags);
    TEST_ASSERT_EQUAL_STRING("none", flags);
    format_flags(255, flags);
    TEST_ASSERT_EQUAL_STRING("FSRPUEW.", flags);
    format_flags(0x12, flags);
    TEST_ASSERT_EQUAL_STRING("S.", flags);
    format_flags(0x10, flags);
    TEST_ASSERT_EQUAL_STRING(".", flags);
}

/* A complete Ethernet/IPv4 packet, with IP and transport options available. */
static size_t packet(uint8_t *bytes, uint8_t protocol, size_t ihl, size_t thl, size_t payload)
{
    size_t length = 14 + ihl + thl + payload;
    memset(bytes, 0, 160);
    put16(bytes + 12, 0x0800);
    uint8_t *ip = bytes + 14;
    ip[0] = (uint8_t)(0x40 | ihl / 4);
    put16(ip + 2, (uint16_t)(ihl + thl + payload));
    ip[8] = 64;
    ip[9] = protocol;
    memcpy(ip + 12, "\x0a\x00\x00\x01\x0a\x00\x00\x02", 8);
    put16(ip + 10, internet_checksum(ip, ihl));
    uint8_t *transport = ip + ihl;
    put16(transport, 5000);
    put16(transport + 2, 80);
    if (protocol == 6) {
        transport[12] = (uint8_t)(thl / 4 * 16);
        transport[13] = 2;
        put16(transport + 14, 1024);
    } else
        put16(transport + 4, (uint16_t)(thl + payload));
    put16(transport + (protocol == 6 ? 16 : 6),
          transport_checksum(ip + 12, ip + 16, protocol, transport, thl + payload));
    return length;
}

static void test_decode_options_padding_and_partial(void)
{
    uint8_t bytes[160];
    decoded_frame frame;
    size_t n = packet(bytes, 6, 24, 24, 3);
    decode_frame(bytes, n, (uint32_t)n, &frame);
    TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=0 ack=0 win=1024 len=3 cksum=ok", frame.description);
    TEST_ASSERT_TRUE(frame.has_flow);
    bytes[n - 1] ^= 1;
    decode_frame(bytes, n, (uint32_t)n, &frame);
    TEST_ASSERT_NOT_NULL(strstr(frame.description, "cksum=bad"));
    decode_frame(bytes, n - 2, (uint32_t)n, &frame);
    TEST_ASSERT_NOT_NULL(strstr(frame.description, "len=3 cksum=partial"));
    n = packet(bytes, 6, 20, 20, 0);
    memset(bytes + n, 0xff, 6);
    decode_frame(bytes, 60, 60, &frame);
    TEST_ASSERT_NOT_NULL(strstr(frame.description, "len=0 cksum=ok"));
    /* Ethernet padding cannot supply a TCP header outside the IP datagram. */
    put16(bytes + 16, 30);
    bytes[24] = bytes[25] = 0;
    put16(bytes + 24, internet_checksum(bytes + 14, 20));
    decode_frame(bytes, 60, 60, &frame);
    TEST_ASSERT_EQUAL_STRING("malformed TCP", frame.description);
    n = packet(bytes, 17, 24, 8, 3);
    decode_frame(bytes, n, (uint32_t)n, &frame);
    TEST_ASSERT_NOT_NULL(strstr(frame.description, "len=3 cksum=ok"));
    bytes[n - 1] ^= 1;
    decode_frame(bytes, n, (uint32_t)n, &frame);
    TEST_ASSERT_NOT_NULL(strstr(frame.description, "cksum=bad"));
    decode_frame(bytes, n - 1, (uint32_t)n, &frame);
    TEST_ASSERT_NOT_NULL(strstr(frame.description, "cksum=partial"));
    put16(bytes + 14 + 24 + 6, 0);
    decode_frame(bytes, n, (uint32_t)n, &frame);
    TEST_ASSERT_NOT_NULL(strstr(frame.description, "cksum=none"));
    decode_frame(bytes, n - 1, (uint32_t)n, &frame);
    TEST_ASSERT_NOT_NULL(strstr(frame.description, "cksum=none"));
    /* UDP's own length, rather than trailing IP payload, bounds its checksum. */
    n = packet(bytes, 17, 20, 8, 0);
    put16(bytes + 16, 32);
    bytes[24] = bytes[25] = 0;
    put16(bytes + 24, internet_checksum(bytes + 14, 20));
    memset(bytes + n, 0xff, 4);
    decode_frame(bytes, n + 4, (uint32_t)n + 4, &frame);
    TEST_ASSERT_NOT_NULL(strstr(frame.description, "len=0 cksum=ok"));
}

static void test_flow_directions_and_keys(void)
{
    flow_table table = {0};
    decoded_frame frame = {.has_flow = false};
    TEST_ASSERT_TRUE(flow_record(&table, &frame, 100));
    TEST_ASSERT_NULL(table.head);
    frame = (decoded_frame){.has_flow = true, .protocol = 6,
        .source = {10, 0, 0, 1}, .destination = {10, 0, 0, 2},
        .source_port = 1000, .destination_port = 80};
    TEST_ASSERT_TRUE(flow_record(&table, &frame, 54));
    TEST_ASSERT_TRUE(flow_record(&table, &frame, 60));
    decoded_frame reverse = frame;
    memcpy(reverse.source, frame.destination, 4);
    memcpy(reverse.destination, frame.source, 4);
    reverse.source_port = 80;
    reverse.destination_port = 1000;
    TEST_ASSERT_TRUE(flow_record(&table, &reverse, 60));
    TEST_ASSERT_EQUAL_UINT64(3, table.head->packets);
    TEST_ASSERT_EQUAL_UINT64(174, table.head->bytes);
    TEST_ASSERT_EQUAL_UINT16(1000, table.head->source_port);
    /* Each individual endpoint field and protocol participates in the key. */
    for (int variant = 0; variant < 9; ++variant) {
        decoded_frame other = variant >= 5 ? reverse : frame;
        switch (variant) {
        case 0: other.protocol = 17; break;
        case 1: ++other.source_port; break;
        case 2: ++other.destination_port; break;
        case 3: ++other.source[3]; break;
        case 4: ++other.destination[3]; break;
        case 5: ++other.destination_port; break;
        case 6: ++other.source_port; break;
        case 7: ++other.source[3]; break;
        case 8: ++other.destination[3]; break;
        }
        TEST_ASSERT_TRUE(flow_record(&table, &other, UINT32_MAX));
    }
    size_t count = 0;
    for (flow *entry = table.head; entry; entry = entry->next)
        ++count;
    TEST_ASSERT_EQUAL_UINT64(6, count);
    TEST_ASSERT_TRUE(flow_record(&table, &frame, UINT32_MAX));
    TEST_ASSERT_TRUE(flow_record(&table, &frame, UINT32_MAX));
    TEST_ASSERT_EQUAL_UINT64(UINT64_C(8589934764), table.head->bytes);
    flow_destroy(&table);
    TEST_ASSERT_NULL(table.head);
    TEST_ASSERT_NULL(table.tail);
    flow_destroy(&table);
}

static void test_report_malformed_fixture(void)
{
    size_t length, expected_length;
    uint8_t *bytes = load("malformed.pcap", &length);
    uint8_t *expected = load("malformed.txt", &expected_length);
    char *diagnostic;
    char *actual = run_report(bytes, length, false, 0, &diagnostic);
    TEST_ASSERT_EQUAL_STRING((char *)expected, actual);
    TEST_ASSERT_EQUAL_STRING("", diagnostic);
    free(actual);
    free(diagnostic);
    free(expected);
    free(bytes);
}

static void test_report_supplied_captures(void)
{
    const char *names[] = {"day-in-the-life.pcap", "day-in-the-life-be.pcap", "snaplen.pcap"};
    const char *summary =
        "UDP 0.0.0.0:68 <> 255.255.255.255:67 packets=2 bytes=684\n"
        "UDP 68.85.2.1:67 <> 255.255.255.255:68 packets=2 bytes=684\n"
        "UDP 68.85.2.101:51334 <> 68.87.71.226:53 packets=2 bytes=164\n"
        "TCP 68.85.2.101:49152 <> 64.233.169.105:80 packets=13 bytes=4403\n"
        "UDP 68.85.2.101:41337 <> 64.233.169.105:33434 packets=1 bytes=82\n";
    char *baseline = NULL;
    for (size_t i = 0; i < 3; ++i) {
        size_t length;
        uint8_t *bytes = load(names[i], &length);
        char *diagnostic;
        char *actual = run_report(bytes, length, false, 0, &diagnostic);
        TEST_ASSERT_EQUAL_STRING("", diagnostic);
        if (i == 0) {
            baseline = actual;
            TEST_ASSERT_NOT_NULL(strstr(actual, "15 0.097004 TCP"));
            TEST_ASSERT_NOT_NULL(strstr(actual, "len=1460 cksum=bad"));
        } else if (i == 1)
            TEST_ASSERT_EQUAL_STRING(baseline, actual);
        else
            TEST_ASSERT_NOT_NULL(strstr(actual, "len=1460 cksum=partial"));
        if (i != 0)
            free(actual);
        free(diagnostic);
        actual = run_report(bytes, length, true, 0, &diagnostic);
        TEST_ASSERT_EQUAL_STRING(summary, actual);
        TEST_ASSERT_EQUAL_STRING("", diagnostic);
        free(actual);
        free(diagnostic);
        free(bytes);
    }
    free(baseline);
}

static void test_report_truncated_and_invalid(void)
{
    size_t length;
    uint8_t *bytes = load("truncated.pcap", &length);
    char *diagnostic;
    char *actual = run_report(bytes, length, false, 2, &diagnostic);
    TEST_ASSERT_NOT_NULL(strstr(actual, "12 0.068512 TCP"));
    TEST_ASSERT_NULL(strstr(actual, "13 "));
    TEST_ASSERT_NULL(strstr(actual, "packets="));
    TEST_ASSERT_EQUAL_STRING("frame 13: incomplete pcap record data\n", diagnostic);
    free(actual);
    free(diagnostic);
    actual = run_report(bytes, length, true, 2, &diagnostic);
    TEST_ASSERT_EQUAL_STRING("", actual);
    TEST_ASSERT_NOT_NULL(strstr(diagnostic, "frame 13"));
    free(actual);
    free(diagnostic);
    free(bytes);
    uint8_t header[24];
    file_header(header, true);
    actual = run_report(header, 7, false, 2, &diagnostic);
    TEST_ASSERT_EQUAL_STRING("", actual);
    TEST_ASSERT_EQUAL_STRING("frame 1: incomplete pcap file header\n", diagnostic);
    free(actual);
    free(diagnostic);
    actual = run_report(header, sizeof header, false, 0, &diagnostic);
    TEST_ASSERT_EQUAL_STRING("\n", actual);
    TEST_ASSERT_EQUAL_STRING("", diagnostic);
    free(actual);
    free(diagnostic);
    actual = run_report(header, sizeof header, true, 0, &diagnostic);
    TEST_ASSERT_EQUAL_STRING("", actual);
    free(actual);
    free(diagnostic);
}

static void test_report_negative_time_and_write_failure(void)
{
    uint8_t bytes[56] = {0};
    file_header(bytes, true);
    put32(bytes + 24, 10, true);
    put32(bytes + 28, 200000, true);
    put32(bytes + 40, 9, true);
    put32(bytes + 44, 100000, true);
    char *diagnostic;
    char *actual = run_report(bytes, sizeof bytes, false, 0, &diagnostic);
    TEST_ASSERT_EQUAL_STRING("1 0.000000 malformed Ethernet\n2 -1.100000 malformed Ethernet\n\n", actual);
    free(actual);
    free(diagnostic);
    FILE *out = fopen("/dev/full", "w"), *err = tmpfile();
    TEST_ASSERT_NOT_NULL(out);
    TEST_ASSERT_NOT_NULL(err);
    TEST_ASSERT_EQUAL_INT(0, setvbuf(out, NULL, _IONBF, 0));
    TEST_ASSERT_EQUAL_INT(2, report_capture(bytes, sizeof bytes, false, out, err));
    diagnostic = slurp(err);
    TEST_ASSERT_NOT_NULL(strstr(diagnostic, "cannot write report"));
    free(diagnostic);
    fclose(out);
    fclose(err);
}

static void test_flow_and_report_allocation_failure(void)
{
    flow_table table = {0};
    decoded_frame frame = {.has_flow = true, .protocol = 6};
    fail_calloc_after = 1;
    TEST_ASSERT_FALSE(flow_record(&table, &frame, 54));
    TEST_ASSERT_NULL(table.head);
    TEST_ASSERT_NULL(table.tail);
    size_t length;
    uint8_t *bytes = load("day-in-the-life.pcap", &length);
    /* Failing the second flow allocation also tests cleanup of the first. */
    fail_calloc_after = 2;
    char *diagnostic;
    char *actual = run_report(bytes, length, false, 2, &diagnostic);
    TEST_ASSERT_NOT_NULL(strstr(actual, "1 0.000000 UDP"));
    TEST_ASSERT_NULL(strstr(actual, "packets="));
    TEST_ASSERT_EQUAL_STRING("frame 2: cannot allocate flow table\n", diagnostic);
    free(actual);
    free(diagnostic);
    free(bytes);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_pcap_byte_orders_and_records);
    RUN_TEST(test_pcap_invalid_headers);
    RUN_TEST(test_pcap_truncated_records);
    RUN_TEST(test_ethernet_and_arp);
    RUN_TEST(test_ipv4_validation);
    RUN_TEST(test_tcp_and_udp_validation);
    RUN_TEST(test_checksums_and_formatting);
    RUN_TEST(test_decode_options_padding_and_partial);
    RUN_TEST(test_flow_directions_and_keys);
    RUN_TEST(test_report_malformed_fixture);
    RUN_TEST(test_report_supplied_captures);
    RUN_TEST(test_report_truncated_and_invalid);
    RUN_TEST(test_report_negative_time_and_write_failure);
    RUN_TEST(test_flow_and_report_allocation_failure);
    return UNITY_END();
}

```


## scripts Files


---

## End of Report

SHA-256 Hash of the report: c971d1f39e9fadc91913b67c0122b677446bc06af390943cc65a372993a6d4f3

Do not edit the generated report. Any changes will be reported as academic dishonesty
---
## GitHub Info
- GitHub repo name: Davisgrmn/cs425-p4
- The repository visibility is public.
- The workflow was triggered by Davisgrmn
