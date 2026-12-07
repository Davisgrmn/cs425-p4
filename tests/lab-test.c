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
