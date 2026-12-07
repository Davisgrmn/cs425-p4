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
