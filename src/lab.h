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
