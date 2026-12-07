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
