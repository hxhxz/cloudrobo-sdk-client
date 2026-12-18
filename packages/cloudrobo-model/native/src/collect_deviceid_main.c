/*
 * collect_deviceid: Ops/provisioning tool sharing deviceid.c.
 * Usage: collect_deviceid [--out /path/to/device_id.txt]
 * Exit codes: 0 = success, 1 = usage/IO error, 2 = no hardware-unique factor readable.
 */
#include "deviceid.h"

#include <stdio.h>
#include <string.h>

static void print_factors(const deviceid_report_t *r, FILE *stream) {
    fprintf(stream, "Factors:\n");
    fprintf(stream, "  product_uuid  : %s\n", r->has_product_uuid ? "OK" : "UNAVAILABLE");
    fprintf(stream, "  board_serial  : %s\n", r->has_board_serial ? "OK" : "UNAVAILABLE");
    fprintf(stream, "  product_serial: %s\n", r->has_product_serial ? "OK" : "UNAVAILABLE");
    fprintf(stream, "  disk_serial   : %s\n", r->has_disk_serial ? "OK" : "UNAVAILABLE");
    fprintf(stream, "  mac           : %s\n", r->has_mac ? "OK" : "UNAVAILABLE");
    fprintf(stream, "  cpu (weak)    : %s\n", r->has_cpu_info ? "OK" : "UNAVAILABLE");
}

int main(int argc, char **argv) {
    const char *out_path = NULL;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            fprintf(stdout, "Usage: collect_deviceid [--out device_id.txt]\n");
            return 0;
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            return 1;
        }
    }

    deviceid_report_t report;
    int rc = deviceid_collect(&report);
    print_factors(&report, stderr);
    if (rc == DEVICEID_ERR_NO_UNIQUE_HW) {
        fprintf(stderr, "ERROR: No hardware-unique factor readable (run with sudo or CAP_DAC_READ_SEARCH).\n");
        return 2;
    }
    if (rc != DEVICEID_OK) {
        fprintf(stderr, "ERROR: Failed to collect DeviceID (rc=%d).\n", rc);
        return 1;
    }

    if (out_path) {
        FILE *fp = fopen(out_path, "w");
        if (!fp) {
            perror("fopen");
            return 1;
        }
        fprintf(fp, "%s\n", report.device_id_hex);
        fclose(fp);
        fprintf(stderr, "Wrote DeviceID to %s\n", out_path);
    }
    fprintf(stdout, "%s\n", report.device_id_hex);
    return 0;
}
