/*
 * deviceid-helper: Single privileged helper binary (D36).
 * Installed as 0750 root:pilot-proxy with cap_dac_read_search (never setuid).
 * Takes NO arguments and prints ONLY 64 lowercase hex characters to stdout.
 */
#include "deviceid.h"

#include <stdio.h>

int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1) {
        fprintf(stderr, "deviceid-helper accepts no arguments\n");
        return 1;
    }
    deviceid_report_t report;
    int rc = deviceid_collect(&report);
    if (rc == DEVICEID_ERR_NO_UNIQUE_HW) {
        fprintf(stderr, "no hardware-unique factor readable\n");
        return 2;
    }
    if (rc != DEVICEID_OK) {
        return 1;
    }
    fprintf(stdout, "%s\n", report.device_id_hex);
    return 0;
}
