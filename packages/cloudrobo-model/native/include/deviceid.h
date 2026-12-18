/*
 * CloudRobo Edge DeviceID Collector (shared source for libdeviceid.a,
 * collect_deviceid, and privileged deviceid-helper).
 */
#ifndef CLOUDROBO_DEVICEID_H
#define CLOUDROBO_DEVICEID_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DEVICEID_HEX_LEN 64
#define DEVICEID_BUF_LEN 65

#define DEVICEID_OK                0
#define DEVICEID_ERR_INVALID_ARG   1
#define DEVICEID_ERR_NO_UNIQUE_HW  2  /* Hard fail: no hardware-unique factor readable */

typedef struct {
    int  has_product_uuid;
    int  has_board_serial;
    int  has_product_serial;
    int  has_disk_serial;
    int  has_mac;
    int  has_cpu_info;
    char device_id_hex[DEVICEID_BUF_LEN];
} deviceid_report_t;

/*
 * Collect normalized hardware factors and compute SHA-256 64-char lowercase hex.
 * NEVER degrades silently: returns DEVICEID_ERR_NO_UNIQUE_HW (2) if none of the
 * hardware-unique factors (product_uuid, board_serial, product_serial, disk_serial)
 * are readable.
 */
int deviceid_collect(deviceid_report_t *out_report);

#ifdef __cplusplus
}
#endif

#endif /* CLOUDROBO_DEVICEID_H */
