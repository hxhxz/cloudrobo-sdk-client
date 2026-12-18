/*
 * CloudRobo Edge License Runtime C ABI (wb-driver/1 — standalone .so + .bin)
 *
 * Build & Packaging Requirements for Cloud Compiler/Packer:
 *  1. Baseline: Linux x86_64/aarch64, glibc >= 2.31 (Ubuntu 20.04).
 *  2. Symbol visibility: compile with -fvisibility=hidden and export ONLY wb_*
 *     symbols (or link with -Wl,-Bsymbolic) to avoid HiWb* symbol interposition.
 *  3. Independent whitebox table: device-specific whitebox table is delivered as
 *     a standalone file `lib/device_whitebox.bin` alongside `lib/liblicense_runtime.so`.
 *     Caller reads `lib/device_whitebox.bin` into memory and passes it via
 *     `const wb_table_t *table` (minimum 132 bytes header+body).
 *  4. AEAD & AAD:
 *     - AAD is the UTF-8 bytes of a key-sorted (TreeMap) compact JSON object
 *       containing the 10 fields: asset_id, device_id, encrypted_at, expires_at,
 *       issued_at, robot_id, robot_sn, tenant_id, user_id, version_id.
 *     - k_prime is CRWB v2 binary layout:
 *         65 bytes: "CRWB"(4) | 0x02(1) | nonce(12) | tag(16) | ct(32)
 *       or 109 bytes if optional HiWBPbkdf2Param(44) is appended.
 *     - AES-256-GCM is implemented in this .so (e.g. OpenSSL); verify TAG in
 *       constant time BEFORE returning any memfd, and close all fds on failure.
 *     - Expiry (now >= expires_at) is checked on unseal only (D9 Plan A).
 *  5. Memory hygiene: always wb_zero() DEK, derived K32, and model_key buffers
 *     on both success and error paths; create memfd WITHOUT MFD_CLOEXEC so child
 *     algorithm processes can inherit them via pass_fds.
 */
#ifndef CLOUDROBO_WB_DRIVER_H
#define CLOUDROBO_WB_DRIVER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__GNUC__) || defined(__clang__)
#define WB_EXPORT __attribute__((visibility("default")))
#else
#define WB_EXPORT
#endif

/* Memory view of standalone `lib/device_whitebox.bin` read by pilot-proxy. */
typedef struct {
    const uint8_t *data;
    size_t         len;
} wb_table_t;

/*
 * Return runtime whitebox implementation version string, e.g. "hiwb/1.0.0+wb/1".
 * Used for pre-unseal major version check against wrap.wb_ver.
 */
WB_EXPORT const char *wb_ver(void);

/*
 * PREFERRED ONE-SHOT API (D7):
 * Unseal CRWB v2 wrap_blob using standalone whitebox table (`table`) and
 * device_id_hex (64 lowercase hex chars, NUL-terminated), verify AAD + expiry +
 * GCM tag, decrypt all enc_paths[0..count-1] into memfds (no MFD_CLOEXEC), and
 * wb_zero() all key material before returning.
 *
 * Plaintext model_key NEVER leaves this .so.
 * On failure, all partially created fds are closed and a non-zero code is returned.
 */
WB_EXPORT int wb_unseal_and_load(
    const wb_table_t *table,
    const uint8_t    *aad,
    size_t            aad_len,
    const uint8_t    *k_prime,
    size_t            k_prime_len,
    const char       *device_id_hex,
    const char      **enc_paths,
    size_t            count,
    int              *out_fds);

/*
 * LEGACY COMPATIBILITY APIs:
 * Callers MUST pass a mutable buffer for out_model_key and call wb_zero() immediately.
 */
WB_EXPORT int wb_unseal(
    const wb_table_t *table,
    const uint8_t    *aad,
    size_t            aad_len,
    const uint8_t    *k_prime,
    size_t            k_prime_len,
    const char       *device_id_hex,
    uint8_t           out_model_key[32]);

WB_EXPORT int wb_load_enc(
    const uint8_t model_key[32],
    const char   *enc_path,
    int          *out_fd);

WB_EXPORT void wb_zero(void *p, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* CLOUDROBO_WB_DRIVER_H */
