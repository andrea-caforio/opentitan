// Copyright lowRISC contributors (OpenTitan project).
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hw/top/dt/otbn.h"
#include "sw/device/lib/base/memory.h"
#include "sw/device/lib/base/mmio.h"
#include "sw/device/lib/base/multibits.h"
#include "sw/device/lib/dif/dif_keymgr_dpe.h"
#include "sw/device/lib/dif/dif_kmac.h"
#include "sw/device/lib/dif/dif_otbn.h"
#include "sw/device/lib/runtime/log.h"
#include "sw/device/lib/testing/keymgr_dpe_testutils.h"
#include "sw/device/lib/testing/otbn_testutils.h"
#include "sw/device/lib/testing/test_framework/check.h"
#include "sw/device/lib/testing/test_framework/ottf_alerts.h"
#include "sw/device/lib/testing/test_framework/ottf_main.h"

#include "hw/top/kmac_regs.h"  // Generated.
#include "hw/top/otbn_regs.h"  // Generated.

/**
 * Tests the IMEM digest check of OTBN.
 *
 * keymgr_dpe indicates a sensitive key to OTBN while it runs an advance or
 * generate operation with OTBN as KDF engine. An OTBN execution started during
 * such an operation first hashes the first EXP_IMEM_DIGEST_LEN words of IMEM
 * with SHA3-256 over the KMAC app interface of OTBN and compares the digest
 * against EXP_IMEM_DIGEST, unless EXP_IMEM_DIGEST_SKIP is kMultiBitBool4True.
 *
 * The expected digest is computed by Ibex with KMAC over the IMEM image of the
 * OTBN app. The test runs the app as KDF engine three times:
 * 1. With the correct digest: the check passes and the keymgr operation
 *    completes.
 * 2. With a corrupted digest but the check skipped: the keymgr operation
 *    completes.
 * 3. With a corrupted digest: the check fails, OTBN raises a fatal
 *    BAD_INTERNAL_STATE error without executing an instruction and locks.
 *    The keymgr operation never completes, so this is the last step.
 *
 * Unlike in keymgr_dpe_otbn_hkdf_smoketest, OTBN is started after the keymgr
 * operation so that the sensitive key is indicated when the execution starts.
 */

static dif_keymgr_dpe_t keymgr_dpe;
static dif_kmac_t kmac;
static dif_otbn_t otbn;

static const dt_otbn_t kOtbnDt = (dt_otbn_t)0;

enum {
  // Number of 32-bit words of a SHA3-256 digest.
  kImemDigestWords = 256 / 32,
};

// OTBN application servicing the keymgr KDF interface. It receives the message
// and returns a fixed response that the host places in DMEM.
OTBN_DECLARE_APP_SYMBOLS(keymgr_test);
OTBN_DECLARE_SYMBOL_ADDR(keymgr_test, response_s0);
OTBN_DECLARE_SYMBOL_ADDR(keymgr_test, response_s1);
static const otbn_app_t kOtbnAppKeymgrTest = OTBN_APP_T_INIT(keymgr_test);
static const otbn_addr_t kOtbnResponseAddrS0 =
    OTBN_ADDR_T_INIT(keymgr_test, response_s0);
static const otbn_addr_t kOtbnResponseAddrS1 =
    OTBN_ADDR_T_INIT(keymgr_test, response_s1);

// Fixed response returned by the OTBN app (512 bits per share).
static const uint8_t kOtbnResponseS0[64] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,  //
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,  //
    0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,  //
    0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,  //
    0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe,  //
    0xfe, 0xed, 0xfa, 0xce, 0x0b, 0xad, 0xf0, 0x0d,  //
    0x13, 0x57, 0x9b, 0xdf, 0x02, 0x46, 0x8a, 0xce,  //
    0xec, 0xa8, 0x64, 0x20, 0xfd, 0xb9, 0x75, 0x31,  //
};
static const uint8_t kOtbnResponseS1[64] = {
    0xa5, 0x5a, 0xc3, 0x3c, 0x96, 0x69, 0xf0, 0x0f,  //
    0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,  //
    0x7e, 0x81, 0x6d, 0x92, 0x5c, 0xa3, 0x4b, 0xb4,  //
    0x3a, 0xc5, 0x29, 0xd6, 0x18, 0xe7, 0x07, 0xf8,  //
    0x55, 0xaa, 0x33, 0xcc, 0x66, 0x99, 0x0f, 0xf0,  //
    0x21, 0x43, 0x65, 0x87, 0xa9, 0xcb, 0xed, 0x0f,  //
    0xb1, 0x6b, 0x00, 0xb5, 0x5e, 0xed, 0xc0, 0xde,  //
    0x8b, 0xad, 0xf0, 0x0d, 0x1c, 0xe0, 0xc0, 0x1a,  //
};

OTTF_DEFINE_TEST_CONFIG();

/**
 * Parameters for advancing a DPE context.
 */
static const dif_keymgr_dpe_advance_params_t kOtbnKdfDpeContext = {
    .binding_value = {0x6b1d93e2, 0x0c4af857, 0xd27e5b19, 0x8f30c6a4,
                      0x45e9172d, 0xb8c06f3e, 0x1a7d42c5, 0xe39b80f6},
    .max_key_version = 0x22,
    .slot_src_sel = kCreatorRootKeyParams.slot_dst_sel,
    .slot_dst_sel = kCreatorRootKeyParams.slot_dst_sel,
    .slot_policy = 9  // 0b1001 Allow children and keygen, erase the parent
};

/**
 * Parameters for generating a SW key from the derived DPE context.
 */
static const dif_keymgr_dpe_generate_params_t kOtbnKdfSwKeyParams = {
    .key_dest = kDifKeymgrDpeKeyDestNone,
    .sideload_key = false,
    .salt = {0x2f8a61d4, 0x93c05e7b, 0x5d14b28f, 0xc6e7093a, 0x71b3fd05,
             0x0e9a4c62, 0xa45f17e8, 0x38d26cb1},
    .version = 0x1,
    .slot_src_sel = kOtbnKdfDpeContext.slot_dst_sel,
};

/**
 * Computes the SHA3-256 digest of the IMEM image of `app` with KMAC.
 */
static void imem_digest_compute(const otbn_app_t *app,
                                uint32_t digest[kImemDigestWords]) {
  dif_kmac_operation_state_t operation_state;
  CHECK_DIF_OK(dif_kmac_mode_sha3_start(&kmac, &operation_state,
                                        kDifKmacModeSha3Len256));
  CHECK_DIF_OK(dif_kmac_absorb(&kmac, &operation_state, app->imem_start,
                               (size_t)(app->imem_end - app->imem_start),
                               NULL));
  CHECK_DIF_OK(dif_kmac_squeeze(&kmac, &operation_state, digest,
                                kImemDigestWords, /*processed=*/NULL,
                                /*capacity=*/NULL));
  CHECK_DIF_OK(dif_kmac_end(&kmac, &operation_state));
  // Leave KMAC idle for the app interfaces.
  CHECK_DIF_OK(dif_kmac_poll_status(&kmac, KMAC_STATUS_SHA3_IDLE_BIT));
}

/**
 * Programs the expected IMEM digest, the number of IMEM words it covers and
 * whether the check is skipped.
 */
static void imem_digest_configure(const uint32_t digest[kImemDigestWords],
                                  uint32_t len_words, bool skip) {
  for (size_t i = 0; i < kImemDigestWords; ++i) {
    mmio_region_write32(
        otbn.base_addr,
        OTBN_EXP_IMEM_DIGEST_0_REG_OFFSET + (ptrdiff_t)(i * sizeof(uint32_t)),
        digest[i]);
  }
  mmio_region_write32(otbn.base_addr, OTBN_EXP_IMEM_DIGEST_LEN_REG_OFFSET,
                      len_words);
  mmio_region_write32(otbn.base_addr, OTBN_EXP_IMEM_DIGEST_SKIP_REG_OFFSET,
                      skip ? kMultiBitBool4True : kMultiBitBool4False);
}

/**
 * Loads the OTBN app and places the fixed response shares in DMEM. The DMEM is
 * wiped after an execution started with a sensitive key, so this is done
 * before every execution.
 */
static void otbn_kdf_app_load(void) {
  CHECK_STATUS_OK(otbn_testutils_load_app(&otbn, kOtbnAppKeymgrTest));
  CHECK_STATUS_OK(otbn_testutils_write_data(
      &otbn, sizeof(kOtbnResponseS0), kOtbnResponseS0, kOtbnResponseAddrS0));
  CHECK_STATUS_OK(otbn_testutils_write_data(
      &otbn, sizeof(kOtbnResponseS1), kOtbnResponseS1, kOtbnResponseAddrS1));
}

/**
 * Generates a SW key with OTBN as KDF engine. The keymgr operation is started
 * first, so OTBN sees the sensitive key when its execution starts.
 */
static void otbn_kdf_generate_start(void) {
  otbn_kdf_app_load();
  CHECK_DIF_OK(dif_keymgr_dpe_generate(&keymgr_dpe, &kOtbnKdfSwKeyParams));
  CHECK_STATUS_OK(otbn_testutils_execute(&otbn));
}

/**
 * Checks that the SW key generated by the keymgr matches the OTBN response.
 */
static void otbn_kdf_sw_key_check(void) {
  // keymgr_dpe outputs the lower 256 bits of each digest share.
  dif_keymgr_dpe_output_t key;
  CHECK_DIF_OK(dif_keymgr_dpe_read_output(&keymgr_dpe, &key));
  CHECK_ARRAYS_EQ((const uint8_t *)key.value[0], kOtbnResponseS0,
                  sizeof(key.value[0]));
  CHECK_ARRAYS_EQ((const uint8_t *)key.value[1], kOtbnResponseS1,
                  sizeof(key.value[1]));
}

bool test_main(void) {
  // Start keymgr_dpe, generating CreatorRootKey into the slot defined by
  // kCreatorRootKeyParams(/sw/device/lib/testing/keymgr_dpe_testutils.h)
  CHECK_STATUS_OK(keymgr_dpe_testutils_startup(&keymgr_dpe, &kmac));
  CHECK_STATUS_OK(keymgr_dpe_testutils_check_state(
      &keymgr_dpe, kDifKeymgrDpeStateAvailable));
  CHECK_DIF_OK(dif_otbn_init_from_dt(kOtbnDt, &otbn));

  const otbn_app_t *app = &kOtbnAppKeymgrTest;
  uint32_t imem_words =
      (uint32_t)(app->imem_end - app->imem_start) / sizeof(uint32_t);
  uint32_t digest[kImemDigestWords];
  imem_digest_compute(app, digest);
  uint32_t bad_digest[kImemDigestWords];
  memcpy(bad_digest, digest, sizeof(bad_digest));
  bad_digest[kImemDigestWords - 1] ^= 1u << 31;

  CHECK_DIF_OK(
      dif_keymgr_dpe_set_kdf_engine(&keymgr_dpe, kDifKeymgrDpeKdfEngineOtbn));

  // 1. Correct digest: derive a DPE context with OTBN as KDF.
  imem_digest_configure(digest, imem_words, /*skip=*/false);
  otbn_kdf_app_load();
  CHECK_DIF_OK(dif_keymgr_dpe_advance_state(&keymgr_dpe, &kOtbnKdfDpeContext));
  CHECK_STATUS_OK(otbn_testutils_execute(&otbn));
  CHECK_STATUS_OK(keymgr_dpe_testutils_wait_for_operation_done(&keymgr_dpe));
  CHECK_STATUS_OK(otbn_testutils_wait_for_done(&otbn, kDifOtbnErrBitsNoError));
  LOG_INFO("IMEM digest check passed with the correct digest");

  // 2. Corrupted digest, check skipped: generate a SW key with OTBN as KDF.
  imem_digest_configure(bad_digest, imem_words, /*skip=*/true);
  otbn_kdf_generate_start();
  CHECK_STATUS_OK(keymgr_dpe_testutils_wait_for_operation_done(&keymgr_dpe));
  CHECK_STATUS_OK(otbn_testutils_wait_for_done(&otbn, kDifOtbnErrBitsNoError));
  otbn_kdf_sw_key_check();
  LOG_INFO("IMEM digest check skipped with a corrupted digest");

  // 3. Corrupted digest: the check fails and OTBN locks. The fatal alert keeps
  // firing until reset, which would keep Ibex in the alert handler IRQ of the
  // OTTF alert catcher. Ignore it there and check FATAL_ALERT_CAUSE instead.
  imem_digest_configure(bad_digest, imem_words, /*skip=*/false);
  CHECK_STATUS_OK(ottf_alerts_ignore_alert(
      dt_otbn_alert_to_alert_id(kOtbnDt, kDtOtbnAlertFatal)));
  otbn_kdf_generate_start();

  dif_otbn_status_t status;
  do {
    CHECK_DIF_OK(dif_otbn_get_status(&otbn, &status));
  } while (status != kDifOtbnStatusLocked);

  dif_otbn_err_bits_t err_bits;
  CHECK_DIF_OK(dif_otbn_get_err_bits(&otbn, &err_bits));
  CHECK(err_bits == kDifOtbnErrBitsBadInternalState,
        "Unexpected ERR_BITS: 0x%08x", err_bits);
  uint32_t fatal_cause =
      mmio_region_read32(otbn.base_addr, OTBN_FATAL_ALERT_CAUSE_REG_OFFSET);
  CHECK(fatal_cause == 1u << OTBN_FATAL_ALERT_CAUSE_BAD_INTERNAL_STATE_BIT,
        "Unexpected FATAL_ALERT_CAUSE: 0x%08x", fatal_cause);
  // The app never ran, so the keymgr still waits for the KDF response.
  dif_keymgr_dpe_status_codes_t keymgr_status;
  CHECK_DIF_OK(dif_keymgr_dpe_get_status_codes(&keymgr_dpe, &keymgr_status));
  CHECK(keymgr_status == 0, "Unexpected keymgr status: 0x%x", keymgr_status);
  LOG_INFO("IMEM digest check failed with a corrupted digest");

  return true;
}
