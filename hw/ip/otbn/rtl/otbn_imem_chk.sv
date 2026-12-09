// Copyright lowRISC contributors (OpenTitan project).
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

/**
 * IMEM digest check for executions started with a sensitive key
 *
 * If an execution starts while the keymgr indicates a sensitive key and EXP_IMEM_DIGEST_SKIP is not
 * kMultiBitBool4True, this module computes the SHA3-256 digest of the first EXP_IMEM_DIGEST_LEN
 * words of IMEM over the KMAC app interface of OTBN and compares it against EXP_IMEM_DIGEST. The
 * start/stop control of the core starts the execution and reseeds the URND first. It then requests
 * the check through req_i and does not fetch the first instruction before exec_allowed_o allows it,
 * which happens once the check has passed. A failed check raises an error and the execution is
 * never allowed.
 *
 * In all other cases exec_allowed_o allows the execution when it starts.
 *
 * While the check runs, this module owns the core side of the IMEM port and the KMAC app interface.
 */
module otbn_imem_chk #(
  parameter int ImemSizeByte = 4096,

  localparam int ImemSizeWords  = ImemSizeByte / 4,
  localparam int ImemIndexWidth = prim_util_pkg::vbits(ImemSizeWords)
) (
  input  logic clk_i,
  input  logic rst_ni,

  // Start of an execution from the operation control.
  input  logic start_i,
  // The start/stop control of the core requests the check once the URND is reseeded. The check
  // does not use IMEM or KMAC before.
  input  logic req_i,
  // kMultiBitBool4True if the core may execute instructions: once the check of the current
  // execution has passed, or when it starts if it needs no check.
  output prim_mubi_pkg::mubi4_t exec_allowed_o,

  // Sensitive key indicator from the keymgr, sampled when an execution starts.
  input  prim_mubi_pkg::mubi4_t sensitive_key_i,

  // Configuration from the registers. The length and the skip are sampled when the check starts.
  input  logic [7:0][31:0]      exp_digest_i,
  input  logic [12:0]           exp_len_i,
  input  prim_mubi_pkg::mubi4_t skip_i,

  // OTBN is locking. The check ends without an error and does not allow the execution.
  input  logic locking_i,

  // Core side of the IMEM port. Only used while busy_o is set.
  output logic                      imem_req_o,
  output logic [ImemIndexWidth-1:0] imem_index_o,
  input  logic [38:0]               imem_rdata_i,
  input  logic                      imem_rvalid_i,

  // KMAC app interface. Only used while busy_o is set.
  output kmac_pkg::app_req_t app_req_o,
  input  kmac_pkg::app_rsp_t app_rsp_i,

  // The KMAC app interface of the core has no session open.
  input  logic core_kmac_idle_i,

  // The check is running or terminating its KMAC session.
  output logic busy_o,
  // The check failed: digest mismatch, IMEM integrity error, KMAC error or early KMAC finish.
  output logic err_o,
  // The FSM or a counter of the check is corrupt.
  output logic state_err_o
);

  import prim_mubi_pkg::*;

  // Encoding generated at commit 9e3b5fcdef using Python 3.14.4 with:
  // $ ./util/design/sparse-fsm-encode.py --language=sv \
  //     --seed 1209202612 --distance 3 --states 12 --bits 8
  //
  // Hamming distance histogram:
  //
  //  0: --
  //  1: --
  //  2: --
  //  3: ||||||||||||| (25.76%)
  //  4: |||||||||||||||||||| (39.39%)
  //  5: |||||||||||| (24.24%)
  //  6: ||| (7.58%)
  //  7: | (3.03%)
  //  8: --
  //
  // Minimum Hamming distance: 3
  // Maximum Hamming distance: 7
  // Minimum Hamming weight: 1
  // Maximum Hamming weight: 6
  //
  localparam int ImemChkStateWidth = 8;
  typedef enum logic [ImemChkStateWidth-1:0] {
    ImemChkIdle          = 8'b01111011,
    ImemChkWaitKmacIf    = 8'b11010111,
    ImemChkSendCfg       = 8'b10101111,
    ImemChkReadLo        = 8'b00100101,
    ImemChkReadHi        = 8'b10100010,
    ImemChkReadWait      = 8'b10111000,
    ImemChkSendMsg       = 8'b00011111,
    ImemChkProcess       = 8'b01011100,
    ImemChkReceive       = 8'b11001001,
    ImemChkTerminate     = 8'b00001000,
    ImemChkWaitFinish    = 8'b10010001,
    ImemChkTerminalError = 8'b00010010
  } imem_chk_state_e;

  // Number of IMEM words that are hashed. A length beyond the IMEM covers the whole IMEM.
  localparam int LenWidth = ImemIndexWidth + 1;

  logic [LenWidth-1:0] len_d, len_q;
  logic                chk_required;
  logic                set_passed;

  imem_chk_state_e state_d, state_q;
  logic            fsm_state_error;

  // The check is required if the execution starts with a sensitive key and the skip is not set.
  // An invalid skip value does not skip the check. A start that arrives together with a lock does
  // not start a check, the core ignores it as it sees the same lock.
  assign chk_required = start_i && !locking_i &&
                        mubi4_test_true_loose(sensitive_key_i) &&
                        !mubi4_test_true_strict(skip_i);

  logic len_exceeds_imem;
  assign len_exceeds_imem = 32'(exp_len_i) >= 32'(ImemSizeWords);

  assign len_d = (chk_required && len_exceeds_imem) ? LenWidth'(ImemSizeWords) :
                 chk_required                       ? LenWidth'(exp_len_i)     :
                                                      len_q;

  always_ff @(posedge clk_i or negedge rst_ni) begin
    if (!rst_ni) begin
      len_q <= '0;
    end else begin
      len_q <= len_d;
    end
  end

  always_comb begin
    state_d         = state_q;
    set_passed      = 1'b0;
    fsm_state_error = 1'b0;

    unique case (state_q)
      ImemChkIdle: begin
        if (chk_required) begin
          state_d = ImemChkWaitKmacIf;
        end
      end
      ImemChkWaitKmacIf: begin
        // Wait for the request of the start/stop control and for any session of OTBN SW to be
        // terminated before opening our own session.
        if (locking_i) begin
          state_d = ImemChkIdle;
        end else if (req_i && core_kmac_idle_i) begin
          state_d = ImemChkSendCfg;
        end
      end
      ImemChkTerminalError: begin
        state_d         = ImemChkTerminalError;
        fsm_state_error = 1'b1;
      end
      default: begin
        state_d = ImemChkTerminalError;
      end
    endcase
  end

  // SEC_CM: IMEM_CHK.FSM.SPARSE
  `PRIM_FLOP_SPARSE_FSM(u_state_regs, state_d, state_q, imem_chk_state_e, ImemChkIdle)

  assign busy_o = state_q != ImemChkIdle;

  // The execution is allowed when it starts if it needs no check, and once the check has passed
  // otherwise. A check that fails or is ended by a lock never allows it.
  mubi4_t exec_allowed_d, exec_allowed_q;

  assign exec_allowed_d = chk_required ? MuBi4False :
                          start_i      ? MuBi4True  :
                          set_passed   ? MuBi4True  :
                                         exec_allowed_q;

  prim_mubi4_sender #(
    .AsyncOn   (1'b1),
    .ResetValue(MuBi4False)
  ) u_exec_allowed_flop (
    .clk_i,
    .rst_ni,
    .mubi_i(exec_allowed_d),
    .mubi_o(exec_allowed_q)
  );

  assign exec_allowed_o = exec_allowed_q;

  // The IMEM read, the KMAC session and the comparison are added in the following commits.
  assign imem_req_o   = 1'b0;
  assign imem_index_o = '0;
  assign app_req_o    = kmac_pkg::APP_REQ_DEFAULT;
  assign err_o        = 1'b0;
  assign state_err_o  = fsm_state_error;

  logic unused_signals;
  assign unused_signals = ^{exp_digest_i, imem_rdata_i, imem_rvalid_i, app_rsp_i, len_q};

  `ASSERT(ImemChkNoExecWhileBusy_A, busy_o |-> mubi4_test_false_strict(exec_allowed_o))

endmodule
