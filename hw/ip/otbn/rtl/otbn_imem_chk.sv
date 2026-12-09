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

  // Control signals of the FSM.
  logic send_cfg, send_msg, send_process;
  logic read_lo, read_hi, capture_lo, capture_hi;
  logic all_words_read;
  logic hi_valid_d, hi_valid_q;

  always_comb begin
    state_d         = state_q;
    set_passed      = 1'b0;
    fsm_state_error = 1'b0;

    send_cfg     = 1'b0;
    send_msg     = 1'b0;
    send_process = 1'b0;
    read_lo      = 1'b0;
    read_hi      = 1'b0;
    capture_lo   = 1'b0;
    capture_hi   = 1'b0;
    hi_valid_d   = hi_valid_q;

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
      ImemChkSendCfg: begin
        // Open the session with the SHA3-256 configuration. The request must be held until it is
        // accepted, which may take as long as KMAC serves another app or SW.
        send_cfg = 1'b1;
        if (app_rsp_i.req_ready) begin
          state_d = ImemChkReadLo;
        end
      end
      ImemChkReadLo: begin
        // Read the lower word of the next message beat, or end the message phase once all words
        // have been sent. A length of zero hashes the empty message.
        if (all_words_read) begin
          state_d = ImemChkProcess;
        end else begin
          read_lo = 1'b1;
          state_d = ImemChkReadHi;
        end
      end
      ImemChkReadHi: begin
        // The lower word arrives. Read the upper word if there is one, otherwise the beat only
        // carries the lower word.
        capture_lo = 1'b1;
        hi_valid_d = !all_words_read;
        if (all_words_read) begin
          state_d = ImemChkSendMsg;
        end else begin
          read_hi = 1'b1;
          state_d = ImemChkReadWait;
        end
      end
      ImemChkReadWait: begin
        // The upper word arrives.
        capture_hi = 1'b1;
        state_d    = ImemChkSendMsg;
      end
      ImemChkSendMsg: begin
        // Send the message beat and hold it until it is accepted.
        send_msg = 1'b1;
        if (app_rsp_i.req_ready) begin
          state_d = ImemChkReadLo;
        end
      end
      ImemChkProcess: begin
        // End the message phase with an empty last message.
        send_process = 1'b1;
        if (app_rsp_i.req_ready) begin
          state_d = ImemChkReceive;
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

  ///////////////
  // IMEM read //
  ///////////////

  // Counts the IMEM words that have been read. It also provides the index of the next word.
  logic [LenWidth-1:0] word_cnt;
  logic                word_cnt_err;

  prim_count #(
    .Width(LenWidth),
    .PossibleActions(prim_count_pkg::Clr | prim_count_pkg::Incr)
  ) u_word_count (
    .clk_i,
    .rst_ni,
    .clr_i             (chk_required),
    .set_i             (1'b0),
    .set_cnt_i         ('0),
    .incr_en_i         (1'b1),
    .decr_en_i         (1'b0),
    .step_i            (LenWidth'(1)),
    .commit_i          (chk_required || imem_req_o),
    .cnt_o             (word_cnt),
    .cnt_after_commit_o(),
    .err_o             (word_cnt_err)
  );

  assign all_words_read = word_cnt == len_q;

  assign imem_req_o   = read_lo || read_hi;
  assign imem_index_o = word_cnt[ImemIndexWidth-1:0];

  // A read returns its data in the following cycle. Check the integrity of the word as the core
  // does when fetching an instruction. The scrambled memory suppresses rvalid on an integrity
  // error it detects itself, so a missing rvalid is an error too.
  logic [1:0] rdata_intg_err;
  logic       rdata_err;

  prim_secded_inv_39_32_dec u_rdata_intg_check (
    .data_i    (imem_rdata_i),
    .data_o    (),
    .syndrome_o(),
    .err_o     (rdata_intg_err)
  );

  assign rdata_err = (capture_lo || capture_hi) && (!imem_rvalid_i || |rdata_intg_err);

  // The current message beat. The upper word is only valid if the beat carries two words.
  logic [31:0] msg_lo_q, msg_hi_q;

  always_ff @(posedge clk_i) begin
    if (capture_lo) begin
      msg_lo_q <= imem_rdata_i[31:0];
    end
    if (capture_hi) begin
      msg_hi_q <= imem_rdata_i[31:0];
    end
  end

  logic intg_err_d, intg_err_q;
  assign intg_err_d = chk_required ? 1'b0 : (intg_err_q || rdata_err);

  always_ff @(posedge clk_i or negedge rst_ni) begin
    if (!rst_ni) begin
      hi_valid_q <= 1'b0;
      intg_err_q <= 1'b0;
    end else begin
      hi_valid_q <= hi_valid_d;
      intg_err_q <= intg_err_d;
    end
  end

  //////////////////
  // KMAC request //
  //////////////////

  // SHA3-256 without XOF. The configuration is sent on both shares as otbn_kmac_if does.
  localparam kmac_pkg::app_ses_config_t AppCfgSha3_256 = '{
    prefix_mode: 1'b0,
    mode:        kmac_pkg::AppSHA3,
    kstrength:   sha3_pkg::L256,
    en_xof:      1'b0
  };

  logic [kmac_pkg::MsgWidth-1:0] req_data_s0, req_data_s1;
  logic [kmac_pkg::MsgStrbW-1:0] req_strb;

  // The message is sent in the first share only, the second share is zero. The IMEM contents are
  // not secret. A beat with a single word is the last data beat and has a partial strobe.
  assign req_data_s0 = send_cfg ? kmac_pkg::MsgWidth'(AppCfgSha3_256) : {msg_hi_q, msg_lo_q};
  assign req_data_s1 = send_cfg ? kmac_pkg::MsgWidth'(AppCfgSha3_256) : '0;
  assign req_strb    = !send_msg  ? '0     :
                       hi_valid_q ? 8'hFF :
                                    8'h0F;

  assign app_req_o = '{
    req_valid: send_cfg || send_msg || send_process,
    data_s0:   req_data_s0,
    data_s1:   req_data_s1,
    strb:      req_strb,
    req_last:  send_process,
    rsp_ready: 1'b0
  };

  // The response handling and the comparison are added in the following commit.
  assign err_o       = intg_err_q;
  assign state_err_o = fsm_state_error || word_cnt_err;

  logic unused_signals;
  assign unused_signals = ^{exp_digest_i, app_rsp_i.rsp_valid, app_rsp_i.digest_s0,
                            app_rsp_i.digest_s1, app_rsp_i.error, app_rsp_i.rsp_finish};

  `ASSERT(ImemChkNoExecWhileBusy_A, busy_o |-> mubi4_test_false_strict(exec_allowed_o))

endmodule
