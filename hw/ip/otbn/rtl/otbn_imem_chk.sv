// Copyright lowRISC contributors (OpenTitan project).
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

/**
 * IMEM digest check for executions started with a sensitive key
 *
 * Computes the SHA3-256 digest of the first exp_len_i words of IMEM and compares it against
 * exp_digest_i. The check uses KMAC through the CSRs and WSRs of otbn_kmac_if, as OTBN software
 * does.
 *
 * The check does not clean up after an error or when req_i drops. In both cases OTBN locks and the
 * secure wipe makes otbn_kmac_if terminate the KMAC session.
 */

`include "prim_assert.sv"

module otbn_imem_chk
  import otbn_pkg::*;
  import prim_mubi_pkg::*;
#(
  parameter int ImemSizeByte = 4096,

  localparam int ImemSizeWords  = ImemSizeByte / 4,
  localparam int ImemIndexWidth = prim_util_pkg::vbits(ImemSizeWords)
) (
  input  logic clk_i,
  input  logic rst_ni,

  input  logic   start_i,        // Start of an execution, samples whether the check is required.
  input  logic   req_i,          // Run the check. Dropping the request aborts it.
  output mubi4_t exec_allowed_o, // No check is required or it has passed.

  input  mubi4_t           sensitive_key_i,
  input  mubi4_t           skip_i,
  input  logic [7:0][31:0] exp_digest_i,
  input  logic [12:0]      exp_len_i,

  // IMEM is only used while busy_o is set and otbn_kmac_if only while req_i is set.
  output logic                      busy_o,
  output logic                      imem_req_o,
  output logic [ImemIndexWidth-1:0] imem_index_o,
  input  logic [38:0]               imem_rdata_i,
  input  logic                      imem_rvalid_i,

  output logic               kmac_ctrl_wr_o,
  output logic [31:0]        kmac_ctrl_wdata_o,
  output logic               kmac_cfg_wr_o,
  output logic [31:0]        kmac_cfg_wdata_o,
  output logic               kmac_strb_wr_o,
  output logic [31:0]        kmac_strb_wdata_o,
  output logic               kmac_data_s0_wr_o,
  output logic [ExtWLEN-1:0] kmac_data_s0_wdata_o,
  output logic               kmac_data_s1_wr_o,
  output logic [ExtWLEN-1:0] kmac_data_s1_wdata_o,
  output logic               kmac_data_rd_o,
  input  logic [31:0]        kmac_status_rdata_i,
  input  logic [31:0]        kmac_strb_rdata_i,
  input  logic [ExtWLEN-1:0] kmac_data_s0_rdata_i,
  input  logic [ExtWLEN-1:0] kmac_data_s1_rdata_i,

  output logic err_o // The check failed or its state is corrupt.
);

  // Encoding generated at commit f203e51e43 using Python 3.14.4 with:
  // $ ./util/design/sparse-fsm-encode.py --language=sv \
  //     --seed 1217202601 --distance 3 --states 9 --bits 7
  //
  // Hamming distance histogram:
  //
  //  0: --
  //  1: --
  //  2: --
  //  3: |||||||||||||||||||| (41.67%)
  //  4: |||||||||||||||||| (38.89%)
  //  5: |||||| (13.89%)
  //  6: || (5.56%)
  //  7: --
  //
  // Minimum Hamming distance: 3
  // Maximum Hamming distance: 6
  // Minimum Hamming weight: 1
  // Maximum Hamming weight: 5
  //
  localparam int ImemChkStateWidth = 7;
  typedef enum logic [ImemChkStateWidth-1:0] {
    ImemChkIdle       = 7'b1011001,
    ImemChkStart      = 7'b1010111,
    ImemChkWaitReady  = 7'b0011110,
    ImemChkFill       = 7'b0000100,
    ImemChkSend       = 7'b1110010,
    ImemChkReceive    = 7'b0101101,
    ImemChkWaitFinish = 7'b1101011,
    ImemChkCleanup    = 7'b1111100,
    ImemChkError      = 7'b0110001
  } imem_chk_state_e;

  localparam kmac_cfg_t KmacCfgSha3_256 = '{
    mode:      kmac_pkg::AppSHA3,
    kstrength: sha3_pkg::L256,
    en_xof:    1'b0
  };
  // The upper fields hold the inverted configuration.
  localparam ispr_kmac_cfg_t IsprKmacCfgSha3_256 = '{
    rsvd_upper: '0,
    cfg_upper:  ~KmacCfgSha3_256,
    rsvd_lower: '0,
    cfg_lower:  KmacCfgSha3_256
  };

  // A digest is received in 64-bit beats.
  localparam int DigestBeats = 256 / kmac_pkg::DynAppDigestW;
  localparam int CntWidth    = ImemIndexWidth + 1;

  imem_chk_state_e   state_d, state_q;
  ispr_kmac_status_t kmac_status;
  ispr_kmac_ctrl_t   kmac_ctrl;
  logic              unused_kmac_status;

  logic                passed;
  logic [CntWidth-1:0] cnt;
  logic                cnt_clr, cnt_incr, cnt_err;
  logic                word_valid, word_valid_q;
  logic                fill, fill_q;
  logic                kmac_err, imem_err, digest_mismatch;

  assign kmac_status        = kmac_status_rdata_i;
  assign unused_kmac_status = ^kmac_status.rsvd;
  assign kmac_err           = |{kmac_status.status.msg_write_error,
                                kmac_status.status.ctrl_error,
                                kmac_status.status.rsp_error};

  /////////
  // FSM //
  /////////
  always_comb begin
    state_d           = state_q;
    kmac_ctrl         = '0;
    kmac_cfg_wr_o     = 1'b0;
    kmac_cfg_wdata_o  = IsprKmacCfgSha3_256;
    kmac_data_s1_wr_o = 1'b0;
    kmac_data_rd_o    = 1'b0;
    cnt_clr           = 1'b0;
    cnt_incr          = 1'b0;
    fill              = 1'b0;
    passed            = 1'b0;

    unique case (state_q)
      ImemChkIdle: begin
        // otbn_kmac_if may still be terminating a session of the previous execution.
        if (req_i && kmac_status.status.ready) begin
          kmac_cfg_wr_o     = 1'b1;
          kmac_data_s1_wr_o = 1'b1;
          cnt_clr           = 1'b1;
          state_d           = ImemChkStart;
        end
      end
      ImemChkStart: begin
        kmac_ctrl.cmd.start = 1'b1;
        state_d             = ImemChkWaitReady;
      end
      ImemChkWaitReady: begin
        if (kmac_status.status.ready) begin
          if (word_valid) begin
            state_d = ImemChkFill;
          end else begin
            kmac_ctrl.cmd.proc = 1'b1;
            cnt_clr            = 1'b1;
            state_d            = ImemChkReceive;
          end
        end
      end
      ImemChkFill: begin
        // Read the next 8 words. Slots beyond the checked length are padded.
        fill     = 1'b1;
        cnt_incr = 1'b1;
        if (&cnt[2:0]) begin
          state_d = ImemChkSend;
        end
      end
      ImemChkSend: begin
        // The last word is written in this cycle.
        kmac_ctrl.cmd.send = 1'b1;
        state_d            = ImemChkWaitReady;
      end
      ImemChkReceive: begin
        if (kmac_status.status.rsp_valid) begin
          kmac_data_rd_o = 1'b1;
          cnt_incr       = 1'b1;
          if (digest_mismatch) begin
            state_d = ImemChkError;
          end else if (cnt == CntWidth'(DigestBeats - 1)) begin
            kmac_ctrl.cmd.done = 1'b1;
            state_d            = ImemChkWaitFinish;
          end
        end
      end
      ImemChkWaitFinish: begin
        if (kmac_status.status.rsp_valid) begin
          kmac_ctrl.cmd.close = 1'b1;
          state_d             = ImemChkCleanup;
        end
      end
      ImemChkCleanup: begin
        // Restore the reset values that the software expects.
        kmac_cfg_wr_o    = 1'b1;
        kmac_cfg_wdata_o = '0;
        if (cnt == CntWidth'(DigestBeats)) begin
          passed  = req_i;
          state_d = ImemChkIdle;
        end else begin
          state_d = ImemChkError;
        end
      end
      ImemChkError: ;
      default: state_d = ImemChkError;
    endcase

    if (state_q != ImemChkIdle && req_i && (kmac_err || imem_err)) begin
      state_d = ImemChkError;
    end

    // OTBN locks. An error must not be lost.
    if (!req_i && state_d != ImemChkError) begin
      state_d = ImemChkIdle;
    end
  end

  // SEC_CM: IMEM_CHK.FSM.SPARSE
  `PRIM_FLOP_SPARSE_FSM(u_state_regs, state_d, state_q, imem_chk_state_e, ImemChkIdle)

  assign busy_o = state_q != ImemChkIdle;
  assign err_o  = (state_q == ImemChkError) || cnt_err;

  // Counts the IMEM words and afterwards the digest beats.
  // SEC_CM: IMEM_CHK.CTR.REDUN
  prim_count #(
    .Width(CntWidth),
    .PossibleActions(prim_count_pkg::Clr | prim_count_pkg::Incr)
  ) u_count (
    .clk_i,
    .rst_ni,
    .clr_i             (cnt_clr),
    .set_i             (1'b0),
    .set_cnt_i         ('0),
    .incr_en_i         (cnt_incr),
    .decr_en_i         (1'b0),
    .step_i            (CntWidth'(1)),
    .commit_i          (cnt_clr || cnt_incr),
    .cnt_o             (cnt),
    .cnt_after_commit_o(),
    .err_o             (cnt_err)
  );

  mubi4_t exec_allowed_d, exec_allowed_q;
  logic   chk_required;

  assign chk_required = mubi4_test_true_loose(sensitive_key_i) && !mubi4_test_true_strict(skip_i);

  assign exec_allowed_d = start_i ? mubi4_bool_to_mubi(!chk_required) :
                          passed  ? MuBi4True                         :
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

  /////////////
  // Message //
  /////////////
  assign word_valid   = (32'(cnt) < 32'(exp_len_i)) && (32'(cnt) < 32'(ImemSizeWords));
  // No requests once OTBN locks, as IMEM is rekeyed then.
  assign imem_req_o   = fill && word_valid && req_i;
  assign imem_index_o = cnt[ImemIndexWidth-1:0];
  assign imem_err     = fill_q && word_valid_q && !imem_rvalid_i;

  always_ff @(posedge clk_i or negedge rst_ni) begin
    if (!rst_ni) begin
      fill_q       <= 1'b0;
      word_valid_q <= 1'b0;
    end else begin
      fill_q       <= fill;
      word_valid_q <= word_valid;
    end
  end

  // Shift the words and their strobes in from the top. The integrity bits of the words are kept and
  // checked by otbn_kmac_if when it sends them.
  logic [38:0] msg_word;
  assign msg_word = word_valid_q ? imem_rdata_i : EccZeroWord;

  assign kmac_data_s0_wr_o    = fill_q;
  assign kmac_data_s0_wdata_o = {msg_word, kmac_data_s0_rdata_i[ExtWLEN-1:39]};
  assign kmac_strb_wr_o       = fill_q || (state_q == ImemChkCleanup);
  assign kmac_strb_wdata_o    = fill_q ? {{4{word_valid_q}}, kmac_strb_rdata_i[31:4]} : '0;

  // IMEM is not secret, so the second share is zero.
  assign kmac_data_s1_wdata_o = EccWideZeroWord;

  assign kmac_ctrl_wr_o    = |kmac_ctrl.cmd;
  assign kmac_ctrl_wdata_o = kmac_ctrl;

  ////////////
  // Digest //
  ////////////
  logic [1:0][31:0] digest_beat;

  for (genvar i = 0; i < 2; i++) begin : g_digest_beat
    assign digest_beat[i] = kmac_data_s0_rdata_i[39*i+:32] ^ kmac_data_s1_rdata_i[39*i+:32];
  end

  assign digest_mismatch = digest_beat != {exp_digest_i[{cnt[1:0], 1'b1}],
                                           exp_digest_i[{cnt[1:0], 1'b0}]};

  logic unused_kmac_data;
  assign unused_kmac_data = ^{kmac_strb_rdata_i[3:0], kmac_data_s0_rdata_i[38:0],
                              kmac_data_s1_rdata_i};

  `ASSERT(ImemChkNoExecWhileBusy_A, busy_o |-> mubi4_test_false_strict(exec_allowed_o))
  `ASSERT_INIT(ImemChkDigestBeats_A, DigestBeats == 4)

endmodule
