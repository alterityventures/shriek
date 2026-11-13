`timescale 1ns / 1ps
`default_nettype none

module tb_ariadne_thread;
    reg         clk           = 1'b0;
    reg         rst_n         = 1'b0;
    reg         load_entrance = 1'b0;
    reg         spin_en       = 1'b0;
    reg         unwind_dir    = 1'b0;

    // Nothing-up-my-sleeve entrance anchor (with pi in Z!)
    localparam [63:0] ENT_X = 64'hcafebabe_12345678;
    localparam [63:0] ENT_Y = 64'h0ddc0ffe_e0ddf00d;
    localparam [63:0] ENT_Z = 64'h31415926_53589793;

    localparam [63:0] TRUE_SIGMA = 64'h0000000a_8eea2f76;
    localparam [63:0] TRUE_RHO   = 64'h0000001b_80787aae;
    localparam [63:0] TRUE_BETA  = 64'h00000002_cbaaf9ea;

    localparam [63:0] EXP500_X = 64'hd4319b47_65fa7ff0;
    localparam [63:0] EXP500_Y = 64'haf4ae5fb_303d6f95;
    localparam [63:0] EXP500_Z = 64'h4d188d1d_7584a6ed;

    reg  [63:0] entrance_x = ENT_X;
    reg  [63:0] entrance_y = ENT_Y;
    reg  [63:0] entrance_z = ENT_Z;
    reg  [63:0] sigma_fp   = TRUE_SIGMA;

    wire [63:0] thread_x, thread_y, thread_z;
    wire        busy, turn_done;

    // 40 MHz control-plane clock (25 ns period: flips every 12.5 ns)
    always #12.5 clk = ~clk;

    ariadne_thread dut (
        .clk           (clk),
        .rst_n         (rst_n),
        .load_entrance (load_entrance),
        .spin_en       (spin_en),
        .unwind_dir    (unwind_dir),
        .entrance_x    (entrance_x),
        .entrance_y    (entrance_y),
        .entrance_z    (entrance_z),
        .sigma_fp      (sigma_fp),
        .rho_fp        (TRUE_RHO),
        .beta_fp       (TRUE_BETA),
        .thread_x      (thread_x),
        .thread_y      (thread_y),
        .thread_z      (thread_z),
        .busy          (busy),
        .turn_done     (turn_done)
    );

    integer k, b, flipped_bits;
    reg [63:0] deep_x, deep_y, deep_z;
    reg [63:0] diff_x, diff_y, diff_z;

    task run_one_turn(input dir);
        begin
            @(negedge clk);
            unwind_dir = dir;
            spin_en    = 1'b1;
            @(negedge clk);
            spin_en    = 1'b0;
            wait (turn_done == 1'b1);
            @(posedge clk);
        end
    endtask

    initial begin
        $timeformat(-9, 0, " ns", 9);
        $dumpfile("/tmp/shriek_ariadne/ariadne_thread.vcd");
        $dumpvars(0, tb_ariadne_thread);

        repeat (2) @(posedge clk);
        @(negedge clk) rst_n = 1'b1;

        @(negedge clk) load_entrance = 1'b1;
        @(negedge clk) load_entrance = 1'b0;
        $display("ENTRANCE   : x=%016x  y=%016x  z=%016x", thread_x, thread_y, thread_z);

        for (k = 1; k <= 500; k = k + 1) begin
            run_one_turn(1'b0);
            if (k == 1 || k == 16 || k == 500) begin
                $display("SPIN  %3d  : x=%016x  y=%016x  z=%016x  (@ %t)", k, thread_x, thread_y, thread_z, $time);
            end
        end

        if (thread_x !== EXP500_X || thread_y !== EXP500_Y || thread_z !== EXP500_Z) begin
            $fatal(1, "Mismatch against Python AriadneThread 500-turn reference!");
        end
        $display("  -> EXACT 192-bit match with Python AriadneThread.spin_forward(500)!");
        deep_x = thread_x; deep_y = thread_y; deep_z = thread_z;

        for (k = 1; k <= 500; k = k + 1) begin
            run_one_turn(1'b1);
        end
        $display("UNWIND 500 : x=%016x  y=%016x  z=%016x  (@ %t)", thread_x, thread_y, thread_z, $time);
        if (thread_x !== ENT_X || thread_y !== ENT_Y || thread_z !== ENT_Z) begin
            $fatal(1, "Ariadne thread failed to unwind back to entrance!");
        end
        $display("  -> ARIADNE THREAD INTACT: 0-bit-error return to Labyrinth entrance!");

        @(negedge clk);
        entrance_x = deep_x; entrance_y = deep_y; entrance_z = deep_z;
        sigma_fp      = TRUE_SIGMA ^ 64'd1;
        load_entrance = 1'b1;
        @(negedge clk) load_entrance = 1'b0;

        for (k = 1; k <= 500; k = k + 1) begin
            run_one_turn(1'b1);
        end
        diff_x = thread_x ^ ENT_X;
        diff_y = thread_y ^ ENT_Y;
        diff_z = thread_z ^ ENT_Z;
        flipped_bits = 0;
        for (b = 0; b < 64; b = b + 1) begin
            flipped_bits = flipped_bits + diff_x[b] + diff_y[b] + diff_z[b];
        end
        $display("SEVERED 1b : x=%016x  y=%016x  z=%016x  (%0d / 192 bits lost in maze!)",
                 thread_x, thread_y, thread_z, flipped_bits);
        if (flipped_bits < 60) $fatal(1, "Expected chaotic divergence when thread key is wrong!");

        $display("\nARIADNE PASS: 1D reversible thread verified across 500 Labyrinth turns.");
        $finish;
    end
endmodule

`default_nettype wire
