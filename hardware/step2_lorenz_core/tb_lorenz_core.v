`timescale 1ns / 1ps
`default_nettype none

module tb_lorenz_core;
    reg         clk        = 1'b0;
    reg         rst_n      = 1'b0;
    reg         load_seed  = 1'b0;
    reg         step_en    = 1'b0;
    reg         rewind_dir = 1'b0;

    localparam [63:0] IC_X   = 64'hcafebabe_12345678;
    localparam [63:0] IC_Y   = 64'h0ddc0ffe_e0ddf00d;
    localparam [63:0] IC_Z   = 64'h31415926_53589793;

    // Exact constants derived by Python LorenzMaelstrom(b"instigator-secret-three-keys-001", super_epoch=7)
    localparam [63:0] TRUE_SIGMA = 64'h0000000a_8eea2f76;
    localparam [63:0] TRUE_RHO   = 64'h0000001b_80787aae;
    localparam [63:0] TRUE_BETA  = 64'h00000002_cbaaf9ea;

    // Exact Python reference state after 500 forward turns
    localparam [63:0] EXP500_X = 64'hd4319b47_65fa7ff0;
    localparam [63:0] EXP500_Y = 64'haf4ae5fb_303d6f95;
    localparam [63:0] EXP500_Z = 64'h4d188d1d_7584a6ed;

    reg  [63:0] seed_x   = IC_X;
    reg  [63:0] seed_y   = IC_Y;
    reg  [63:0] seed_z   = IC_Z;
    reg  [63:0] sigma_fp = TRUE_SIGMA;

    wire [63:0] state_x, state_y, state_z;
    wire        busy, turn_done;

    always #4 clk = ~clk;

    lorenz_core dut (
        .clk        (clk),
        .rst_n      (rst_n),
        .load_seed  (load_seed),
        .step_en    (step_en),
        .rewind_dir (rewind_dir),
        .seed_x     (seed_x),
        .seed_y     (seed_y),
        .seed_z     (seed_z),
        .sigma_fp   (sigma_fp),
        .rho_fp     (TRUE_RHO),
        .beta_fp    (TRUE_BETA),
        .state_x    (state_x),
        .state_y    (state_y),
        .state_z    (state_z),
        .busy       (busy),
        .turn_done  (turn_done)
    );

    integer k, b, flipped_bits;
    reg [63:0] spun_x, spun_y, spun_z;
    reg [63:0] diff_x, diff_y, diff_z;

    task run_one_turn(input dir);
        begin
            @(negedge clk);
            rewind_dir = dir;
            step_en    = 1'b1;
            @(negedge clk);
            step_en    = 1'b0;
            wait (turn_done == 1'b1);
            @(posedge clk);
        end
    endtask

    initial begin
        $timeformat(-9, 0, " ns", 8);
        $dumpfile("/tmp/shriek_lorenz_core/lorenz_core.vcd");
        $dumpvars(0, tb_lorenz_core);

        repeat (2) @(posedge clk);
        @(negedge clk) rst_n = 1'b1;

        // 1. Load initial 192-bit seed
        @(negedge clk) load_seed = 1'b1;
        @(negedge clk) load_seed = 1'b0;
        $display("START SEED : x=%016x  y=%016x  z=%016x", state_x, state_y, state_z);

        // 2. Spin 500 chaotic turns FORWARD (6 clocks = 48 ns per turn)
        for (k = 1; k <= 500; k = k + 1) begin
            run_one_turn(1'b0);
            if (k == 1 || k == 16 || k == 500) begin
                $display("FWD %3d    : x=%016x  y=%016x  z=%016x  (@ %t)", k, state_x, state_y, state_z, $time);
            end
        end

        if (state_x !== EXP500_X || state_y !== EXP500_Y || state_z !== EXP500_Z) begin
            $fatal(1, "Mismatch against Python LorenzMaelstrom 500-step reference!");
        end
        $display("  -> EXACT 192-bit match with Python LorenzMaelstrom.evolve_reversible(500)!");
        spun_x = state_x; spun_y = state_y; spun_z = state_z;

        // 3. Spin 500 turns BACKWARD with true key -> must recover initial seed bit-for-bit!
        for (k = 1; k <= 500; k = k + 1) begin
            run_one_turn(1'b1);
        end
        $display("REWIND 500 : x=%016x  y=%016x  z=%016x  (@ %t)", state_x, state_y, state_z, $time);
        if (state_x !== IC_X || state_y !== IC_Y || state_z !== IC_Z) begin
            $fatal(1, "Rewind failed to recover exact initial conditions!");
        end
        $display("  -> EXACT 0-bit-error recovery of initial seed (x0, y0, z0)!");

        // 4. Lyapunov Avalanche proof: flip ONE single bit of sigma_fp and rewind 500 turns
        @(negedge clk);
        seed_x = spun_x; seed_y = spun_y; seed_z = spun_z;
        sigma_fp  = TRUE_SIGMA ^ 64'd1;
        load_seed = 1'b1;
        @(negedge clk) load_seed = 1'b0;

        for (k = 1; k <= 500; k = k + 1) begin
            run_one_turn(1'b1);
        end
        diff_x = state_x ^ IC_X;
        diff_y = state_y ^ IC_Y;
        diff_z = state_z ^ IC_Z;
        flipped_bits = 0;
        for (b = 0; b < 64; b = b + 1) begin
            flipped_bits = flipped_bits + diff_x[b] + diff_y[b] + diff_z[b];
        end
        $display("WRONG KEY  : x=%016x  y=%016x  z=%016x  (%0d / 192 bits scrambled!)",
                 state_x, state_y, state_z, flipped_bits);
        if (flipped_bits < 60) $fatal(1, "Expected Lyapunov avalanche on 1-LSB key error!");

        $display("\nSTEP 2 PASS: Reversible silicon chaos verified against Python reference.");
        $finish;
    end
endmodule

`default_nettype wire
