`timescale 1ns / 1ps
`default_nettype none

module tb_edge_watcher;
    reg         clk         = 1'b0;
    reg         rst_n       = 1'b0;
    reg         obs_valid   = 1'b0;
    reg  [63:0] surface_obs = 64'd0;
    reg  [63:0] bulk_expect = 64'd0;
    reg [271:0] phase_label = "RESET                       ";

    wire  [3:0] spike_out;
    wire        algedonic_irq;
    wire [15:0] v_mem0, v_mem1, v_mem2, v_mem3;
    wire [15:0] total_spikes;

    // 125 MHz wire clock (8 ns period)
    always #4 clk = ~clk;

    edge_watcher_lif #(
        .V_THRESH     (16'd1000),
        .LEAK_SHIFT   (3),
        .REFRAC_TICKS (4'd6),
        .COINC_WINDOW (4'd8)
    ) dut (
        .clk           (clk),
        .rst_n         (rst_n),
        .obs_valid     (obs_valid),
        .surface_obs   (surface_obs),
        .bulk_expect   (bulk_expect),
        .spike_out     (spike_out),
        .algedonic_irq (algedonic_irq),
        .v_mem0        (v_mem0),
        .v_mem1        (v_mem1),
        .v_mem2        (v_mem2),
        .v_mem3        (v_mem3),
        .total_spikes  (total_spikes)
    );

    integer i;
    reg saw_single_spike;
    reg saw_algedonic;

    initial begin
        $timeformat(-9, 0, " ns", 8);
        $dumpfile("/tmp/shriek_edge_watcher/edge_watcher.vcd");
        $dumpvars(0, tb_edge_watcher);

        saw_single_spike = 1'b0;
        saw_algedonic    = 1'b0;

        repeat (3) @(posedge clk);
        @(negedge clk) rst_n = 1'b1;

        // ACT 1: Moving chaotic surface, perfectly predicted by bulk_expect -> 0 V, 0 spikes!
        phase_label = "ACT 1: COMOVING SILENCE     ";
        for (i = 1; i <= 8; i = i + 1) begin
            @(negedge clk);
            obs_valid   = 1'b1;
            bulk_expect = {i[15:0] * 16'd911, i[15:0] * 16'd577, i[15:0] * 16'd313, i[15:0] * 16'd199};
            surface_obs = bulk_expect;
            @(posedge clk); #1;
            if (v_mem0 !== 16'd0 || spike_out !== 4'b0000 || algedonic_irq !== 1'b0)
                $fatal(1, "Expected absolute silence on comoving surface!");
        end
        $display("[ACT 1 @ %t] Comoving (n-1) surface: v_mem0=%0d  spikes=%0d  algedonic=%b (TOTAL SILENCE)",
                 $time, v_mem0, total_spikes, algedonic_irq);

        // ACT 2: Single stray cosmic/thermal blip (+600 < 1000) -> leaks away to rest, 0 spikes!
        phase_label = "ACT 2: SUB-THRESHOLD LEAK   ";
        @(negedge clk);
        obs_valid   = 1'b1;
        bulk_expect = 64'h0100_0100_0100_0100;
        surface_obs = {16'h0100, 16'h0100, 16'h0100, 16'h0100 + 16'd600};
        @(posedge clk);
        @(negedge clk) obs_valid = 1'b0;
        @(posedge clk); #1;
        $display("[ACT 2 @ %t] Stray 1-tick blip: v_mem0 rose to %0d (<1000), spikes=%0d",
                 $time, v_mem0, total_spikes);
        repeat (14) @(posedge clk); #1;
        $display("[ACT 2 @ %t] After RC membrane leak: v_mem0 decayed to %0d, spikes=%0d (NO FALSE ALARM)",
                 $time, v_mem0, total_spikes);
        if (total_spikes !== 16'd0 || v_mem0 >= 16'd150)
            $fatal(1, "Expected sub-threshold blip to leak harmlessly without spiking!");

        // ACT 3: Single-axis sustained probe (Axis 0 only) -> local soma spikes, algedonic stays 0!
        phase_label = "ACT 3: 1-AXIS LOCAL TWITCH  ";
        for (i = 0; i < 5; i = i + 1) begin
            @(negedge clk);
            obs_valid   = 1'b1;
            bulk_expect = 64'd0;
            surface_obs = {48'd0, 16'd420};
            @(posedge clk); #1;
            if (spike_out[0]) saw_single_spike = 1'b1;
            if (algedonic_irq) $fatal(1, "1-axis twitch must NOT trigger multi-axis algedonic_irq!");
        end
        @(negedge clk) obs_valid = 1'b0;
        $display("[ACT 3 @ %t] 1-Axis sustained shear: axis0_spiked=%b  algedonic_irq=0 (local twitch only)",
                 $time, saw_single_spike);
        if (!saw_single_spike) $fatal(1, "Expected Axis 0 LIF neuron to fire!");

        // Let coincidence memory clear cleanly
        repeat (12) @(posedge clk);

        // ACT 4: Multi-axis holographic boundary shear (Axes 1 + 2) -> ALGEDONIC PAIN SPIKE!
        phase_label = "ACT 4: MULTI-AXIS ALGEDONIC ";
        for (i = 0; i < 7; i = i + 1) begin
            @(negedge clk);
            obs_valid   = 1'b1;
            bulk_expect = 64'h0200_0200_0200_0200;
            surface_obs = {16'h0200, 16'h0200 + 16'd480, 16'h0200 + 16'd450, 16'h0200};
            @(posedge clk); #1;
            if (algedonic_irq) begin
                saw_algedonic = 1'b1;
                $display("[ACT 4 @ %t] ALGEDONIC SPIKE! spike_out=%b  algedonic_irq=%b  total_spikes=%0d",
                         $time, spike_out, algedonic_irq, total_spikes);
            end
        end
        @(negedge clk) obs_valid = 1'b0;
        repeat (6) @(posedge clk);

        if (!saw_algedonic) $fatal(1, "Expected multi-axis boundary shear to fire algedonic_irq!");
        $display("STEP 5 PASS: (n-1) Holographic LIF Edge Watcher verified!");
        $finish;
    end
endmodule

`default_nettype wire
