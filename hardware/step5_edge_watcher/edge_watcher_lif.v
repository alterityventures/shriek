`timescale 1ns / 1ps
`default_nettype none

// Step 5: (n-1) Holographic Edge Watcher — Leaky-Integrate-and-Fire (LIF) Spiking Soma
//
// Philosophical & Physical Architecture:
//   1. Holographic (n-1) Un-Projection: The cell's n-th bulk state predicts `bulk_expect`
//      across 4 orthogonal 16-bit surface axes. Honest comoving traffic cancels to 0
//      (|surface_obs - bulk_expect| == 0) -> zero synaptic current -> total silence.
//   2. LIF Membrane Dynamics (Zero Multipliers): Each axis integrates un-projected
//      entropy shear while leaking exponentially via bit-shift (`v - (v >> LEAK_SHIFT)`).
//      Single stray glitches decay back to rest without waking the organism.
//   3. Action Potential + Refractory Guard: Crossing `V_THRESH` emits a 1-cycle spike,
//      resets membrane potential to 0, and enters a dead-time refractory window.
//   4. Algedonic Coincidence (`>= 2` Axes): Only multi-axis boundary shear within the
//      coincidence window fires `algedonic_irq` up the spine (cybernetic VSM reflex).
module edge_watcher_lif #(
    parameter [15:0] V_THRESH      = 16'd1000,
    parameter integer LEAK_SHIFT   = 3,         // 1/8th RC decay per tick
    parameter [3:0]  REFRAC_TICKS  = 4'd6,      // absolute refractory ticks post-spike
    parameter [3:0]  COINC_WINDOW  = 4'd8       // coincidence memory ticks across axes
) (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        obs_valid,
    input  wire [63:0] surface_obs,     // {ax3[15:0], ax2[15:0], ax1[15:0], ax0[15:0]}
    input  wire [63:0] bulk_expect,     // comoving n-th coordinate boundary projection
    output reg  [3:0]  spike_out,       // 1-cycle action potentials per axis
    output reg         algedonic_irq,   // >=2 orthogonal axes spiked in coincidence window
    output reg  [15:0] v_mem0,
    output reg  [15:0] v_mem1,
    output reg  [15:0] v_mem2,
    output reg  [15:0] v_mem3,
    output reg  [15:0] total_spikes
);
    wire [15:0] obs0 = surface_obs[15:0];
    wire [15:0] obs1 = surface_obs[31:16];
    wire [15:0] obs2 = surface_obs[47:32];
    wire [15:0] obs3 = surface_obs[63:48];

    wire [15:0] exp0 = bulk_expect[15:0];
    wire [15:0] exp1 = bulk_expect[31:16];
    wire [15:0] exp2 = bulk_expect[47:32];
    wire [15:0] exp3 = bulk_expect[63:48];

    // Stage 1 (Synaptic Cleft): register comoving |surface - bulk_projection| residual
    wire [15:0] raw_res0 = obs_valid ? ((obs0 >= exp0) ? (obs0 - exp0) : (exp0 - obs0)) : 16'd0;
    wire [15:0] raw_res1 = obs_valid ? ((obs1 >= exp1) ? (obs1 - exp1) : (exp1 - obs1)) : 16'd0;
    wire [15:0] raw_res2 = obs_valid ? ((obs2 >= exp2) ? (obs2 - exp2) : (exp2 - obs2)) : 16'd0;
    wire [15:0] raw_res3 = obs_valid ? ((obs3 >= exp3) ? (obs3 - exp3) : (exp3 - obs3)) : 16'd0;

    reg [15:0] res0, res1, res2, res3;
    reg [3:0]  refrac0, refrac1, refrac2, refrac3;
    reg [3:0]  coinc0,  coinc1,  coinc2,  coinc3;

    // Stage 2 (Soma Membrane): leaky-integrate on registered synaptic current (< 4 ns path)
    wire [16:0] leak0 = {1'b0, v_mem0} - {1'b0, (v_mem0 >> LEAK_SHIFT)};
    wire [16:0] leak1 = {1'b0, v_mem1} - {1'b0, (v_mem1 >> LEAK_SHIFT)};
    wire [16:0] leak2 = {1'b0, v_mem2} - {1'b0, (v_mem2 >> LEAK_SHIFT)};
    wire [16:0] leak3 = {1'b0, v_mem3} - {1'b0, (v_mem3 >> LEAK_SHIFT)};

    wire [16:0] sum0 = leak0 + ((refrac0 == 4'd0) ? {1'b0, res0} : 17'd0);
    wire [16:0] sum1 = leak1 + ((refrac1 == 4'd0) ? {1'b0, res1} : 17'd0);
    wire [16:0] sum2 = leak2 + ((refrac2 == 4'd0) ? {1'b0, res2} : 17'd0);
    wire [16:0] sum3 = leak3 + ((refrac3 == 4'd0) ? {1'b0, res3} : 17'd0);

    wire [15:0] next_v0 = sum0[16] ? 16'hFFFF : sum0[15:0];
    wire [15:0] next_v1 = sum1[16] ? 16'hFFFF : sum1[15:0];
    wire [15:0] next_v2 = sum2[16] ? 16'hFFFF : sum2[15:0];
    wire [15:0] next_v3 = sum3[16] ? 16'hFFFF : sum3[15:0];

    // Action potential fires directly off registered soma potential v_mem >= V_THRESH
    wire fire0 = (refrac0 == 4'd0) && (v_mem0 >= V_THRESH);
    wire fire1 = (refrac1 == 4'd0) && (v_mem1 >= V_THRESH);
    wire fire2 = (refrac2 == 4'd0) && (v_mem2 >= V_THRESH);
    wire fire3 = (refrac3 == 4'd0) && (v_mem3 >= V_THRESH);

    wire a0 = spike_out[0] || (coinc0 != 4'd0);
    wire a1 = spike_out[1] || (coinc1 != 4'd0);
    wire a2 = spike_out[2] || (coinc2 != 4'd0);
    wire a3 = spike_out[3] || (coinc3 != 4'd0);
    wire [2:0] active_axes = {2'b00, a0} + {2'b00, a1} + {2'b00, a2} + {2'b00, a3};
    wire [2:0] prev_fired  = {2'b00, spike_out[0]} + {2'b00, spike_out[1]}
                           + {2'b00, spike_out[2]} + {2'b00, spike_out[3]};
    wire [16:0] next_total = {1'b0, total_spikes} + {14'd0, prev_fired};

    always @(posedge clk) begin
        if (!rst_n) begin
            res0          <= 16'd0;
            res1          <= 16'd0;
            res2          <= 16'd0;
            res3          <= 16'd0;
            v_mem0        <= 16'd0;
            v_mem1        <= 16'd0;
            v_mem2        <= 16'd0;
            v_mem3        <= 16'd0;
            refrac0       <= 4'd0;
            refrac1       <= 4'd0;
            refrac2       <= 4'd0;
            refrac3       <= 4'd0;
            coinc0        <= 4'd0;
            coinc1        <= 4'd0;
            coinc2        <= 4'd0;
            coinc3        <= 4'd0;
            spike_out     <= 4'b0000;
            algedonic_irq <= 1'b0;
            total_spikes  <= 16'd0;
        end else begin
            res0      <= raw_res0;
            res1      <= raw_res1;
            res2      <= raw_res2;
            res3      <= raw_res3;
            spike_out <= {fire3, fire2, fire1, fire0};

            // Axis 0 soma
            if (fire0) begin
                v_mem0  <= 16'd0;
                refrac0 <= REFRAC_TICKS;
                coinc0  <= COINC_WINDOW;
            end else begin
                v_mem0  <= next_v0;
                if (refrac0 != 4'd0) refrac0 <= refrac0 - 4'd1;
                if (coinc0  != 4'd0) coinc0  <= coinc0  - 4'd1;
            end

            // Axis 1 soma
            if (fire1) begin
                v_mem1  <= 16'd0;
                refrac1 <= REFRAC_TICKS;
                coinc1  <= COINC_WINDOW;
            end else begin
                v_mem1  <= next_v1;
                if (refrac1 != 4'd0) refrac1 <= refrac1 - 4'd1;
                if (coinc1  != 4'd0) coinc1  <= coinc1  - 4'd1;
            end

            // Axis 2 soma
            if (fire2) begin
                v_mem2  <= 16'd0;
                refrac2 <= REFRAC_TICKS;
                coinc2  <= COINC_WINDOW;
            end else begin
                v_mem2  <= next_v2;
                if (refrac2 != 4'd0) refrac2 <= refrac2 - 4'd1;
                if (coinc2  != 4'd0) coinc2  <= coinc2  - 4'd1;
            end

            // Axis 3 soma
            if (fire3) begin
                v_mem3  <= 16'd0;
                refrac3 <= REFRAC_TICKS;
                coinc3  <= COINC_WINDOW;
            end else begin
                v_mem3  <= next_v3;
                if (refrac3 != 4'd0) refrac3 <= refrac3 - 4'd1;
                if (coinc3  != 4'd0) coinc3  <= coinc3  - 4'd1;
            end

            // Algedonic pain signal fires ONLY when >=2 orthogonal axes spike together
            algedonic_irq <= (spike_out != 4'b0000) && (active_axes >= 3'd2);
            total_spikes  <= next_total[16] ? 16'hFFFF : next_total[15:0];
        end
    end
endmodule

`default_nettype wire
