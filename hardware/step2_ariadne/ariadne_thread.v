`timescale 1ns / 1ps
`default_nettype none

// Ariadne's Thread (ariadne_thread.v)
// Continuous 1D reversible 3-strand braid across the (n-1)-dimensional Labyrinth.
// Forward crossings: D1 -> D2 -> D3. Unwind home: D3 -> D2 -> D1 ("boots-and-socks").
module ariadne_thread (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        load_entrance,
    input  wire        spin_en,
    input  wire        unwind_dir,
    input  wire [63:0] entrance_x,
    input  wire [63:0] entrance_y,
    input  wire [63:0] entrance_z,
    input  wire [63:0] sigma_fp,
    input  wire [63:0] rho_fp,
    input  wire [63:0] beta_fp,
    output reg  [63:0] thread_x,
    output reg  [63:0] thread_y,
    output reg  [63:0] thread_z,
    output wire        busy,
    output reg         turn_done
);
    // Fixed wire-twist rotations cost ZERO gates in silicon
    function [63:0] rotl64(input [63:0] v, input [5:0] r);
        rotl64 = (v << r) | (v >> (7'd64 - {1'b0, r}));
    endfunction

    wire [63:0] s_odd = (sigma_fp << 17) | 64'd1;
    wire [63:0] r_odd = (rho_fp   << 17) | 64'd1;
    wire [63:0] b_odd = (beta_fp  << 17) | 64'd1;

    reg        running;
    reg        dir_latched;
    reg  [1:0] step_idx;
    reg        beat;
    reg  [63:0] prod1;
    reg  [63:0] prod2;

    assign busy = running;

    // Spin forward: D1 -> D2 -> D3 (0,1,2). Unwind home: D3 -> D2 -> D1 (2,1,0).
    wire [1:0] active_stage = dir_latched ? (2'd2 - step_idx) : step_idx;

    // 3:1 TDM switch sharing one pair of 64-bit multipliers across all 3 strands
    reg [63:0] mul_a1, mul_b1, mul_a2, mul_b2;
    always @(*) begin
        case (active_stage)
            2'd0: begin
                mul_a1 = s_odd;
                mul_b1 = thread_y - thread_z;
                mul_a2 = thread_y;
                mul_b2 = thread_z | 64'd1;
            end
            2'd1: begin
                mul_a1 = thread_x;
                mul_b1 = (r_odd - thread_z) | 64'd1;
                mul_a2 = r_odd;
                mul_b2 = rotl64(thread_x ^ thread_z, 6'd19);
            end
            default: begin
                mul_a1 = thread_x;
                mul_b1 = thread_y | 64'd1;
                mul_a2 = b_odd;
                mul_b2 = thread_x ^ thread_y;
            end
        endcase
    end

    // Two-synapse relay Beat 1: fold zero-gate wire twists
    wire [63:0] delta_d1 = rotl64(prod1 ^ rotl64(prod2, 6'd23), 6'd13);
    wire [63:0] delta_d2 = rotl64(prod1 ^ prod2, 6'd29);
    wire [63:0] delta_d3 = rotl64((prod1 - prod2) ^ rotl64(prod1, 6'd31), 6'd17);

    always @(posedge clk) begin
        if (!rst_n) begin
            thread_x    <= 64'd0;
            thread_y    <= 64'd0;
            thread_z    <= 64'd0;
            running     <= 1'b0;
            dir_latched <= 1'b0;
            step_idx    <= 2'd0;
            beat        <= 1'b0;
            prod1       <= 64'd0;
            prod2       <= 64'd0;
            turn_done   <= 1'b0;
        end else begin
            turn_done <= 1'b0;

            if (load_entrance) begin
                thread_x <= entrance_x;
                thread_y <= entrance_y;
                thread_z <= entrance_z;
                running  <= 1'b0;
                step_idx <= 2'd0;
                beat     <= 1'b0;
            end else if (!running && spin_en) begin
                running     <= 1'b1;
                dir_latched <= unwind_dir;
                step_idx    <= 2'd0;
                beat        <= 1'b0;
            end else if (running) begin
                if (!beat) begin
                    prod1 <= mul_a1 * mul_b1;
                    prod2 <= mul_a2 * mul_b2;
                    beat  <= 1'b1;
                end else begin
                    case (active_stage)
                        2'd0: thread_x <= dir_latched ? (thread_x - delta_d1) : (thread_x + delta_d1);
                        2'd1: thread_y <= dir_latched ? (thread_y - delta_d2) : (thread_y + delta_d2);
                        default: thread_z <= dir_latched ? (thread_z - delta_d3) : (thread_z + delta_d3);
                    endcase

                    beat <= 1'b0;
                    if (step_idx == 2'd2) begin
                        running   <= 1'b0;
                        step_idx  <= 2'd0;
                        turn_done <= 1'b1;
                    end else begin
                        step_idx  <= step_idx + 2'd1;
                    end
                end
            end
        end
    end
endmodule

`default_nettype wire
