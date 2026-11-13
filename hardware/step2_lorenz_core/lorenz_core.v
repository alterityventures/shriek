`default_nettype none

module lorenz_core (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        load_seed,
    input  wire        step_en,
    input  wire        rewind_dir,
    input  wire [63:0] seed_x,
    input  wire [63:0] seed_y,
    input  wire [63:0] seed_z,
    input  wire [63:0] sigma_fp,
    input  wire [63:0] rho_fp,
    input  wire [63:0] beta_fp,
    output reg  [63:0] state_x,
    output reg  [63:0] state_y,
    output reg  [63:0] state_z,
    output wire        busy,
    output reg         turn_done
);
    // Fixed barrel rotations cost ZERO LUTs in silicon — just diagonal wire routing!
    function [63:0] rotl64(input [63:0] v, input [5:0] r);
        rotl64 = (v << r) | (v >> (7'd64 - {1'b0, r}));
    endfunction

    wire [63:0] s_odd = (sigma_fp << 17) | 64'd1;
    wire [63:0] r_odd = (rho_fp   << 17) | 64'd1;
    wire [63:0] b_odd = (beta_fp  << 17) | 64'd1;

    // 3 stages per turn (0..2), 2 clock beats per stage (beat 0: multiply, beat 1: mix & add/sub)
    reg        running;
    reg        dir_latched;
    reg  [1:0] step_idx;
    reg        beat;
    reg  [63:0] prod1;
    reg  [63:0] prod2;

    assign busy = running;

    // Forward runs D1 -> D2 -> D3 (0,1,2); Rewind runs D3 -> D2 -> D1 (2,1,0)
    wire [1:0] active_stage = dir_latched ? (2'd2 - step_idx) : step_idx;

    // Resource sharing: multiplex ONE pair of 64-bit multipliers across all 3 Lorenz equations
    reg [63:0] mul_a1, mul_b1, mul_a2, mul_b2;
    always @(*) begin
        case (active_stage)
            2'd0: begin
                mul_a1 = s_odd;
                mul_b1 = state_y - state_z;
                mul_a2 = state_y;
                mul_b2 = state_z | 64'd1;
            end
            2'd1: begin
                mul_a1 = state_x;
                mul_b1 = (r_odd - state_z) | 64'd1;
                mul_a2 = r_odd;
                mul_b2 = rotl64(state_x ^ state_z, 6'd19);
            end
            default: begin
                mul_a1 = state_x;
                mul_b1 = state_y | 64'd1;
                mul_a2 = b_odd;
                mul_b2 = state_x ^ state_y;
            end
        endcase
    end

    // Combinational mix from registered products (Beat 1)
    wire [63:0] delta_d1 = rotl64(prod1 ^ rotl64(prod2, 6'd23), 6'd13);
    wire [63:0] delta_d2 = rotl64(prod1 ^ prod2, 6'd29);
    wire [63:0] delta_d3 = rotl64((prod1 - prod2) ^ rotl64(prod1, 6'd31), 6'd17);

    always @(posedge clk) begin
        if (!rst_n) begin
            state_x     <= 64'd0;
            state_y     <= 64'd0;
            state_z     <= 64'd0;
            running     <= 1'b0;
            dir_latched <= 1'b0;
            step_idx    <= 2'd0;
            beat        <= 1'b0;
            prod1       <= 64'd0;
            prod2       <= 64'd0;
            turn_done   <= 1'b0;
        end else begin
            turn_done <= 1'b0;

            if (load_seed) begin
                state_x  <= seed_x;
                state_y  <= seed_y;
                state_z  <= seed_z;
                running  <= 1'b0;
                step_idx <= 2'd0;
                beat     <= 1'b0;
            end else if (!running && step_en) begin
                running     <= 1'b1;
                dir_latched <= rewind_dir;
                step_idx    <= 2'd0;
                beat        <= 1'b0;
            end else if (running) begin
                if (!beat) begin
                    // Beat 0: latch the two 64-bit DSP products into pipeline flip-flops
                    prod1 <= mul_a1 * mul_b1;
                    prod2 <= mul_a2 * mul_b2;
                    beat  <= 1'b1;
                end else begin
                    // Beat 1: fold zero-gate wire rotations and update one coordinate
                    case (active_stage)
                        2'd0: state_x <= dir_latched ? (state_x - delta_d1) : (state_x + delta_d1);
                        2'd1: state_y <= dir_latched ? (state_y - delta_d2) : (state_y + delta_d2);
                        default: state_z <= dir_latched ? (state_z - delta_d3) : (state_z + delta_d3);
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
