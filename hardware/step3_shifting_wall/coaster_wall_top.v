`timescale 1ns / 1ps
`default_nettype none

// Step 3: Self-Shifting Labyrinth Wall Organ (coaster_wall_top.v)
// Wires Step 2 (ariadne_thread @ 40 MHz) into the Gigabit wire gate (@ 125 MHz)
// across a 2-flip-flop clock-domain airlock, rolling ports down a 3-stage conveyor:
//   next_port_buf -> active_port -> grace_port -> retired_port (tripwire!)
module coaster_wall_top #(
    parameter [63:0] EPOCH_TICKS = 64'd80
) (
    input  wire        clk_wire,      // 125 MHz (8 ns) inline Ethernet wire island
    input  wire        clk_ctrl,      //  40 MHz (25 ns) Ariadne control-plane island
    input  wire        rst_n,
    input  wire [63:0] entrance_x,
    input  wire [63:0] entrance_y,
    input  wire [63:0] entrance_z,
    input  wire [63:0] sigma_fp,
    input  wire [63:0] rho_fp,
    input  wire [63:0] beta_fp,
    input  wire        pkt_valid,
    input  wire [15:0] dst_port,
    input  wire        force_rotate,
    output wire        wire_armed,
    output reg  [63:0] mono_tick,
    output reg  [31:0] epoch_slot,
    output reg  [15:0] active_port,
    output reg  [15:0] grace_port,
    output reg  [15:0] retired_port,
    output reg         pass_pkt,
    output reg         pass_grace,
    output reg         tripwire_irq
);
    // =========================================================================
    // ISLAND A: 40 MHz Control Plane (Ariadne's Thread + Port Whitening)
    // =========================================================================
    reg         load_entrance;
    reg         spin_en;
    wire [63:0] thread_x, thread_y, thread_z;
    wire        ariadne_busy, turn_done;

    ariadne_thread u_ariadne (
        .clk           (clk_ctrl),
        .rst_n         (rst_n),
        .load_entrance (load_entrance),
        .spin_en       (spin_en),
        .unwind_dir    (1'b0),
        .entrance_x    (entrance_x),
        .entrance_y    (entrance_y),
        .entrance_z    (entrance_z),
        .sigma_fp      (sigma_fp),
        .rho_fp        (rho_fp),
        .beta_fp       (beta_fp),
        .thread_x      (thread_x),
        .thread_y      (thread_y),
        .thread_z      (thread_z),
        .busy          (ariadne_busy),
        .turn_done     (turn_done)
    );

    // Map 192-bit thread state uniformly into [20000 .. 60999] without division
    wire [63:0] y_rot   = {thread_y[56:0], thread_y[63:57]};
    wire [63:0] z_rot   = {thread_z[50:0], thread_z[63:51]};
    wire [63:0] mix64   = thread_x ^ y_rot ^ z_rot;
    wire [15:0] fold16  = mix64[63:48] ^ mix64[47:32] ^ mix64[31:16] ^ mix64[15:0];
    wire [31:0] scaled  = fold16 * 16'd41000;
    wire [15:0] wh_port = 16'd20000 + scaled[31:16];

    localparam [2:0]
        C_BOOT_LOAD = 3'd0,
        C_WAIT_LOAD = 3'd1,
        C_LATCH_EP0 = 3'd2,
        C_SPIN      = 3'd3,
        C_PUBLISH   = 3'd4,
        C_IDLE      = 3'd5;

    reg [2:0]  ctrl_state;
    reg [15:0] ep0_port;
    reg        ep0_ready;
    reg [15:0] staged_port;
    reg        ready_toggle;

    // 2-FF synchronizer bringing epoch-rotation requests from 125 MHz -> 40 MHz
    reg req_toggle;
    reg req_s1, req_s2, req_s3;

    always @(posedge clk_ctrl) begin
        if (!rst_n) begin
            ctrl_state    <= C_BOOT_LOAD;
            load_entrance <= 1'b0;
            spin_en       <= 1'b0;
            ep0_port      <= 16'd0;
            ep0_ready     <= 1'b0;
            staged_port   <= 16'd0;
            ready_toggle  <= 1'b0;
            req_s1        <= 1'b0;
            req_s2        <= 1'b0;
            req_s3        <= 1'b0;
        end else begin
            req_s1        <= req_toggle;
            req_s2        <= req_s1;
            req_s3        <= req_s2;
            load_entrance <= 1'b0;
            spin_en       <= 1'b0;

            case (ctrl_state)
                C_BOOT_LOAD: begin
                    load_entrance <= 1'b1;
                    ctrl_state    <= C_WAIT_LOAD;
                end
                C_WAIT_LOAD: begin
                    ctrl_state <= C_LATCH_EP0;
                end
                C_LATCH_EP0: begin
                    ep0_port   <= wh_port;
                    spin_en    <= 1'b1;
                    ctrl_state <= C_SPIN;
                end
                C_SPIN: begin
                    ep0_ready <= 1'b1;
                    if (turn_done) begin
                        staged_port <= wh_port;
                        ctrl_state  <= C_PUBLISH;
                    end
                end
                C_PUBLISH: begin
                    ready_toggle <= ~ready_toggle;
                    ctrl_state   <= C_IDLE;
                end
                default: begin
                    if (req_s2 ^ req_s3) begin
                        spin_en    <= 1'b1;
                        ctrl_state <= C_SPIN;
                    end
                end
            endcase
        end
    end

    // =========================================================================
    // ISLAND B: 125 MHz Gigabit Wire Plane (Conveyor + 1-Cycle Packet Reflex)
    // =========================================================================
    reg        armed;
    reg        grace_valid;
    reg        retired_valid;
    reg [63:0] epoch_timer;
    reg [15:0] next_port_buf;

    // 2-FF synchronizers bringing pre-baked ports from 40 MHz -> 125 MHz
    reg ep0_s1, ep0_s2;
    reg rdy_s1, rdy_s2, rdy_s3;

    assign wire_armed = armed;

    wire hit_active  = armed && (dst_port == active_port);
    wire hit_grace   = armed && grace_valid && (dst_port == grace_port);
    wire hit_retired = armed && retired_valid && (dst_port == retired_port);

    always @(posedge clk_wire) begin
        if (!rst_n) begin
            mono_tick     <= 64'd0;
            epoch_slot    <= 32'd0;
            epoch_timer   <= 64'd0;
            armed         <= 1'b0;
            grace_valid   <= 1'b0;
            retired_valid <= 1'b0;
            active_port   <= 16'd0;
            grace_port    <= 16'd0;
            retired_port  <= 16'd0;
            next_port_buf <= 16'd0;
            req_toggle    <= 1'b0;
            ep0_s1        <= 1'b0;
            ep0_s2        <= 1'b0;
            rdy_s1        <= 1'b0;
            rdy_s2        <= 1'b0;
            rdy_s3        <= 1'b0;
            pass_pkt      <= 1'b0;
            pass_grace    <= 1'b0;
            tripwire_irq  <= 1'b0;
        end else begin
            mono_tick <= mono_tick + 64'd1;

            ep0_s1 <= ep0_ready;
            ep0_s2 <= ep0_s1;
            rdy_s1 <= ready_toggle;
            rdy_s2 <= rdy_s1;
            rdy_s3 <= rdy_s2;

            if (rdy_s2 ^ rdy_s3) begin
                next_port_buf <= staged_port;
            end

            if (!armed) begin
                if (ep0_s2) begin
                    active_port <= ep0_port;
                    armed       <= 1'b1;
                    epoch_timer <= 64'd0;
                end
            end else begin
                if ((epoch_timer == EPOCH_TICKS - 64'd1) || force_rotate) begin
                    // Atomic 1-cycle conveyor shift — zero dropped frames!
                    retired_port  <= grace_port;
                    grace_port    <= active_port;
                    active_port   <= next_port_buf;
                    retired_valid <= grace_valid;
                    grace_valid   <= 1'b1;
                    epoch_slot    <= epoch_slot + 32'd1;
                    epoch_timer   <= 64'd0;
                    req_toggle    <= ~req_toggle;
                end else begin
                    epoch_timer   <= epoch_timer + 64'd1;
                end
            end

            // Single-cycle (8 ns) wire classification
            pass_pkt     <= pkt_valid && (hit_active || hit_grace);
            pass_grace   <= pkt_valid && hit_grace;
            tripwire_irq <= pkt_valid && hit_retired;
        end
    end
endmodule

`default_nettype wire
