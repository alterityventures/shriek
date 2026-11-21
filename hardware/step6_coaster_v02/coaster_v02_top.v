`timescale 1ns / 1ps
`default_nettype none

// Complete Coaster v0.2 Fused Silicon Organism (coaster_v02_top.v)
//
// Fuses all five progressive organs onto a single Lattice ECP5-25F die:
//   1. Step 1+3: Dual-clock Shifting-Wall Conveyor (active -> grace -> retired)
//   2. Step 2  : 40 MHz Reversible 192-bit Lorenz Ariadne Thread
//   3. Step 4  : 4-Wire 64-bit Mode-0 SPI Nerve + Starter-Pistol Navidson 5/8 Gauge
//   4. Step 5  : (n-1) Holographic LIF Spiking Edge Watcher + VSM Algedonic Reflex
//
// Autonomic Spinal Reflex:
//   - Single-axis LIF spike increments `spike_count` without interrupting wire flow.
//   - Multi-axis coincidence (`algedonic_irq == 1`) autonomously latches
//     `quarantine_lock <= 1` in 1 wire clock (8 ns) and raises `irq_out = 1`
//     before host software even polls SPI.
module coaster_v02_top #(
    parameter [63:0] EPOCH_TICKS = 64'd120,
    parameter [15:0] LIF_THRESH  = 16'd1000
) (
    input  wire        clk_wire,      // 125 MHz Gigabit wire clock
    input  wire        clk_ctrl,      //  40 MHz Ariadne control clock
    input  wire        rst_n,
    input  wire [63:0] entrance_x,
    input  wire [63:0] entrance_y,
    input  wire [63:0] entrance_z,
    input  wire [63:0] sigma_fp,
    input  wire [63:0] rho_fp,
    input  wire [63:0] beta_fp,
    // Inline Gigabit wire packet + (n-1) surface observation interface
    input  wire        pkt_valid,
    input  wire [15:0] dst_port,
    input  wire        obs_valid,
    input  wire [63:0] surface_obs,
    output wire [63:0] comoving_expect,
    output wire        pass_pkt,
    output wire        pass_grace,
    output wire        irq_out,
    // 4-wire SPI peripheral nerve to ESP32 / coaster.py
    input  wire        spi_cs_n,
    input  wire        spi_sclk,
    input  wire        spi_mosi,
    output wire        spi_miso
);
    localparam [7:0]
        CMD_NOP             = 8'h00,
        CMD_CLEAR_IRQ       = 8'h01,
        CMD_QUARANTINE_ON   = 8'h02,
        CMD_QUARANTINE_OFF  = 8'h03,
        CMD_FORCE_ROTATE    = 8'h04,
        CMD_NAVIDSON_SURVEY = 8'h05;

    localparam [31:0] NAVIDSON_FIVE_EIGHTHS = (EPOCH_TICKS[31:0] * 32'd5) >> 3;

    wire        wire_armed;
    wire [63:0] mono_tick;
    wire [31:0] epoch_slot;
    wire [15:0] active_port, grace_port, retired_port;
    wire        raw_pass_pkt;
    wire        raw_tripwire_irq;

    // Holographic (n-1) bulk expectation derived internally from live Labyrinth state
    wire [63:0] bulk_expect = {
        active_port ^ 16'h5A3C,
        grace_port  ^ 16'hC3A5,
        epoch_slot[15:0] ^ active_port,
        active_port
    };
    assign comoving_expect = bulk_expect;

    wire [3:0]  lif_spike_out;
    wire        raw_algedonic_irq;
    wire [15:0] v_mem0, v_mem1, v_mem2, v_mem3;
    wire [15:0] total_spikes;

    reg         quarantine_lock;
    reg         navidson_latched;
    reg         algedonic_latched;
    reg  [7:0]  navidson_count;
    reg  [31:0] sof_mono_tick;
    reg  [31:0] navidson_skew;
    reg         navidson_survey_pend;
    reg         navidson_skew_hit;
    reg         force_rotate_pulse;

    wire navidson_event = raw_tripwire_irq || navidson_skew_hit;
    wire [7:0] spike_sat = (total_spikes > 16'h00FF) ? 8'hFF : total_spikes[7:0];

    assign pass_pkt = raw_pass_pkt && !quarantine_lock;
    assign irq_out  = navidson_latched || algedonic_latched || raw_tripwire_irq || raw_algedonic_irq;

    coaster_wall_top #(
        .EPOCH_TICKS(EPOCH_TICKS)
    ) u_wall (
        .clk_wire     (clk_wire),
        .clk_ctrl     (clk_ctrl),
        .rst_n        (rst_n),
        .entrance_x   (entrance_x),
        .entrance_y   (entrance_y),
        .entrance_z   (entrance_z),
        .sigma_fp     (sigma_fp),
        .rho_fp       (rho_fp),
        .beta_fp      (beta_fp),
        .pkt_valid    (pkt_valid),
        .dst_port     (dst_port),
        .force_rotate (force_rotate_pulse),
        .wire_armed   (wire_armed),
        .mono_tick    (mono_tick),
        .epoch_slot   (epoch_slot),
        .active_port  (active_port),
        .grace_port   (grace_port),
        .retired_port (retired_port),
        .pass_pkt     (raw_pass_pkt),
        .pass_grace   (pass_grace),
        .tripwire_irq (raw_tripwire_irq)
    );

    edge_watcher_lif #(
        .V_THRESH     (LIF_THRESH),
        .LEAK_SHIFT   (3),
        .REFRAC_TICKS (4'd6),
        .COINC_WINDOW (4'd8)
    ) u_watcher (
        .clk           (clk_wire),
        .rst_n         (rst_n),
        .obs_valid     (obs_valid && wire_armed),
        .surface_obs   (surface_obs),
        .bulk_expect   (bulk_expect),
        .spike_out     (lif_spike_out),
        .algedonic_irq (raw_algedonic_irq),
        .v_mem0        (v_mem0),
        .v_mem1        (v_mem1),
        .v_mem2        (v_mem2),
        .v_mem3        (v_mem3),
        .total_spikes  (total_spikes)
    );

    // 64-bit MISO v0.2 frame (magic 0xB):
    //   [63:60]=4'hB, [59:56]={armed, quarantine, navidson, algedonic},
    //   [55:48]=epoch[7:0], [47:32]=active_port,
    //   [31:24]=navidson_count, [23:16]=spike_sat, [15:0]=mono_tick[15:0]
    wire [7:0]  status_byte    = {4'hB, wire_armed, quarantine_lock, navidson_latched, algedonic_latched};
    wire [63:0] telemetry_word = {
        status_byte,
        epoch_slot[7:0],
        active_port,
        navidson_count,
        spike_sat,
        mono_tick[15:0]
    };

    wire        spi_sof;
    wire        cmd_valid;
    wire [7:0]  cmd_opcode;
    wire [55:0] cmd_arg;

    spi_nerve u_spi (
        .clk          (clk_wire),
        .rst_n        (rst_n),
        .spi_cs_n     (spi_cs_n),
        .spi_sclk     (spi_sclk),
        .spi_mosi     (spi_mosi),
        .spi_miso     (spi_miso),
        .telemetry_in (telemetry_word),
        .spi_sof      (spi_sof),
        .cmd_valid    (cmd_valid),
        .cmd_opcode   (cmd_opcode),
        .cmd_arg      (cmd_arg)
    );

    wire _unused_ok = &{
        1'b0,
        cmd_arg[55:32],
        epoch_slot[31:8],
        mono_tick[63:32],
        retired_port,
        pass_grace,
        lif_spike_out,
        v_mem0,
        v_mem1,
        v_mem2,
        v_mem3
    };

    always @(posedge clk_wire) begin
        if (!rst_n) begin
            quarantine_lock      <= 1'b0;
            navidson_latched     <= 1'b0;
            algedonic_latched    <= 1'b0;
            navidson_count       <= 8'd0;
            sof_mono_tick        <= 32'd0;
            navidson_skew        <= 32'd0;
            navidson_survey_pend <= 1'b0;
            navidson_skew_hit    <= 1'b0;
            force_rotate_pulse   <= 1'b0;
        end else begin
            force_rotate_pulse   <= 1'b0;
            navidson_survey_pend <= 1'b0;
            navidson_skew_hit    <= navidson_survey_pend && (navidson_skew > NAVIDSON_FIVE_EIGHTHS);

            if (spi_sof) begin
                sof_mono_tick <= mono_tick[31:0];
            end

            if (navidson_event) begin
                navidson_latched <= 1'b1;
                if (navidson_count != 8'hFF) begin
                    navidson_count <= navidson_count + 8'd1;
                end
            end

            // Autonomic spinal reflex: multi-axis algedonic spike closes inline shutter in 8 ns!
            if (raw_algedonic_irq) begin
                algedonic_latched <= 1'b1;
                quarantine_lock   <= 1'b1;
            end

            if (cmd_valid) begin
                case (cmd_opcode)
                    CMD_CLEAR_IRQ: begin
                        if (!navidson_event)    navidson_latched  <= 1'b0;
                        if (!raw_algedonic_irq) algedonic_latched <= 1'b0;
                    end
                    CMD_QUARANTINE_ON:  quarantine_lock    <= 1'b1;
                    CMD_QUARANTINE_OFF: quarantine_lock    <= 1'b0;
                    CMD_FORCE_ROTATE:   force_rotate_pulse <= 1'b1;
                    CMD_NAVIDSON_SURVEY: begin
                        navidson_skew        <= (sof_mono_tick >= cmd_arg[31:0])
                                                ? (sof_mono_tick - cmd_arg[31:0])
                                                : (cmd_arg[31:0] - sof_mono_tick);
                        navidson_survey_pend <= 1'b1;
                    end
                    default: ;
                endcase
            end
        end
    end
endmodule

`default_nettype wire
