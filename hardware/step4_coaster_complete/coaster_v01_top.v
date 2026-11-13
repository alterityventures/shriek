`timescale 1ns / 1ps
`default_nettype none

// Complete Coaster v0.1 Silicon Core (coaster_v01_top.v)
// Unites Ariadne's Thread + Shifting-Wall Conveyor + 4-Wire SPI Nerve + IRQ
// + The Navidson Gauge (5/8 interior-vs-exterior temporal & vanished-hallway detector)
// + AutonomicSafetyGate quarantine shutter & early wall-rotation reflex.
module coaster_v01_top #(
    parameter [63:0] EPOCH_TICKS = 64'd120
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
    // Inline wire packet interface
    input  wire        pkt_valid,
    input  wire [15:0] dst_port,
    output wire        pass_pkt,
    output wire        pass_grace,
    output wire        irq_out,
    // 4-wire SPI nerve to Python coaster.py / Nano ESP32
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

    // The Navidson Constant: 5/8 of an epoch in monotonic crystal ticks (zero division: *5 >> 3).
    // Trips if exterior wall-clock claims balk on leap seconds / NTP drag beyond 5/8 of an epoch!
    localparam [31:0] NAVIDSON_FIVE_EIGHTHS = (EPOCH_TICKS[31:0] * 32'd5) >> 3;

    wire        wire_armed;
    wire [63:0] mono_tick;
    wire [31:0] epoch_slot;
    wire [15:0] active_port, grace_port, retired_port;
    wire        raw_pass_pkt;
    wire        raw_tripwire_irq;

    reg         quarantine_lock;
    reg         navidson_latched;
    reg  [15:0] navidson_count;
    reg  [31:0] sof_mono_tick;
    reg  [31:0] navidson_skew;
    reg         navidson_survey_pend;
    reg         navidson_skew_hit;
    reg         force_rotate_pulse;

    wire navidson_event = raw_tripwire_irq || navidson_skew_hit;

    assign pass_pkt = raw_pass_pkt && !quarantine_lock;
    assign irq_out  = navidson_latched || raw_tripwire_irq;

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

    // 64-bit MISO telemetry word: [63:56]=status, [55:48]=epoch, [47:32]=active_port,
    //                             [31:16]=navidson_count, [15:0]=mono_tick[15:0]
    wire [7:0]  status_byte    = {4'hA, wire_armed, quarantine_lock, navidson_latched, pass_grace};
    wire [63:0] telemetry_word = {status_byte, epoch_slot[7:0], active_port, navidson_count, mono_tick[15:0]};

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

    wire _unused_ok = &{1'b0, cmd_arg[55:32], epoch_slot[31:8], mono_tick[63:32], grace_port, retired_port};

    always @(posedge clk_wire) begin
        if (!rst_n) begin
            quarantine_lock      <= 1'b0;
            navidson_latched     <= 1'b0;
            navidson_count       <= 16'd0;
            sof_mono_tick        <= 32'd0;
            navidson_skew        <= 32'd0;
            navidson_survey_pend <= 1'b0;
            navidson_skew_hit    <= 1'b0;
            force_rotate_pulse   <= 1'b0;
        end else begin
            force_rotate_pulse   <= 1'b0;
            navidson_survey_pend <= 1'b0;
            navidson_skew_hit    <= navidson_survey_pend && (navidson_skew > NAVIDSON_FIVE_EIGHTHS);

            // Hardware Start-of-Frame timestamp capture (eliminates SPI SCLK serialization delay)
            if (spi_sof) begin
                sof_mono_tick <= mono_tick[31:0];
            end

            // Navidson anomaly: vanished-hallway touch OR >5/8 exterior-vs-interior clock skew
            if (navidson_event) begin
                navidson_latched <= 1'b1;
                if (navidson_count != 16'hFFFF) begin
                    navidson_count <= navidson_count + ((raw_tripwire_irq && navidson_skew_hit) ? 16'd2 : 16'd1);
                end
            end

            if (cmd_valid) begin
                case (cmd_opcode)
                    CMD_CLEAR_IRQ:      if (!navidson_event) navidson_latched <= 1'b0;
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
