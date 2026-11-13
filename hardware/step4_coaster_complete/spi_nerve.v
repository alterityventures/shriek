`timescale 1ns / 1ps
`default_nettype none

// Step 4: 4-Wire Full-Duplex SPI Peripheral Nerve (Mode 0: CPOL=0, CPHA=0)
// Oversampled inside clk_wire (125 MHz) via a 2-flip-flop airlock — zero extra
// clock trees required! Every 64-bit transaction simultaneously streams out a
// frozen 64-bit telemetry frame on MISO while shifting in an 8-bit opcode +
// 56-bit argument on MOSI, pulsing spi_sof on the exact CS_N falling edge so
// hardware time surveys have zero SPI baud-rate serialization bias.
// Partial or glitched frames (bit_cnt != 64) fail closed.
module spi_nerve (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        spi_cs_n,
    input  wire        spi_sclk,
    input  wire        spi_mosi,
    output wire        spi_miso,
    input  wire [63:0] telemetry_in,
    output wire        spi_sof,
    output reg         cmd_valid,
    output reg  [7:0]  cmd_opcode,
    output reg  [55:0] cmd_arg
);
    reg cs_s1, cs_s2, cs_s3;
    reg sclk_s1, sclk_s2, sclk_s3;
    reg mosi_s1, mosi_s2;

    reg [63:0] tx_shift;
    reg [63:0] rx_shift;
    reg [6:0]  bit_cnt;

    assign spi_miso = spi_cs_n ? 1'b0 : tx_shift[63];

    wire cs_fell   =  cs_s3 && !cs_s2;
    wire cs_rose   = !cs_s3 &&  cs_s2;
    wire sclk_rose = !sclk_s3 &&  sclk_s2;
    wire sclk_fell =  sclk_s3 && !sclk_s2;

    assign spi_sof = cs_fell;

    always @(posedge clk) begin
        if (!rst_n) begin
            cs_s1      <= 1'b1;
            cs_s2      <= 1'b1;
            cs_s3      <= 1'b1;
            sclk_s1    <= 1'b0;
            sclk_s2    <= 1'b0;
            sclk_s3    <= 1'b0;
            mosi_s1    <= 1'b0;
            mosi_s2    <= 1'b0;
            tx_shift   <= 64'd0;
            rx_shift   <= 64'd0;
            bit_cnt    <= 7'd0;
            cmd_valid  <= 1'b0;
            cmd_opcode <= 8'd0;
            cmd_arg    <= 56'd0;
        end else begin
            cs_s1   <= spi_cs_n;
            cs_s2   <= cs_s1;
            cs_s3   <= cs_s2;
            sclk_s1 <= spi_sclk;
            sclk_s2 <= sclk_s1;
            sclk_s3 <= sclk_s2;
            mosi_s1 <= spi_mosi;
            mosi_s2 <= mosi_s1;

            cmd_valid <= 1'b0;

            if (cs_fell) begin
                // Atomic snapshot at Start-of-Frame — zero torn reads mid-shift!
                tx_shift <= telemetry_in;
                rx_shift <= 64'd0;
                bit_cnt  <= 7'd0;
            end else if (!cs_s2) begin
                if (sclk_rose) begin
                    rx_shift <= {rx_shift[62:0], mosi_s2};
                    bit_cnt  <= bit_cnt + 7'd1;
                end else if (sclk_fell) begin
                    tx_shift <= {tx_shift[62:0], 1'b0};
                end
            end else if (cs_rose) begin
                if (bit_cnt == 7'd64) begin
                    cmd_valid  <= 1'b1;
                    cmd_opcode <= rx_shift[63:56];
                    cmd_arg    <= rx_shift[55:0];
                end
            end
        end
    end
endmodule

`default_nettype wire
