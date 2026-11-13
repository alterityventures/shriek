`timescale 1ns / 1ps
`default_nettype none

module tb_coaster_complete;
    reg         clk_wire  = 1'b0;
    reg         clk_ctrl  = 1'b0;
    reg         rst_n     = 1'b0;
    reg         pkt_valid = 1'b0;
    reg  [15:0] dst_port  = 16'd0;

    reg         spi_cs_n  = 1'b1;
    reg         spi_sclk  = 1'b0;
    reg         spi_mosi  = 1'b0;
    wire        spi_miso;

    wire        pass_pkt, pass_grace, irq_out;

    localparam [63:0] ENT_X      = 64'hcafebabe_12345678;
    localparam [63:0] ENT_Y      = 64'h0ddc0ffe_e0ddf00d;
    localparam [63:0] ENT_Z      = 64'h31415926_53589793;
    localparam [63:0] TRUE_SIGMA = 64'h0000000a_8eea2f76;
    localparam [63:0] TRUE_RHO   = 64'h0000001b_80787aae;
    localparam [63:0] TRUE_BETA  = 64'h00000002_cbaaf9ea;

    // 125 MHz wire clock (8 ns) + 40 MHz Ariadne clock (25 ns)
    always #4    clk_wire = ~clk_wire;
    always #12.5 clk_ctrl = ~clk_ctrl;

    // 8000 wire ticks = 64 us per epoch (NAVIDSON_FIVE_EIGHTHS = 5000 ticks), giving plenty
    // of mid-epoch room for multiple 6.58 us 64-bit SPI transactions without background rollover!
    coaster_v01_top #(
        .EPOCH_TICKS(64'd8000)
    ) dut (
        .clk_wire   (clk_wire),
        .clk_ctrl   (clk_ctrl),
        .rst_n      (rst_n),
        .entrance_x (ENT_X),
        .entrance_y (ENT_Y),
        .entrance_z (ENT_Z),
        .sigma_fp   (TRUE_SIGMA),
        .rho_fp     (TRUE_RHO),
        .beta_fp    (TRUE_BETA),
        .pkt_valid  (pkt_valid),
        .dst_port   (dst_port),
        .pass_pkt   (pass_pkt),
        .pass_grace (pass_grace),
        .irq_out    (irq_out),
        .spi_cs_n   (spi_cs_n),
        .spi_sclk   (spi_sclk),
        .spi_mosi   (spi_mosi),
        .spi_miso   (spi_miso)
    );

    // Master SPI Mode-0 64-bit exchange @ 10 MHz (100 ns per bit)
    task spi_xfer64(
        input  [7:0]  opcode,
        input  [55:0] arg,
        output [63:0] rx_word
    );
        integer i;
        reg [63:0] tx_word;
        begin
            tx_word  = {opcode, arg};
            rx_word  = 64'd0;
            spi_sclk = 1'b0;
            spi_cs_n = 1'b0;
            spi_mosi = tx_word[63];
            #60;
            for (i = 63; i >= 0; i = i - 1) begin
                spi_mosi = tx_word[i];
                #50;
                spi_sclk = 1'b1;
                rx_word[i] = spi_miso;
                #50;
                spi_sclk = 1'b0;
            end
            #60;
            spi_cs_n = 1'b1;
            spi_mosi = 1'b0;
            #60;
        end
    endtask

    task fire_wire_pkt(input [15:0] port_num, output got_pass);
        begin
            @(negedge clk_wire);
            pkt_valid = 1'b1;
            dst_port  = port_num;
            @(posedge clk_wire); #1;
            got_pass  = pass_pkt;
            @(negedge clk_wire);
            pkt_valid = 1'b0;
            dst_port  = 16'd0;
        end
    endtask

    reg [63:0] telem;
    reg        passed;

    initial begin
        $timeformat(-9, 0, " ns", 9);
        $dumpfile("/tmp/shriek_coaster_v01/coaster_v01.vcd");
        $dumpvars(0, tb_coaster_complete);

        repeat (2) @(posedge clk_ctrl);
        @(negedge clk_wire) rst_n = 1'b1;

        // Wait until Epoch 2 (active=37612, grace=32908, retired=54683)
        wait (dut.epoch_slot == 32'd2);
        #100;

        // ACT 1: Read calm telemetry over 4-wire SPI (CMD_NOP = 0x00)
        spi_xfer64(8'h00, 56'd0, telem);
        $display("\n[ACT 1: SPI TELEMETRY READ @ %t]", $time);
        $display("  MISO raw=%016x | status=%02x  epoch=%0d  active_port=%0d  navidson=%0d",
                 telem, telem[63:56], telem[55:48], telem[47:32], telem[31:16]);
        if (telem[63:60] !== 4'hA || telem[55:48] !== 8'd2 || telem[47:32] !== 16'd37612)
            $fatal(1, "Act 1 SPI telemetry framing mismatch!");

        // ACT 2: Intruder knocks on vanished Epoch-0 doorway (54683) -> IRQ fires in 8 ns!
        fire_wire_pkt(16'd54683, passed);
        $display("\n[ACT 2: VANISHED HALLWAY / MINOTAUR HIT @ %t] pass=%b  irq_out=%b", $time, passed, irq_out);
        if (passed !== 1'b0 || irq_out !== 1'b1)
            $fatal(1, "Expected vanished doorway drop + sticky irq_out=1!");

        // Host responds to IRQ over SPI with CMD_FORCE_ROTATE (0x04), then clears IRQ (0x01)
        spi_xfer64(8'h04, 56'd0, telem);
        spi_xfer64(8'h01, 56'd0, telem);
        $display("[ACT 2: SPI CMD_FORCE_ROTATE] new_epoch=%0d  new_active_port=%0d  navidson=%0d  irq_out=%b",
                 telem[55:48], telem[47:32], telem[31:16], irq_out);
        if (telem[47:32] !== 16'd54319 || telem[31:16] !== 16'd1 || irq_out !== 1'b0)
            $fatal(1, "Expected early wall shift to port 54319, navidson_count=1, cleared irq_out!");

        // ACT 3: The Navidson 5/8" Survey (CMD_NAVIDSON_SURVEY = 0x05; threshold = 5000 ticks)
        // 3a. Honest exterior wall-clock claim (within 12 ticks of interior crystal) -> calm
        spi_xfer64(8'h05, {24'd0, dut.mono_tick[31:0] + 32'd12}, telem);
        $display("\n[ACT 3a: NAVIDSON SURVEY HONEST] skew=%0d ticks (limit=%0d) -> irq_out=%b",
                 dut.navidson_skew, dut.NAVIDSON_FIVE_EIGHTHS, irq_out);
        if (irq_out !== 1'b0)
            $fatal(1, "Honest Navidson survey should not raise irq_out!");

        // 3b. Exterior clock balks on leap second / NTP drag by 6250 ticks (> 5/8 epoch = 5000) -> IRQ!
        spi_xfer64(8'h05, {24'd0, dut.mono_tick[31:0] - 32'd6250}, telem);
        $display("[ACT 3b: NAVIDSON 5/8\" LEAP DISCREPANCY!] skew=%0d ticks (limit=%0d) -> irq_out=%b",
                 dut.navidson_skew, dut.NAVIDSON_FIVE_EIGHTHS, irq_out);
        if (irq_out !== 1'b1 || dut.navidson_count !== 16'd2)
            $fatal(1, "Expected Navidson >5/8 discrepancy to latch irq_out=1 & navidson_count=2!");

        // ACT 4: AutonomicSafetyGate slams quarantine shutter (CMD_QUARANTINE_ON = 0x02)
        spi_xfer64(8'h02, 56'd0, telem);
        fire_wire_pkt(16'd54319, passed);
        $display("\n[ACT 4: SPI CMD_QUARANTINE_ON] probe active 54319 -> pass=%b  navidson=%0d (shutter CLOSED!)",
                 passed, telem[31:16]);
        if (passed !== 1'b0 || telem[31:16] !== 16'd2)
            $fatal(1, "Quarantine shutter failed to block active port!");

        // Calm Open-Air Grounding recovery (CMD_QUARANTINE_OFF = 0x03 + CMD_CLEAR_IRQ = 0x01)
        spi_xfer64(8'h03, 56'd0, telem);
        spi_xfer64(8'h01, 56'd0, telem);
        fire_wire_pkt(16'd54319, passed);
        $display("[ACT 4: OPEN_AIR_GROUNDING RECOVERY] probe active 54319 -> pass=%b  irq_out=%b",
                 passed, irq_out);
        if (passed !== 1'b1 || irq_out !== 1'b0)
            $fatal(1, "Expected clean traffic flow & cleared IRQ after recovery!");

        $display("\nCOASTER v0.1 COMPLETE: Ariadne + Shifting Wall + SPI Nerve + Navidson Gauge verified!");
        $finish;
    end
endmodule

`default_nettype wire
