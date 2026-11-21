`timescale 1ns / 1ps
`default_nettype none

module tb_coaster_v02;
    reg         clk_wire    = 1'b0;
    reg         clk_ctrl    = 1'b0;
    reg         rst_n       = 1'b0;
    reg         pkt_valid   = 1'b0;
    reg  [15:0] dst_port    = 16'd0;
    reg         obs_valid   = 1'b0;
    reg  [63:0] surface_obs = 64'd0;

    reg         spi_cs_n    = 1'b1;
    reg         spi_sclk    = 1'b0;
    reg         spi_mosi    = 1'b0;
    wire        spi_miso;

    wire [63:0] comoving_expect;
    wire        pass_pkt, pass_grace, irq_out;

    localparam [63:0] ENT_X      = 64'hcafebabe_12345678;
    localparam [63:0] ENT_Y      = 64'h0ddc0ffe_e0ddf00d;
    localparam [63:0] ENT_Z      = 64'h31415926_53589793;
    localparam [63:0] TRUE_SIGMA = 64'h0000000a_8eea2f76;
    localparam [63:0] TRUE_RHO   = 64'h0000001b_80787aae;
    localparam [63:0] TRUE_BETA  = 64'h00000002_cbaaf9ea;

    always #4    clk_wire = ~clk_wire;
    always #12.5 clk_ctrl = ~clk_ctrl;

    coaster_v02_top #(
        .EPOCH_TICKS (64'd8000),
        .LIF_THRESH  (16'd1000)
    ) dut (
        .clk_wire        (clk_wire),
        .clk_ctrl        (clk_ctrl),
        .rst_n           (rst_n),
        .entrance_x      (ENT_X),
        .entrance_y      (ENT_Y),
        .entrance_z      (ENT_Z),
        .sigma_fp        (TRUE_SIGMA),
        .rho_fp          (TRUE_RHO),
        .beta_fp         (TRUE_BETA),
        .pkt_valid       (pkt_valid),
        .dst_port        (dst_port),
        .obs_valid       (obs_valid),
        .surface_obs     (surface_obs),
        .comoving_expect (comoving_expect),
        .pass_pkt        (pass_pkt),
        .pass_grace      (pass_grace),
        .irq_out         (irq_out),
        .spi_cs_n        (spi_cs_n),
        .spi_sclk        (spi_sclk),
        .spi_mosi        (spi_mosi),
        .spi_miso        (spi_miso)
    );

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
    integer    k;

    initial begin
        $timeformat(-9, 0, " ns", 9);
        $dumpfile("/tmp/shriek_coaster_v02/coaster_v02.vcd");
        $dumpvars(0, tb_coaster_v02);

        repeat (2) @(posedge clk_ctrl);
        @(negedge clk_wire) rst_n = 1'b1;

        wait (dut.epoch_slot == 32'd2);
        #100;

        // ACT 1: Comoving (n-1) traffic on active_port 37612 -> 0 spikes, wire OPEN!
        for (k = 0; k < 6; k = k + 1) begin
            @(negedge clk_wire);
            obs_valid   = 1'b1;
            surface_obs = comoving_expect;
            @(posedge clk_wire);
        end
        @(negedge clk_wire) obs_valid = 1'b0;
        fire_wire_pkt(16'd37612, passed);
        spi_xfer64(8'h00, 56'd0, telem);
        $display("\n[ACT 1: COMOVING SILENCE @ %t] pass=%b  status=%02x  port=%0d  spikes=%0d  irq=%b",
                 $time, passed, telem[63:56], telem[47:32], telem[23:16], irq_out);
        if (passed !== 1'b1 || telem[63:60] !== 4'hB || telem[23:16] !== 8'd0 || irq_out !== 1'b0)
            $fatal(1, "Act 1 comoving silence check failed!");

        // ACT 2: Single-axis somatic twitch (Axis 0 only) -> spike_count=1, wire STAYS OPEN!
        for (k = 0; k < 5; k = k + 1) begin
            @(negedge clk_wire);
            obs_valid   = 1'b1;
            surface_obs = {comoving_expect[63:16], comoving_expect[15:0] + 16'd420};
            @(posedge clk_wire);
        end
        @(negedge clk_wire) obs_valid = 1'b0;
        repeat (12) @(posedge clk_wire);
        fire_wire_pkt(16'd37612, passed);
        spi_xfer64(8'h00, 56'd0, telem);
        $display("[ACT 2: 1-AXIS LOCAL TWITCH @ %t] pass=%b  spikes=%0d  quarantine=%b  irq=%b",
                 $time, passed, telem[23:16], telem[58], irq_out);
        if (passed !== 1'b1 || telem[23:16] !== 8'd1 || telem[58] !== 1'b0 || irq_out !== 1'b0)
            $fatal(1, "Expected 1-axis twitch to keep quarantine=0 and pass=1!");

        // ACT 3: Multi-axis holographic boundary shear (Axes 1 + 2) -> AUTONOMIC 8ns SHUTTER LOCK!
        for (k = 0; k < 7; k = k + 1) begin
            @(negedge clk_wire);
            obs_valid   = 1'b1;
            surface_obs = {
                comoving_expect[63:48],
                comoving_expect[47:32] + 16'd480,
                comoving_expect[31:16] + 16'd450,
                comoving_expect[15:0]
            };
            @(posedge clk_wire);
        end
        @(negedge clk_wire) obs_valid = 1'b0;
        repeat (4) @(posedge clk_wire);

        // Even valid active_port 37612 is now blocked autonomously by hardware spinal reflex!
        fire_wire_pkt(16'd37612, passed);
        spi_xfer64(8'h00, 56'd0, telem);
        $display("[ACT 3: ALGEDONIC AUTONOMIC LOCK @ %t] probe 37612 -> pass=%b  status=%02x  spikes=%0d  irq=%b",
                 $time, passed, telem[63:56], telem[23:16], irq_out);
        if (passed !== 1'b0 || telem[58] !== 1'b1 || telem[56] !== 1'b1 || irq_out !== 1'b1)
            $fatal(1, "Expected multi-axis algedonic spike to engage quarantine_lock=1 & irq_out=1!");

        // ACT 4: Open-Air Grounding recovery + Mid-epoch Ariadne rotation (0x04 -> 0x03 -> 0x01)
        spi_xfer64(8'h04, 56'd0, telem);
        spi_xfer64(8'h03, 56'd0, telem);
        spi_xfer64(8'h01, 56'd0, telem);
        spi_xfer64(8'h00, 56'd0, telem);
        fire_wire_pkt(16'd54319, passed);
        $display("[ACT 4: GROUNDING & ROTATE @ %t] new_port=%0d -> pass=%b  status=%02x  irq=%b",
                 $time, telem[47:32], passed, telem[63:56], irq_out);
        if (passed !== 1'b1 || telem[47:32] !== 16'd54319 || irq_out !== 1'b0)
            $fatal(1, "Expected clean traffic flow on rotated port 54319 after grounding!");

        $display("\nCOASTER v0.2 COMPLETE: Ariadne + Shifting Wall + SPI + Navidson + (n-1) LIF Watcher fused!");
        $finish;
    end
endmodule

`default_nettype wire
