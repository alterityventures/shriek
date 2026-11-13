`timescale 1ns / 1ps
`default_nettype none

module tb_coaster_wall;
    reg         clk_wire  = 1'b0;
    reg         clk_ctrl  = 1'b0;
    reg         rst_n     = 1'b0;
    reg         pkt_valid = 1'b0;
    reg  [15:0] dst_port  = 16'd0;

    localparam [63:0] ENT_X      = 64'hcafebabe_12345678;
    localparam [63:0] ENT_Y      = 64'h0ddc0ffe_e0ddf00d;
    localparam [63:0] ENT_Z      = 64'h31415926_53589793;
    localparam [63:0] TRUE_SIGMA = 64'h0000000a_8eea2f76;
    localparam [63:0] TRUE_RHO   = 64'h0000001b_80787aae;
    localparam [63:0] TRUE_BETA  = 64'h00000002_cbaaf9ea;

    wire        wire_armed;
    wire [63:0] mono_tick;
    wire [31:0] epoch_slot;
    wire [15:0] active_port, grace_port, retired_port;
    wire        pass_pkt, pass_grace, tripwire_irq;

    // Island B: 125 MHz Gigabit wire clock (8 ns period)
    always #4 clk_wire = ~clk_wire;

    // Island A: 40 MHz Ariadne control clock (25 ns period)
    always #12.5 clk_ctrl = ~clk_ctrl;

    coaster_wall_top #(
        .EPOCH_TICKS(64'd80)
    ) dut (
        .clk_wire     (clk_wire),
        .clk_ctrl     (clk_ctrl),
        .rst_n        (rst_n),
        .entrance_x   (ENT_X),
        .entrance_y   (ENT_Y),
        .entrance_z   (ENT_Z),
        .sigma_fp     (TRUE_SIGMA),
        .rho_fp       (TRUE_RHO),
        .beta_fp      (TRUE_BETA),
        .pkt_valid    (pkt_valid),
        .dst_port     (dst_port),
        .force_rotate (1'b0),
        .wire_armed   (wire_armed),
        .mono_tick    (mono_tick),
        .epoch_slot   (epoch_slot),
        .active_port  (active_port),
        .grace_port   (grace_port),
        .retired_port (retired_port),
        .pass_pkt     (pass_pkt),
        .pass_grace   (pass_grace),
        .tripwire_irq (tripwire_irq)
    );

    task send_probe(input [15:0] p, input [271:0] label);
        begin
            @(negedge clk_wire);
            pkt_valid = 1'b1;
            dst_port  = p;
            @(posedge clk_wire); #1;
            $display("  probe port %5d -> pass=%b  grace=%b  tripwire=%b  (%0s)",
                     p, pass_pkt, pass_grace, tripwire_irq, label);
            @(negedge clk_wire);
            pkt_valid = 1'b0;
            dst_port  = 16'd0;
        end
    endtask

    initial begin
        $timeformat(-9, 0, " ns", 8);
        $dumpfile("/tmp/shriek_shifting_wall/coaster_wall.vcd");
        $dumpvars(0, tb_coaster_wall);

        repeat (2) @(posedge clk_ctrl);
        @(negedge clk_wire) rst_n = 1'b1;

        // Wait for Ariadne to arm Epoch 0
        wait (wire_armed == 1'b1);
        @(posedge clk_wire); #1;
        $display("\n[EPOCH %0d @ %t] active=%5d  grace=%5d  retired=%5d",
                 epoch_slot, $time, active_port, grace_port, retired_port);
        if (active_port !== 16'd54683) $fatal(1, "Expected Epoch 0 active_port=54683");
        send_probe(16'd54683, "Epoch 0 active wall PASS");
        send_probe(16'd00000, "Port 0 blocked before grace_valid");

        // Wait for rollover into Epoch 1 (active=32908, grace=54683)
        wait (epoch_slot == 32'd1);
        @(posedge clk_wire); #1;
        $display("\n[EPOCH %0d @ %t] active=%5d  grace=%5d  retired=%5d",
                 epoch_slot, $time, active_port, grace_port, retired_port);
        if (active_port !== 16'd32908 || grace_port !== 16'd54683)
            $fatal(1, "Unexpected Epoch 1 ports!");

        // Wait for rollover into Epoch 2 (active=37612, grace=32908, retired=54683!)
        wait (epoch_slot == 32'd2);
        @(posedge clk_wire); #1;
        $display("\n[EPOCH %0d @ %t] active=%5d  grace=%5d  retired=%5d",
                 epoch_slot, $time, active_port, grace_port, retired_port);
        if (active_port !== 16'd37612 || grace_port !== 16'd32908 || retired_port !== 16'd54683)
            $fatal(1, "Unexpected Epoch 2 conveyor ports!");

        // Fire all 4 packet types against Epoch 2's live shifting wall:
        @(negedge clk_wire); pkt_valid = 1'b1; dst_port = 16'd37612;
        @(posedge clk_wire); #1;
        $display("  probe %5d -> pass=%b  grace=%b  tripwire=%b  <-- ACTIVE WALL PASS",
                 dst_port, pass_pkt, pass_grace, tripwire_irq);
        if (pass_pkt !== 1'b1 || pass_grace !== 1'b0 || tripwire_irq !== 1'b0)
            $fatal(1, "Active wall check failed");

        @(negedge clk_wire); pkt_valid = 1'b1; dst_port = 16'd32908;
        @(posedge clk_wire); #1;
        $display("  probe %5d -> pass=%b  grace=%b  tripwire=%b  <-- IN-FLIGHT GRACE PASS",
                 dst_port, pass_pkt, pass_grace, tripwire_irq);
        if (pass_pkt !== 1'b1 || pass_grace !== 1'b1 || tripwire_irq !== 1'b0)
            $fatal(1, "Grace wall check failed");

        @(negedge clk_wire); pkt_valid = 1'b1; dst_port = 16'd22222;
        @(posedge clk_wire); #1;
        $display("  probe %5d -> pass=%b  grace=%b  tripwire=%b  <-- DARK WALL DROP",
                 dst_port, pass_pkt, pass_grace, tripwire_irq);
        if (pass_pkt !== 1'b0 || tripwire_irq !== 1'b0)
            $fatal(1, "Dark wall check failed");

        @(negedge clk_wire); pkt_valid = 1'b1; dst_port = 16'd54683;
        @(posedge clk_wire); #1;
        $display("  probe %5d -> pass=%b  grace=%b  tripwire=%b  <-- EPOCH-0 RETIRED TRIPWIRE!",
                 dst_port, pass_pkt, pass_grace, tripwire_irq);
        if (pass_pkt !== 1'b0 || tripwire_irq !== 1'b1)
            $fatal(1, "Retired wall tripwire check failed");

        @(negedge clk_wire); pkt_valid = 1'b0; dst_port = 16'd0;

        // Roll into Epoch 3 just to watch the conveyor advance one more notch (active=54319)
        wait (epoch_slot == 32'd3);
        @(posedge clk_wire); #1;
        $display("\n[EPOCH %0d @ %t] active=%5d  grace=%5d  retired=%5d",
                 epoch_slot, $time, active_port, grace_port, retired_port);
        if (active_port !== 16'd54319 || grace_port !== 16'd37612 || retired_port !== 16'd32908)
            $fatal(1, "Unexpected Epoch 3 conveyor ports!");

        $display("\nSTEP 3 PASS: Dual-clock Ariadne -> Shifting-Wall conveyor verified!");
        $finish;
    end
endmodule

`default_nettype wire
