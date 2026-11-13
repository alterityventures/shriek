`timescale 1ns / 1ps
`default_nettype none

module tb_wall_reflex;
    reg         clk          = 1'b0;
    reg         rst_n        = 1'b0;
    reg  [15:0] active_port  = 16'd44300;
    reg  [15:0] retired_port = 16'd41999;
    reg         pkt_valid    = 1'b0;
    reg  [15:0] dst_port     = 16'd0;

    wire [63:0] mono_tick;
    wire        pass_pkt;
    wire        tripwire_irq;

    // 125 MHz clock: flips every 4 ns -> 8 ns full cycle
    always #4 clk = ~clk;

    wall_reflex dut (
        .clk          (clk),
        .rst_n        (rst_n),
        .active_port  (active_port),
        .retired_port (retired_port),
        .pkt_valid    (pkt_valid),
        .dst_port     (dst_port),
        .mono_tick    (mono_tick),
        .pass_pkt     (pass_pkt),
        .tripwire_irq (tripwire_irq)
    );

    initial begin
        $dumpfile("/tmp/shriek_wall_reflex/wall_reflex.vcd");
        $dumpvars(0, tb_wall_reflex);

        $display("time_ns | mono_tick | pkt_valid | dst_port | pass_pkt | tripwire_irq");
        $display("--------+-----------+-----------+----------+----------+-------------");

        // Hold reset across two rising clock edges, then release on negedge
        repeat (2) @(posedge clk);
        @(negedge clk) rst_n = 1'b1;

        // Tick 1..2: Quiet wire
        repeat (2) begin
            @(posedge clk); #1;
            $display("%7t | %9d |     %b     |   %5d  |     %b    |      %b",
                     $time, mono_tick, pkt_valid, dst_port, pass_pkt, tripwire_irq);
        end

        // Tick 3: Legitimate packet hits active_port (44300) -> pass_pkt = 1
        @(negedge clk); pkt_valid = 1'b1; dst_port = 16'd44300;
        @(posedge clk); #1;
        $display("%7t | %9d |     %b     |   %5d  |     %b    |      %b  <-- active wall PASS",
                 $time, mono_tick, pkt_valid, dst_port, pass_pkt, tripwire_irq);
        if (pass_pkt !== 1'b1 || tripwire_irq !== 1'b0) $fatal(1, "Expected active_port PASS");

        // Tick 4: Idle gap -> outputs clear back to 0 on next clock edge
        @(negedge clk); pkt_valid = 1'b0; dst_port = 16'd0;
        @(posedge clk); #1;
        $display("%7t | %9d |     %b     |   %5d  |     %b    |      %b",
                 $time, mono_tick, pkt_valid, dst_port, pass_pkt, tripwire_irq);

        // Tick 5: Stranger probes dark port (22222) -> silent drop (0 / 0)
        @(negedge clk); pkt_valid = 1'b1; dst_port = 16'd22222;
        @(posedge clk); #1;
        $display("%7t | %9d |     %b     |   %5d  |     %b    |      %b  <-- dark wall DROP",
                 $time, mono_tick, pkt_valid, dst_port, pass_pkt, tripwire_irq);
        if (pass_pkt !== 1'b0 || tripwire_irq !== 1'b0) $fatal(1, "Expected dark_port silent DROP");

        // Tick 6: Scanner touches retired_port (41999) -> DROP + tripwire_irq = 1!
        @(negedge clk); pkt_valid = 1'b1; dst_port = 16'd41999;
        @(posedge clk); #1;
        $display("%7t | %9d |     %b     |   %5d  |     %b    |      %b  <-- RETIRED WALL TRIPWIRE!",
                 $time, mono_tick, pkt_valid, dst_port, pass_pkt, tripwire_irq);
        if (pass_pkt !== 1'b0 || tripwire_irq !== 1'b1) $fatal(1, "Expected retired_port TRIPWIRE");

        // Tick 7: Return to idle
        @(negedge clk); pkt_valid = 1'b0; dst_port = 16'd0;
        @(posedge clk); #1;
        $display("%7t | %9d |     %b     |   %5d  |     %b    |      %b",
                 $time, mono_tick, pkt_valid, dst_port, pass_pkt, tripwire_irq);

        $display("\nSIMULATION PASS: monotonic tick=%0d, waveform written to /tmp/shriek_wall_reflex/wall_reflex.vcd", mono_tick);
        $finish;
    end
endmodule

`default_nettype wire
