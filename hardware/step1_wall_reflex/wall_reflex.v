`default_nettype none

module wall_reflex (
    input  wire        clk,
    input  wire        rst_n,
    input  wire [15:0] active_port,
    input  wire [15:0] retired_port,
    input  wire        pkt_valid,
    input  wire [15:0] dst_port,
    output reg  [63:0] mono_tick,
    output reg         pass_pkt,
    output reg         tripwire_irq
);
    always @(posedge clk) begin
        if (!rst_n) begin
            mono_tick    <= 64'd0;
            pass_pkt     <= 1'b0;
            tripwire_irq <= 1'b0;
        end else begin
            // 1. Hardware germline clock: strictly monotonic (+1 per 8 ns tick)
            mono_tick    <= mono_tick + 64'd1;

            // 2. Single-cycle shifting-wall port reflex (all checks run in parallel)
            pass_pkt     <= pkt_valid && (dst_port == active_port);
            tripwire_irq <= pkt_valid && (dst_port == retired_port);
        end
    end
endmodule

`default_nettype wire
