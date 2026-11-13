# Dual-clock silicon constraints for coaster_wall_top:
#   - clk_wire : 125.0 MHz Gigabit Ethernet fast path (8.00 ns door)
#   - clk_ctrl :  40.0 MHz Ariadne braid control plane (25.00 ns door)
ctx.addClock("clk_wire", 125.0)
ctx.addClock("clk_ctrl", 40.0)
