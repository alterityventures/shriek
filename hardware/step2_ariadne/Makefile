BUILD_DIR ?= /tmp/shriek_ariadne
TOP       := ariadne_thread

.PHONY: sim wave synth pnr schem clean

sim:
	@mkdir -p $(BUILD_DIR)
	iverilog -g2005 -Wall -o $(BUILD_DIR)/$(TOP).vvp $(TOP).v tb_$(TOP).v
	vvp $(BUILD_DIR)/$(TOP).vvp

wave: sim
	surfer $(BUILD_DIR)/$(TOP).vcd

synth:
	@mkdir -p $(BUILD_DIR)
	yosys -p "read_verilog $(TOP).v; synth_ecp5 -top $(TOP) -json $(BUILD_DIR)/$(TOP).json; stat"

# Control-plane key organ runs on a calm 40 MHz rail (25 ns door > 21.1 ns 64b DSP path)
pnr: synth
	nextpnr-ecp5 --25k --package CABGA381 --speed 6 --freq 40 --out-of-context \
		--json $(BUILD_DIR)/$(TOP).json --textcfg $(BUILD_DIR)/$(TOP).config

schem:
	@mkdir -p $(BUILD_DIR)
	yosys -q -p "read_verilog $(TOP).v; proc; opt; show -format svg -viewer none -prefix $(BUILD_DIR)/circuit"
	open $(BUILD_DIR)/circuit.svg

clean:
	rm -rf $(BUILD_DIR)
