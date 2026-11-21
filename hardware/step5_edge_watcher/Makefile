BUILD_DIR ?= /tmp/shriek_edge_watcher
TOP       := edge_watcher_lif

.PHONY: sim wave synth pnr schem clean

sim:
	@mkdir -p $(BUILD_DIR)
	iverilog -g2005 -Wall -o $(BUILD_DIR)/$(TOP).vvp $(TOP).v tb_edge_watcher.v
	vvp $(BUILD_DIR)/$(TOP).vvp

wave: sim
	surfer $(BUILD_DIR)/edge_watcher.vcd

synth:
	@mkdir -p $(BUILD_DIR)
	yosys -p "read_verilog $(TOP).v; synth_ecp5 -top $(TOP) -json $(BUILD_DIR)/$(TOP).json; stat"

pnr: synth
	nextpnr-ecp5 --25k --package CABGA381 --speed 6 --freq 125 --out-of-context \
		--json $(BUILD_DIR)/$(TOP).json --write $(BUILD_DIR)/$(TOP)_pnr.json

schem:
	@mkdir -p $(BUILD_DIR)
	yosys -q -p "read_verilog $(TOP).v; hierarchy -top $(TOP); proc; opt; show -format svg -viewer none -prefix $(BUILD_DIR)/circuit $(TOP)"
	open $(BUILD_DIR)/circuit.svg

clean:
	rm -rf $(BUILD_DIR)
