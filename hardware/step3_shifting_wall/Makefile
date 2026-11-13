BUILD_DIR ?= /tmp/shriek_shifting_wall
TOP       := coaster_wall_top
ARIADNE   := ../step2_ariadne/ariadne_thread.v

.PHONY: sim wave synth pnr schem clean

sim:
	@mkdir -p $(BUILD_DIR)
	iverilog -g2005 -Wall -o $(BUILD_DIR)/$(TOP).vvp $(ARIADNE) $(TOP).v tb_coaster_wall.v
	vvp $(BUILD_DIR)/$(TOP).vvp

wave: sim
	surfer $(BUILD_DIR)/coaster_wall.vcd

synth:
	@mkdir -p $(BUILD_DIR)
	yosys -p "read_verilog $(ARIADNE) $(TOP).v; synth_ecp5 -top $(TOP) -json $(BUILD_DIR)/$(TOP).json; stat"

pnr: synth
	nextpnr-ecp5 --25k --package CABGA381 --speed 6 --out-of-context \
		--pre-pack clocks.py \
		--json $(BUILD_DIR)/$(TOP).json --write $(BUILD_DIR)/$(TOP)_pnr.json

schem:
	@mkdir -p $(BUILD_DIR)
	yosys -q -p "read_verilog $(ARIADNE) $(TOP).v; hierarchy -top $(TOP); proc; opt; show -format svg -viewer none -prefix $(BUILD_DIR)/circuit $(TOP)"
	open $(BUILD_DIR)/circuit.svg

clean:
	rm -rf $(BUILD_DIR)
