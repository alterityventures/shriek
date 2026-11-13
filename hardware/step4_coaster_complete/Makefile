BUILD_DIR ?= /tmp/shriek_coaster_v01
TOP       := coaster_v01_top
ARIADNE   := ../step2_ariadne/ariadne_thread.v
WALL      := ../step3_shifting_wall/coaster_wall_top.v

.PHONY: sim wave synth pnr schem clean

sim:
	@mkdir -p $(BUILD_DIR)
	iverilog -g2005 -Wall -o $(BUILD_DIR)/$(TOP).vvp $(ARIADNE) $(WALL) spi_nerve.v $(TOP).v tb_coaster_complete.v
	vvp $(BUILD_DIR)/$(TOP).vvp

wave: sim
	surfer $(BUILD_DIR)/coaster_v01.vcd

synth:
	@mkdir -p $(BUILD_DIR)
	yosys -p "read_verilog $(ARIADNE) $(WALL) spi_nerve.v $(TOP).v; synth_ecp5 -top $(TOP) -json $(BUILD_DIR)/$(TOP).json; stat"

pnr: synth
	nextpnr-ecp5 --25k --package CABGA381 --speed 6 --out-of-context \
		--pre-pack clocks.py \
		--json $(BUILD_DIR)/$(TOP).json --textcfg $(BUILD_DIR)/$(TOP).config

schem:
	@mkdir -p $(BUILD_DIR)
	yosys -q -p "read_verilog $(ARIADNE) $(WALL) spi_nerve.v $(TOP).v; hierarchy -top $(TOP); proc; opt; show -format svg -viewer none -prefix $(BUILD_DIR)/circuit $(TOP)"
	open $(BUILD_DIR)/circuit.svg

clean:
	rm -rf $(BUILD_DIR)
