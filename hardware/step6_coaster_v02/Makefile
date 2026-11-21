BUILD_DIR ?= /tmp/shriek_coaster_v02
TOP       := coaster_v02_top
ARIADNE   := ../step2_ariadne/ariadne_thread.v
WALL      := ../step3_shifting_wall/coaster_wall_top.v
SPI       := ../step4_coaster_complete/spi_nerve.v
WATCHER   := ../step5_edge_watcher/edge_watcher_lif.v

.PHONY: sim wave synth pnr schem clean

sim:
	@mkdir -p $(BUILD_DIR)
	iverilog -g2005 -Wall -o $(BUILD_DIR)/$(TOP).vvp $(ARIADNE) $(WALL) $(SPI) $(WATCHER) $(TOP).v tb_coaster_v02.v
	vvp $(BUILD_DIR)/$(TOP).vvp

wave: sim
	surfer $(BUILD_DIR)/coaster_v02.vcd

synth:
	@mkdir -p $(BUILD_DIR)
	yosys -p "read_verilog $(ARIADNE) $(WALL) $(SPI) $(WATCHER) $(TOP).v; synth_ecp5 -top $(TOP) -json $(BUILD_DIR)/$(TOP).json; stat"

pnr: synth
	nextpnr-ecp5 --25k --package CABGA381 --speed 6 --out-of-context \
		--pre-pack clocks.py \
		--json $(BUILD_DIR)/$(TOP).json --write $(BUILD_DIR)/$(TOP)_pnr.json

schem:
	@mkdir -p $(BUILD_DIR)
	yosys -q -p "read_verilog $(ARIADNE) $(WALL) $(SPI) $(WATCHER) $(TOP).v; hierarchy -top $(TOP); proc; opt; show -format svg -viewer none -prefix $(BUILD_DIR)/circuit $(TOP)"
	open $(BUILD_DIR)/circuit.svg

clean:
	rm -rf $(BUILD_DIR)
