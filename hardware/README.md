# Shriek v2 Hardware Spine — `ECP5` Coaster Workbench

Synthesizable Verilog-2005 RTL for the **Coaster v0.1** inline hardware referee, targeting open-toolchain Lattice **ECP5** FPGAs (`Yosys` + `Project Trellis` + `nextpnr-ecp5` + `Icarus Verilog` + `Surfer`).

All build targets emit simulation binaries, waveforms (`.vcd`), and place-and-route netlists exclusively under `/tmp/shriek_*` so the repository tree remains 100% source-only.

---

## 1. Progressive Silicon Modules (`Step 1` -> `Step 5`)

| Directory | Top Module | Clocks | Purpose & Verified `ECP5-25F` Closure (Speed Grade 6) |
| :--- | :--- | :--- | :--- |
| [`step1_wall_reflex/`](step1_wall_reflex/) | `wall_reflex` | `125 MHz` | Single-cycle (`8 ns`) destination-port comparator + monotonic crystal counter + retired-wall tripwire (`218.01 MHz PASS`, `85` FFs). |
| [`step2_ariadne/`](step2_ariadne/) | `ariadne_thread` | `40 MHz` | Exact reversible `192-bit` (`3 x 64-bit`) Lorenz-torus braid (`D1 -> D2 -> D3` spin / `D3 -> D2 -> D1` unwind, `0` bit error over arbitrary turns, `20/28` `MULT18X18D`, `45.24 MHz PASS`). |
| [`step3_shifting_wall/`](step3_shifting_wall/) | `coaster_wall_top` | `40 MHz` + `125 MHz` | Dual-clock 2-FF airlock feeding pre-whitened Ariadne ports into a 3-stage `active -> grace -> retired` conveyor (`46.17 MHz` / `144.26 MHz PASS`). |
| [`step4_coaster_complete/`](step4_coaster_complete/) | `coaster_v01_top` | `40 MHz` + `125 MHz` | Complete Coaster v0.1 core: Ariadne + Shifting Wall + 4-wire Mode-0 `64-bit` `SPI` nerve (`spi_nerve.v`) + **Navidson `5/8` Gauge** + `irq_out` + `AutonomicSafetyGate` quarantine shutter (`45.96 MHz` / `126.74 MHz PASS`, `3%` FFs, `10%` LUT4s, `75%` DSPs, `0%` BRAM). |
| [`step5_edge_watcher/`](step5_edge_watcher/) | `edge_watcher_lif` | `125 MHz` | `(n-1)` Holographic Comoving Boundary Watcher: 4-axis Leaky-Integrate-and-Fire (`LIF`) spiking soma + refractory guard + VSM multi-axis `algedonic_irq` (`146.35 MHz PASS`, `181` FFs, `0` DSPs). |
| [`step6_coaster_v02/`](step6_coaster_v02/) | `coaster_v02_top` | `40 MHz` + `125 MHz` | **Complete Coaster v0.2 Fused Organism**: Ariadne + Shifting Wall + `0xB` `64-bit` `SPI` Nerve + Navidson `5/8` Gauge + `(n-1)` `LIF` Spiking Watcher + `8 ns` Autonomic Algedonic Shutter (`47.47 MHz` / `130.29 MHz PASS`, `4%` FFs, `75%` DSPs, `0%` BRAM). |

---

## 2. Toolchain Quickstart (`macOS` Apple Silicon / Linux)

Activate YosysHQ `oss-cad-suite` in your shell and run any step's `Makefile`:

```zsh
source ~/opt/oss-cad-suite/environment
cd hardware/step4_coaster_complete
make sim
make pnr
make wave
make schem
```

In `Surfer`, expand `tb_coaster_complete` -> `dut` and add `epoch_slot`, `active_port`, `navidson_skew`, `navidson_count`, `navidson_latched`, `quarantine_lock`, and `irq_out`.

---

## 3. Recommended `ECP5` Boards (Coaster + Sparring Twin)

Buying a pair lets Board #1 run inline as the **Coaster** while Board #2 acts as either a hardware packet/clock sparring partner on your bench or a second Witness organ:

1. **`Muse Lab Colorlight i9 v7.2` (`ECP5-45F`) + Ext Baseboard (~$28 USD)**:
   - **Best first bench bring-up**: `44K` LUTs (`2x` the `-25F`), `16 MB` SPI Flash, onboard USB-JTAG programmer on the Ext board, and raw **`3.3V` PMOD / GPIO pin headers** ready for jumper wires straight to an `Arduino Nano ESP32`.
2. **`Colorlight 5A-75B v8.2` (`ECP5-25F`) (~$20 USD)**:
   - **Best inline wire form-factor**: ships with **`2x` Gigabit Ethernet `RGMII` PHYs + dual RJ45 jacks** (`J19`/`J20`) built to daisy-chain `WAN -> FPGA -> LAN` inline.
   - *Hardware caveat*: the `HUB75` LED headers pass through unidirectional `3.3V -> 5V` `74HC245` buffer chips (`U26`–`U33`). For bidirectional `3.3V` `SPI` (`MISO`/`MOSI`), either wire to unbuffered JTAG/program header pins or replace/bypass one `74HC245` bank; programming uses an external `3.3V` JTAG probe (`FT2232H` or an `ESP32-S3` flashed with `dirtyJtag` + `openFPGALoader`).
3. **`Radiona ULX3S` (`ECP5-45F` / `85F`)**:
   - Turnkey open-hardware board with onboard `ESP32` Wi-Fi/SPI co-processor, `FT231X` USB-JTAG, physical `WP#` flash jumper, and `3.3V` GPIO headers.

---

## 4. Bench Topology & `3.3V` vs. `5V` Electrical Fence

> **CRITICAL VOLTAGE RULE (`3.3V` ONLY ON `ECP5` & `NANO ESP32`)**:
> Lattice `ECP5` I/O banks and `Arduino Nano ESP32` (`u-blox NORA-W106` / `ESP32-S3`) pins are **strictly `3.3V` and NOT `5V`-tolerant**.
> **NEVER** wire `Arduino UNO R4 WiFi` (`Renesas RA4M1` **`5V` logic**) GPIOs directly to either the `ECP5` or any `Nano ESP32`. Keep the `UNO R4 WiFi` + stackable `LoRa` shield physically separate on its own USB power supply as the wireless Canopy Bridge + `12x8` LED HUD!

### A. 5-Wire Peripheral Nerve (`ECP5` `3.3V` Bank <-> `Arduino Nano ESP32` #1)

| `coaster_v01_top` Port | Direction | `Nano ESP32` Pin (`3.3V`) | Notes |
| :--- | :--- | :--- | :--- |
| `GND` | Common | `GND` | Tie grounds together first before powering either board. |
| `spi_cs_n` | Host -> FPGA | `D10` (`CS`) | Add `10 kOhm` pull-up to `3.3V` so `CS_N` stays high while `ESP32` resets; falling edge latches `sof_mono_tick` + `MISO` snapshot. |
| `spi_sclk` | Host -> FPGA | `D13` (`SCK`) | SPI Mode `0` (`CPOL=0, CPHA=0`), `1`–`15 MHz` (oversampled inside `125 MHz` `clk_wire` via 2-FF airlock). |
| `spi_mosi` | Host -> FPGA | `D11` (`COPI`) | Shifts `64-bit` `{opcode[7:0], arg[55:0]}` MSB-first (`bit_cnt != 64` fails closed). |
| `spi_miso` | FPGA -> Host | `D12` (`CIPO`) | Streams atomic `64-bit` `telemetry_word` MSB-first (`0` when `CS_N=1`). |
| `irq_out` | FPGA -> Host | `D2` (interrupt) | Asserts high in `1` wire cycle (`8 ns`) on vanished-doorway hit or Navidson `>5/8` clock discrepancy. |

### B. Local Zero-Network Console + Spore Quorum

- **`3.5"`–`4.0"` `3.3V` SPI TFT Display**: Wire `VCC (3.3V)`, `GND`, `SCK`, `MOSI`, `CS_TFT`, `DC`, and `RST` to a second `CS` pin on `Nano ESP32` #1 (or directly to `5` unidirectional `ECP5` output pins with `MISO` left unconnected as a physical display diode) to display live `epoch_slot`, `active_port`, `navidson_count`, Umbra grade, and scannable `SporeTicket` QR codes.
- **`Nano ESP32` #2, #3, #4 (Indoor RF / Witness Spores)**: Plug into USB-C wallbricks around the house (`SENSE_RF | WITNESS_LEDGER`). Grafting `3` spores onto Coaster #1 promotes `Umbra` from lone-crystal Grade `C` (`w = 1`) to full Byzantine quorum Grade `A` (`w = 4, f_max = 1, q_w = 3`).
- **`UNO R4 WiFi` + Stackable `LoRa` Shield (Isolated `5V` Island)**: Bridges `915 MHz` outdoor `LoRa` `96-byte` `MeshFrame` packets to local `2.4 GHz` `ESP-NOW` over the air (zero copper GPIO wires touching `3.3V` boards) and renders live `5-axis` convergence bars on its `12x8` red LED matrix.

---

## 5. `64-Bit` Full-Duplex `SPI` Frame Reference (`spi_nerve.v`)

Every `64-bit` Mode-0 transaction exchanges one `MOSI` command frame for one frozen Start-of-Frame `MISO` telemetry frame:

### `MOSI` Command Word (`Host -> ECP5`, MSB-first)

| Bits | Field | Values |
| :--- | :--- | :--- |
| `[63:56]` | `cmd_opcode` | `0x00` `CMD_NOP` (read telemetry only)<br>`0x01` `CMD_CLEAR_IRQ` (clear `navidson_latched`)<br>`0x02` `CMD_QUARANTINE_ON` (close inline `pass_pkt` shutter)<br>`0x03` `CMD_QUARANTINE_OFF` (reopen inline shutter after grounding)<br>`0x04` `CMD_FORCE_ROTATE` (shift Labyrinth wall mid-epoch)<br>`0x05` `CMD_NAVIDSON_SURVEY` (compare `sof_mono_tick` vs `cmd_arg[31:0]` against `5/8` epoch tolerance) |
| `[55:0]` | `cmd_arg` | `56'd0` for `0x00`..`0x04`; exterior `32-bit` tick claim in `[31:0]` for `0x05`. |

### `MISO` Telemetry Word (`ECP5 -> Host`, MSB-first)

| Bits | Field | Meaning |
| :--- | :--- | :--- |
| `[63:60]` | `magic_nibble` | Constant `4'hA` framing sanity check (`0xA`). |
| `[59:56]` | `status_flags` | `{wire_armed, quarantine_lock, navidson_latched, pass_grace}`. |
| `[55:48]` | `epoch_lsb` | `epoch_slot[7:0]`. |
| `[47:32]` | `active_port` | Current live `16-bit` whitened Ariadne port (`20000..60999`). |
| `[31:16]` | `navidson_count` | Saturating `16-bit` counter of vanished-doorway touches + `>5/8` clock skews. |
| `[15:0]` | `mono_tick_lsb` | `mono_tick[15:0]` at `CS_N` falling edge. |
