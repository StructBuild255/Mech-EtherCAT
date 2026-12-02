# Mech-EtherCAT — Real-Time CiA 402 EtherCAT Master Sidecar (`v0.1.0`, FHS v1.2)

Standalone 1 kHz `SCHED_FIFO` user-space EtherCAT master sidecar statically embedding upstream `OpenEtherCATsociety/SOEM` (`v1.4.0`) and attaching to `Mech-Studio` across the MIT `Mech-ABI` v3 `/dev/shm/mech_gvl` (`1,637,632`-byte, `4,096`-slot) shared-memory boundary.

## Key Capabilities
- **Safe Bus Discovery (`sudo mech-ethercat --scan`):** Enumerates wired NICs while skipping loopback, wireless (`wlan*`/`wlp*`), and the host's default-route/SSH gateway NIC; probes slaves (`ec_init` + `ec_config_init` + CoE `0x1008` name) and prints exact `MECH_ECAT_IFACE=<nic>` instructions.
- **Rtelligent ECR60 & Generic CiA 402 CoE State Machine:**
  - Startup Pre-Op SDO configuration: `0x2000:00` peak motor current (`1500` mA default), optional `0x2001:00` pulses/rev, `0x60FE:02` output mask, and dynamic/fixed PDO mapping (`0x1600` / `0x1A00`).
  - Steps `Init -> Pre-Op -> Safe-Op -> Operational` (ECR60 green `RUN` LED solid ON, `ERR` OFF).
  - Non-blocking DS402 state transitions (`0x0006 -> 0x0007 -> 0x000F`), edge-triggered `0x0080` Fault Reset, `0x0002` Quick Stop, `PV (3)`, `PP (1)`, `CSP (8)`, `HM (6)`, `0x60FD` `IN1`–`IN6`, `0x60FE:01` `OUT1`–`OUT2`, and deterministic disarm on WKC or SHM heartbeat loss.
- **Zero External Library Dependencies:** Statically links SOEM v1.4.0 and LDC2 runtime (`Depends: libc6, iproute2`).

## Build & Self-Test
```bash
./scripts/build_deb.sh
```
