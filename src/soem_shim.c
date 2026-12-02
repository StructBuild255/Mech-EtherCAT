/*
 * soem_shim.c — Static C99 SOEM v1.4.0 Bridge & Mock Rtelligent ECR60 CiA 402 Slave
 * Licensed under GPL-3.0 (StructBuild255).
 */
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "soem_shim.h"
#include "ethercat.h"
#include "nicdrv.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef IFF_LOWER_UP
#define IFF_LOWER_UP 0x10000
#endif

/* Compile-time 1-byte-packed RxPDO (27B) & TxPDO (17B) wire offset verification */
_Static_assert(sizeof(MechCia402OutPdo) == 27, "MechCia402OutPdo must be 27 packed bytes");
_Static_assert(offsetof(MechCia402OutPdo, controlword) == 0,  "0x6040 offset");
_Static_assert(offsetof(MechCia402OutPdo, mode_op)     == 2,  "0x6060 offset");
_Static_assert(offsetof(MechCia402OutPdo, target_pos)  == 3,  "0x607A offset");
_Static_assert(offsetof(MechCia402OutPdo, target_vel)  == 7,  "0x60FF offset");
_Static_assert(offsetof(MechCia402OutPdo, profile_vel) == 11, "0x6081 offset");
_Static_assert(offsetof(MechCia402OutPdo, profile_acc) == 15, "0x6083 offset");
_Static_assert(offsetof(MechCia402OutPdo, profile_dec) == 19, "0x6084 offset");
_Static_assert(offsetof(MechCia402OutPdo, digital_out) == 23, "0x60FE offset");

_Static_assert(sizeof(MechCia402InPdo) == 17, "MechCia402InPdo must be 17 packed bytes");
_Static_assert(offsetof(MechCia402InPdo, statusword) == 0,  "0x6041 offset");
_Static_assert(offsetof(MechCia402InPdo, error_code) == 2,  "0x603F offset");
_Static_assert(offsetof(MechCia402InPdo, actual_pos) == 4,  "0x6064 offset");
_Static_assert(offsetof(MechCia402InPdo, actual_vel) == 8,  "0x606C offset");
_Static_assert(offsetof(MechCia402InPdo, digital_in) == 12, "0x60FD offset");
_Static_assert(offsetof(MechCia402InPdo, mode_disp)  == 16, "0x6061 offset");

typedef struct {
    int16_t cw;
    int16_t mode;
    int16_t tpos;
    int16_t tvel;
    int16_t pvel;
    int16_t pacc;
    int16_t pdec;
    int16_t dout;

    int16_t sw;
    int16_t mdisp;
    int16_t err;
    int16_t apos;
    int16_t avel;
    int16_t din;
    uint8_t pad_val;
} SlavePdoLayout;

#define RTELLIGENT_VENDOR_ID 0x00000A88u

static char             g_iomap[4096];
static int              g_bus_open         = 0;
static int              g_slave_count      = 0;
static int              g_drive_axis_count = 0;
static int              g_axis_to_slave[MECH_ECAT_MAX_SLAVES];
static uint8_t          g_slave_is_drive[MECH_ECAT_MAX_SLAVES + 1];
static uint8_t          g_slave_dropped_non_op[MECH_ECAT_MAX_SLAVES + 1];
static int              g_expected_wkc     = 0;
static uint16_t         g_cfg_current_ma   = 1500;
static uint32_t         g_cfg_steps_rev    = 0;
static SlavePdoLayout   g_layouts[MECH_ECAT_MAX_SLAVES + 1];
static uint32_t         g_slave_steps_rev[MECH_ECAT_MAX_SLAVES + 1];
static int8_t           g_slave_homing_method[MECH_ECAT_MAX_SLAVES + 1];
static uint16_t         g_slave_current_ma[MECH_ECAT_MAX_SLAVES + 1];
static int32_t          g_slave_init_apos[MECH_ECAT_MAX_SLAVES + 1];
static uint8_t          g_slave_csp_mode[MECH_ECAT_MAX_SLAVES + 1];

/* Topology identity pinning, bus disarm counter & monotonic slave reboot counters */
static int              g_pinned_valid     = 0;
static int              g_pinned_count     = 0;
static uint32_t         g_pinned_vendor[MECH_ECAT_MAX_SLAVES + 1];
static uint32_t         g_pinned_product[MECH_ECAT_MAX_SLAVES + 1];
static uint32_t         g_bus_boot_gen     = 0;
static uint32_t         g_bus_disarm_gen   = 0;
static uint32_t         g_seed_seq_ctr     = 0;
static uint32_t         g_slave_boot_gen[MECH_ECAT_MAX_SLAVES + 1];
static MechCia402InPdo  g_cached_in_pdos[MECH_ECAT_MAX_SLAVES];
static int              g_carrier_sock     = -1;
static char             g_active_ifname[IFNAMSIZ] = {0};

void mech_ecat_set_persistent_socket(int enable) {
    mech_soem_set_persistent_socket(enable);
    if (!enable) {
        g_active_ifname[0] = '\0';
    }
}

/* Seed initial boot/disarm generation from non-zero 32-bit mix of CLOCK_REALTIME ^ CLOCK_MONOTONIC (!= 0 && != 1) */
static uint32_t seed_non_repeating_u32(uint32_t salt) {
    struct timespec rt = {0, 0};
    struct timespec mt = {0, 0};
    clock_gettime(CLOCK_REALTIME,  &rt);
    clock_gettime(CLOCK_MONOTONIC, &mt);
    uint64_t r64 = ((uint64_t)rt.tv_sec * 1000000000ULL) ^ (uint64_t)rt.tv_nsec;
    uint64_t m64 = ((uint64_t)mt.tv_sec * 1000000000ULL) ^ (uint64_t)mt.tv_nsec;
    uint32_t h   = (uint32_t)(r64 ^ (r64 >> 32) ^ (m64 * 0x9E3779B1u) ^ (m64 >> 29));
    h ^= ((uint32_t)getpid() * 0x85EBCA6Bu) ^ (++g_seed_seq_ctr * 0xC2B2AE35u) ^ salt;
    h ^= h >> 16;
    h *= 0x85EBCA6Bu;
    h ^= h >> 13;
    h *= 0xC2B2AE35u;
    h ^= h >> 16;
    h &= 0x7FFFFFFFu; /* Keep comfortably away from uint32 wrap on subsequent ++ increments */
    if (h <= 1u || h >= 0x7FFFFF00u) {
        h = 0x13579BDFu + (g_seed_seq_ctr & 0xFFu);
    }
    return h;
}

static uint32_t next_gen_non_zero_one(uint32_t cur) {
    uint32_t nxt = cur + 1u;
    if (nxt <= 1u) nxt = 2u;
    return nxt;
}

/* ==========================================================================
 * In-Memory Mock Rtelligent ECR60 CiA 402 Slave (for deterministic --selftest)
 * ========================================================================== */
typedef struct {
    int      enabled;
    int      open;
    int      carrier;
    int      present_slaves;
    int      slot1_coupler;
    uint32_t vendor_id;
    uint32_t product_code;
    uint16_t al_state;
    uint16_t slave_al_override[MECH_ECAT_MAX_SLAVES + 1];
    uint16_t al_status_code;
    int      run_led;
    int      err_led;
    uint16_t sdo_current_ma;
    uint32_t sdo_steps_per_rev;
    uint32_t sdo_dout_mask;
    int8_t   sdo_homing_method;
    uint16_t sdo_sm2_sync;
    uint16_t sdo_sm3_sync;

    /* CiA 402 internal state */
    uint16_t statusword;
    uint16_t prev_cw;
    uint16_t prev_cw_in_mode;
    int8_t   mode_disp;
    int8_t   pending_mode;
    int      mode_switch_ticks;
    uint16_t error_code;
    double   pos_accum;
    int32_t  actual_pos;
    int32_t  actual_vel;
    int32_t  latched_pp_target;
    uint32_t latched_pp_vel;
    int      pp_moving;
    int      switched_on_cycles;
    uint32_t digital_in;
    uint32_t raw_dout;
    int      force_wkc_drop;

    /* Wave 1 fault-reaction / multi-cycle reset / PP ack / HM error hooks */
    int      fault_reaction_ticks;
    int      fault_reaction_aborted;
    int      fault_reset_min_cycles;
    int      fault_reset_held_cycles;
    int      suppress_pp_ack;
    int      inject_hm_error;
    int      hm_settle_delay;
    int      hm_settle_rem;
    int      csp_locked;
} MockEcr60State;

static MockEcr60State g_mock = {0};

void mech_ecat_reset_pinned_topology(void) {
    g_pinned_valid     = 0;
    g_pinned_count     = 0;
    g_drive_axis_count = 0;
    memset(g_axis_to_slave,        0, sizeof(g_axis_to_slave));
    memset(g_slave_is_drive,       0, sizeof(g_slave_is_drive));
    memset(g_slave_dropped_non_op, 0, sizeof(g_slave_dropped_non_op));
    memset(g_pinned_vendor,        0, sizeof(g_pinned_vendor));
    memset(g_pinned_product,       0, sizeof(g_pinned_product));
    g_bus_boot_gen   = 0;
    g_bus_disarm_gen = 0;
    memset(g_slave_boot_gen, 0, sizeof(g_slave_boot_gen));
    memset(g_cached_in_pdos, 0, sizeof(g_cached_in_pdos));
}

int      mech_ecat_is_topology_pinned(void) { return g_pinned_valid; }
uint32_t mech_ecat_get_bus_boot_gen(void)   { return g_bus_boot_gen; }
uint32_t mech_ecat_get_bus_disarm_gen(void) { return g_bus_disarm_gen; }
void     mech_ecat_bump_bus_disarm_gen(void) {
    if (g_bus_disarm_gen == 0u) {
        g_bus_disarm_gen = seed_non_repeating_u32(0x44495341u);
    } else {
        g_bus_disarm_gen = next_gen_non_zero_one(g_bus_disarm_gen);
    }
}
uint32_t mech_ecat_get_slave_boot_gen(int axis_idx) {
    if (axis_idx < 0 || axis_idx >= MECH_ECAT_MAX_SLAVES) return 0;
    int s = (g_drive_axis_count > axis_idx && g_axis_to_slave[axis_idx] >= 1)
        ? g_axis_to_slave[axis_idx]
        : (axis_idx + 1);
    if (s < 1 || s > MECH_ECAT_MAX_SLAVES) return 0;
    return g_slave_boot_gen[s];
}

void mech_ecat_read_cached_inputs(MechCia402InPdo* axis_in, int axis_count) {
    if (!axis_in || axis_count <= 0) return;
    int n = axis_count < MECH_ECAT_MAX_SLAVES ? axis_count : MECH_ECAT_MAX_SLAVES;
    memcpy(axis_in, g_cached_in_pdos, (size_t)n * sizeof(MechCia402InPdo));
}

void mech_ecat_mock_enable(int enable) {
    memset(&g_mock, 0, sizeof(g_mock));
    mech_ecat_reset_pinned_topology();
    g_mock.enabled                = enable ? 1 : 0;
    g_mock.carrier                = 1;
    g_mock.present_slaves         = 1;
    g_mock.vendor_id              = RTELLIGENT_VENDOR_ID;
    g_mock.product_code           = 0x0A880001u;
    g_mock.al_state               = MECH_EC_STATE_INIT;
    g_mock.statusword             = 0x1250u; /* Realistic ECR60 Switch On Disabled (0x1250 & 0x004F == 0x0040) */
    g_mock.sdo_dout_mask          = 0x00000000u; /* Unmasked during PO2SO setup via 0x60FE:02 */
    g_mock.sdo_steps_per_rev      = 0u;
    g_mock.sdo_homing_method      = 0;           /* Configured to 35 during PO2SO setup via 0x6098:00 */
    g_mock.sdo_sm2_sync           = 0xFFFFu;
    g_mock.sdo_sm3_sync           = 0xFFFFu;
    g_mock.fault_reset_min_cycles = 1;
}

uint16_t mech_ecat_mock_get_sdo_current_ma(void)    { return g_mock.sdo_current_ma; }
uint32_t mech_ecat_mock_get_sdo_steps_per_rev(void) { return g_mock.sdo_steps_per_rev; }
uint32_t mech_ecat_mock_get_sdo_dout_mask(void)     { return g_mock.sdo_dout_mask; }
int8_t   mech_ecat_mock_get_sdo_homing_method(void) { return g_mock.sdo_homing_method; }
uint16_t mech_ecat_mock_get_sm2_sync_mode(void)     { return g_mock.sdo_sm2_sync; }
uint16_t mech_ecat_mock_get_sm3_sync_mode(void)     { return g_mock.sdo_sm3_sync; }
uint16_t mech_ecat_mock_get_al_state(void)          { return g_mock.al_state; }
int      mech_ecat_mock_get_run_led(void)           { return g_mock.run_led; }
int      mech_ecat_mock_get_err_led(void)           { return g_mock.err_led; }
uint32_t mech_ecat_mock_get_raw_dout(void)          { return g_mock.raw_dout; }

void mech_ecat_mock_set_din_in1_to_6(uint8_t mask6) {
    /* Rtelligent ECR60 maps physical IN1..IN6 into manufacturer bits 16..21 of 0x60FD */
    g_mock.digital_in = ((uint32_t)(mask6 & 0x3Fu) << 16);
}

void mech_ecat_mock_inject_fault(uint16_t err_code) {
    g_mock.error_code              = err_code;
    g_mock.fault_reaction_ticks    = 0;
    g_mock.fault_reset_held_cycles = 0;
    g_mock.statusword              = 0x0008u; /* Fault active ((sw & 0x004F) == 0x0008) */
    g_mock.err_led                 = 1;
    g_mock.actual_vel              = 0;
    g_mock.pp_moving               = 0;
}

void mech_ecat_mock_inject_fault_reaction(uint16_t err_code, int ramp_cycles) {
    g_mock.error_code              = err_code;
    g_mock.fault_reaction_ticks    = ramp_cycles > 0 ? ramp_cycles : 1;
    g_mock.fault_reaction_aborted  = 0;
    g_mock.fault_reset_held_cycles = 0;
    g_mock.statusword              = 0x000Fu; /* Fault Reaction Active ((sw & 0x004F) == 0x000F) */
    g_mock.err_led                 = 1;
    g_mock.pp_moving               = 0;
}

int mech_ecat_mock_get_fault_reaction_aborted(void) {
    return g_mock.fault_reaction_aborted;
}

void mech_ecat_mock_set_fault_reset_min_cycles(int min_cycles) {
    g_mock.fault_reset_min_cycles = min_cycles > 1 ? min_cycles : 1;
}

void mech_ecat_mock_suppress_pp_ack(int suppress) {
    g_mock.suppress_pp_ack = suppress ? 1 : 0;
}

void mech_ecat_mock_inject_homing_error(int inject) {
    g_mock.inject_hm_error = inject ? 1 : 0;
}

void mech_ecat_mock_set_hm_target_reached_delay(int delay_cycles) {
    g_mock.hm_settle_delay = delay_cycles > 0 ? delay_cycles : 0;
    g_mock.hm_settle_rem   = 0;
}

void mech_ecat_mock_set_slot1_coupler(int is_coupler) {
    g_mock.slot1_coupler = is_coupler ? 1 : 0;
}

void mech_ecat_mock_set_slave_al_state(int slave_idx, uint16_t al_state) {
    if (slave_idx >= 1 && slave_idx <= MECH_ECAT_MAX_SLAVES) {
        g_mock.slave_al_override[slave_idx] = al_state;
        if (al_state != MECH_EC_STATE_OPERATIONAL) {
            g_slave_dropped_non_op[slave_idx] = 1u;
        }
    }
}

void mech_ecat_mock_force_wkc_drop(int drop) {
    g_mock.force_wkc_drop = drop ? 1 : 0;
}

void mech_ecat_mock_set_carrier(int has_carrier) {
    g_mock.carrier = has_carrier ? 1 : 0;
    if (!has_carrier) {
        for (int s = 1; s <= MECH_ECAT_MAX_SLAVES; ++s) {
            g_slave_dropped_non_op[s] = 1u;
        }
    }
}

void mech_ecat_mock_set_present_slaves(int count) {
    if (count < 0) count = 0;
    if (count > MECH_ECAT_MAX_SLAVES) count = MECH_ECAT_MAX_SLAVES;
    g_mock.present_slaves = count;
}

void mech_ecat_mock_set_slave_identity(uint32_t vendor_id, uint32_t product_code) {
    g_mock.vendor_id    = vendor_id;
    g_mock.product_code = product_code;
}

void mech_ecat_mock_set_actual_pos(int32_t pos_pulses) {
    g_mock.actual_pos = pos_pulses;
    g_mock.pos_accum  = (double)pos_pulses;
}

void mech_ecat_mock_force_al_state(uint16_t al_state, uint16_t al_status_code, int wipe_pos_on_reset) {
    g_mock.al_state       = al_state;
    g_mock.al_status_code = al_status_code;
    g_mock.run_led        = (al_state == MECH_EC_STATE_OPERATIONAL) ? 1 : 0;
    g_mock.err_led        = ((al_state & MECH_EC_STATE_ERROR) != 0) ? 1 : 0;
    g_mock.actual_vel     = 0;
    g_mock.pp_moving      = 0;
    g_mock.switched_on_cycles = 0;
    if (al_state != MECH_EC_STATE_OPERATIONAL) {
        g_mock.statusword = 0x1231u; /* Disarmed Ready to Switch On once out of OP */
        g_slave_dropped_non_op[1] = 1u;
    }
    if (wipe_pos_on_reset) {
        /* Simulated drive power-cycle: volatile RAM registers (0x2000, 0x6064) reset! */
        g_mock.sdo_current_ma    = 0u;
        g_mock.sdo_dout_mask     = 0u;
        g_mock.sdo_homing_method = 0;
        g_mock.actual_pos        = 0;
        g_mock.pos_accum         = 0.0;
        g_mock.statusword        = 0x1250u;
    }
}

void mech_ecat_mock_set_csp_locked(int locked) {
    g_mock.csp_locked = locked ? 1 : 0;
    if (g_mock.csp_locked) {
        g_mock.mode_disp         = 8;
        g_mock.pending_mode      = 8;
        g_mock.mode_switch_ticks = 0;
        g_cached_in_pdos[0].mode_disp = 8;
    }
}

void mech_ecat_mock_seed_generations(uint32_t boot_gen, uint32_t disarm_gen, uint32_t slave1_boot_gen) {
    g_bus_boot_gen      = boot_gen;
    g_bus_disarm_gen    = disarm_gen;
    g_slave_boot_gen[1] = slave1_boot_gen;
}

static void mock_step_cia402(const MechCia402OutPdo* out, MechCia402InPdo* in) {
    uint16_t cw = out->controlword;
    uint16_t sw = g_mock.statusword;

    g_mock.raw_dout = out->digital_out & g_mock.sdo_dout_mask;

    /* Realistic 2-cycle CoE 0x6060 -> 0x6061 mode-switch latency:
     * Any Bit-4 (0x0010) edge asserted BEFORE 0x6061 == target mode is ignored by ECR60!
     * When csp_locked == 1 (matching ECR60 rev 0x0202 firmware), unsupported PV(3)/PP(1) requests
     * leave 0x6061 locked in CSP(8). */
    int mode_just_switched = 0;
    int8_t eff_req_mode = out->mode_op;
    if (g_mock.csp_locked && eff_req_mode != 8 && eff_req_mode != 6) {
        eff_req_mode = g_mock.mode_disp;
    }
    if (eff_req_mode != 0 && eff_req_mode != g_mock.mode_disp) {
        if (eff_req_mode != g_mock.pending_mode) {
            g_mock.pending_mode      = eff_req_mode;
            g_mock.mode_switch_ticks = 1;
        } else {
            g_mock.mode_switch_ticks++;
        }
        if (g_mock.mode_switch_ticks >= 2) {
            g_mock.mode_disp         = g_mock.pending_mode;
            g_mock.mode_switch_ticks = 0;
            g_mock.pp_moving         = 0;
            g_mock.actual_vel        = 0;
            g_mock.prev_cw_in_mode   = cw;
            mode_just_switched       = 1;
            if ((g_mock.mode_disp == 1 || g_mock.mode_disp == 6) && (cw & 0x0010u) == 0) {
                sw &= (uint16_t)~0x1000u;
            }
        }
    } else {
        g_mock.pending_mode      = g_mock.mode_disp;
        g_mock.mode_switch_ticks = 0;
    }

    if ((sw & 0x004Fu) == 0x000Fu) {
        /* CiA 402 Fault Reaction Active (0x000F): drive executes internal 0x605E decel ramp to 0x0008.
         * Sending 0x0000 (Disable Voltage, bit 1 == 0) mid-ramp aborts controlled braking; 0x0080 is ignored! */
        g_mock.switched_on_cycles = 0;
        if ((cw & 0x0002u) == 0) {
            g_mock.fault_reaction_aborted = 1;
        }
        if (g_mock.fault_reaction_ticks > 1) {
            g_mock.fault_reaction_ticks--;
            g_mock.actual_vel /= 2;
        } else {
            g_mock.fault_reaction_ticks    = 0;
            g_mock.fault_reset_held_cycles = 0;
            g_mock.actual_vel              = 0;
            sw                             = 0x0008u;
        }
    } else if ((sw & 0x004Fu) == 0x0008u) {
        g_mock.switched_on_cycles = 0;
        /* Rising edge + configurable multi-cycle hold on Controlword bit 7 (0x0080) clears 0x603F -> 0x1250 */
        if ((cw & 0x0080u) != 0) {
            if ((g_mock.prev_cw & 0x0080u) == 0) {
                g_mock.fault_reset_held_cycles = 1;
            } else if (g_mock.fault_reset_held_cycles > 0) {
                g_mock.fault_reset_held_cycles++;
            }
            int req_hold = g_mock.fault_reset_min_cycles > 1 ? g_mock.fault_reset_min_cycles : 1;
            if (g_mock.fault_reset_held_cycles >= req_hold) {
                g_mock.error_code              = 0;
                g_mock.err_led                 = 0;
                g_mock.fault_reset_held_cycles = 0;
                sw                             = 0x1250u;
            }
        } else {
            g_mock.fault_reset_held_cycles = 0;
        }
        g_mock.actual_vel = 0;
    } else {
        uint16_t cmd_low = cw & 0x000Fu;
        if ((cw & 0x0002u) == 0) {
            /* Disable Voltage -> Switch On Disabled (0x1250) */
            sw = 0x1250u;
            g_mock.switched_on_cycles = 0;
            g_mock.actual_vel = 0;
            g_mock.pp_moving  = 0;
        } else if ((cw & 0x0004u) == 0) {
            /* Quick Stop active (0x0002 -> Statusword 0x1207) */
            sw = 0x1207u;
            g_mock.switched_on_cycles = 0;
            g_mock.actual_vel = 0;
            g_mock.pp_moving  = 0;
        } else if (cmd_low == 0x0006u) {
            /* Shutdown -> Ready to Switch On (0x1231, matching live ECR60 on mech-bench) */
            sw = 0x1231u;
            g_mock.switched_on_cycles = 0;
            g_mock.actual_vel = 0;
            g_mock.pp_moving  = 0;
        } else if (cmd_low == 0x0007u) {
            /* Switch On -> Switched On (0x1233; ECR60 requires valid non-zero 0x6060 mode!) */
            if (out->mode_op != 0 &&
                ((sw & 0x006Fu) == 0x0021u || (sw & 0x006Fu) == 0x0027u || (sw & 0x006Fu) == 0x0023u)) {
                sw = 0x1233u;
                g_mock.switched_on_cycles++;
            }
            g_mock.actual_vel = 0;
            g_mock.pp_moving  = 0;
        } else if (cmd_low == 0x000Fu) {
            /* Enable Operation -> Operation Enabled (0x1237):
             * ECR60 requires valid 0x6060 mode AND prior Switched On (0x0023) held >= 2 cycles! */
            if (out->mode_op != 0 &&
                (((sw & 0x006Fu) == 0x0023u && g_mock.switched_on_cycles >= 2) ||
                 (sw & 0x006Fu) == 0x0027u)) {
                if ((sw & 0x006Fu) != 0x0027u) {
                    sw = 0x1237u;
                    if (g_mock.mode_disp == 1 || g_mock.mode_disp == 6) sw &= (uint16_t)~0x1000u;
                }
            }
        }

        if ((sw & 0x006Fu) == 0x0027u) {
            /* Operation Enabled: enforce Halt bit 8 == 0 and non-zero profile_acc / profile_dec */
            int halt_active = (cw & 0x0100u) != 0;
            int dyn_valid   = (out->profile_acc > 0u && out->profile_dec > 0u);
            const double dt = 0.001;
            if (halt_active || !dyn_valid) {
                g_mock.pp_moving  = 0;
                g_mock.actual_vel = 0;
                sw |= 0x0400u;
            } else if (g_mock.mode_disp == 3) {
                /* Profile Velocity (PV): bit 12 (0x1000) = Speed is 0, bit 10 (0x0400) = Target Reached */
                g_mock.pp_moving  = 0;
                g_mock.actual_vel = out->target_vel;
                g_mock.pos_accum += (double)g_mock.actual_vel * dt;
                g_mock.actual_pos = (int32_t)(g_mock.pos_accum >= 0.0 ? (g_mock.pos_accum + 0.5) : (g_mock.pos_accum - 0.5));
                if (g_mock.actual_vel == 0) {
                    sw |= (0x0400u | 0x1000u);
                } else {
                    sw &= (uint16_t)~(0x0400u | 0x1000u);
                }
            } else if (g_mock.mode_disp == 1) {
                /* Profile Position (PP): requires genuine 0->1 rising edge on Bit 4 AFTER 0x6061 == 1! */
                int new_sp_edge = !mode_just_switched &&
                                  ((cw & 0x0010u) != 0) &&
                                  ((g_mock.prev_cw_in_mode & 0x0010u) == 0);
                if ((cw & 0x0010u) == 0 && !g_mock.suppress_pp_ack) {
                    sw &= (uint16_t)~0x1000u;
                }
                if (!g_mock.suppress_pp_ack && new_sp_edge && out->profile_vel > 0u && (!g_mock.pp_moving || (cw & 0x0020u) != 0)) {
                    g_mock.latched_pp_target = out->target_pos;
                    g_mock.latched_pp_vel    = out->profile_vel;
                    g_mock.pp_moving         = 1;
                    sw |= 0x1000u; /* Set-point acknowledge (bit 12) */
                    sw &= (uint16_t)~0x0400u;
                }
                if (g_mock.pp_moving) {
                    double rem  = (double)g_mock.latched_pp_target - g_mock.pos_accum;
                    double step = (double)g_mock.latched_pp_vel * dt;
                    if (step < 1.0) step = 1.0;
                    if (rem > step) {
                        g_mock.pos_accum += step;
                        g_mock.actual_vel = (int32_t)g_mock.latched_pp_vel;
                    } else if (rem < -step) {
                        g_mock.pos_accum -= step;
                        g_mock.actual_vel = -(int32_t)g_mock.latched_pp_vel;
                    } else {
                        g_mock.pos_accum  = (double)g_mock.latched_pp_target;
                        g_mock.actual_vel = 0;
                        g_mock.pp_moving  = 0;
                        sw |= 0x0400u; /* Target Reached (bit 10) */
                    }
                    g_mock.actual_pos = (int32_t)(g_mock.pos_accum >= 0.0 ? (g_mock.pos_accum + 0.5) : (g_mock.pos_accum - 0.5));
                } else {
                    g_mock.actual_vel = 0;
                    sw |= 0x0400u;
                }
            } else if (g_mock.mode_disp == 8) {
                /* Cyclic Synchronous Position (CSP) */
                int32_t prev_p    = g_mock.actual_pos;
                g_mock.pos_accum  = (double)out->target_pos;
                g_mock.actual_pos = out->target_pos;
                g_mock.actual_vel = (g_mock.actual_pos - prev_p) * 1000;
                sw |= 0x0400u;
            } else if (g_mock.mode_disp == 6) {
                /* Homing (HM, Method 35/37 Zero Current Position): requires 0->1 Bit 4 edge AFTER 0x6061 == 6 */
                int hm_edge = !mode_just_switched &&
                              ((cw & 0x0010u) != 0) &&
                              ((g_mock.prev_cw_in_mode & 0x0010u) == 0);
                if ((cw & 0x0010u) == 0) {
                    sw &= (uint16_t)~(0x1000u | 0x2000u);
                    g_mock.hm_settle_rem = 0;
                }
                if (g_mock.inject_hm_error && (cw & 0x0010u) != 0) {
                    sw |= 0x2000u; /* Bit 13: Homing Error */
                    sw &= (uint16_t)~0x1000u;
                } else if (hm_edge && (g_mock.sdo_homing_method == 35 || g_mock.sdo_homing_method == 37)) {
                    g_mock.pos_accum  = 0.0;
                    g_mock.actual_pos = 0;
                    g_mock.actual_vel = 0;
                    if (g_mock.hm_settle_delay > 0) {
                        g_mock.hm_settle_rem = g_mock.hm_settle_delay;
                        sw |= 0x1000u; /* Homing Attained asserted early while Target Reached (0x0400) settles */
                        sw &= (uint16_t)~0x0400u;
                    } else {
                        sw |= (0x0400u | 0x1000u); /* Target Reached + Homing Attained */
                    }
                } else if (g_mock.hm_settle_rem > 0 && (cw & 0x0010u) != 0) {
                    g_mock.hm_settle_rem--;
                    if (g_mock.hm_settle_rem == 0) {
                        sw |= (0x0400u | 0x1000u);
                    } else {
                        sw |= 0x1000u;
                        sw &= (uint16_t)~0x0400u;
                    }
                }
            }
        }
    }

    g_mock.statusword      = sw;
    g_mock.prev_cw         = cw;
    if (!mode_just_switched) {
        g_mock.prev_cw_in_mode = cw;
    }

    in->statusword = sw;
    in->mode_disp  = g_mock.mode_disp;
    in->error_code = g_mock.error_code;
    in->actual_pos = g_mock.actual_pos;
    in->actual_vel = g_mock.actual_vel;
    in->digital_in = g_mock.digital_in;
}

/* ==========================================================================
 * Real SOEM v1.4.0 CoE SDO & Dynamic/Fixed PDO Helpers
 * ========================================================================== */
static void reset_layout(SlavePdoLayout* L) {
    L->cw = L->mode = L->tpos = L->tvel = L->pvel = L->pacc = L->pdec = L->dout = -1;
    L->sw = L->mdisp = L->err = L->apos = L->avel = L->din = -1;
    L->pad_val = 0u;
}

static int sdo_write_u8(uint16 slave, uint16 idx, uint8 sub, uint8 val) {
    return ec_SDOwrite(slave, idx, sub, FALSE, sizeof(val), &val, EC_TIMEOUTRXM);
}
static int sdo_write_u16(uint16 slave, uint16 idx, uint8 sub, uint16 val) {
    uint16 le = htoes(val);
    return ec_SDOwrite(slave, idx, sub, FALSE, sizeof(le), &le, EC_TIMEOUTRXM);
}
static int sdo_write_u32(uint16 slave, uint16 idx, uint8 sub, uint32 val) {
    uint32 le = htoel(val);
    return ec_SDOwrite(slave, idx, sub, FALSE, sizeof(le), &le, EC_TIMEOUTRXM);
}

static void read_coe_device_name(uint16 slave, char* dst, size_t cap) {
    char buf[64];
    int sz = (int)sizeof(buf) - 1;
    memset(buf, 0, sizeof(buf));
    if (ec_SDOread(slave, 0x1008, 0x00, FALSE, &sz, buf, EC_TIMEOUTRXM) > 0 && sz > 0) {
        buf[sz < 63 ? sz : 63] = '\0';
        if (buf[0] != '\0') {
            snprintf(dst, cap, "%s", buf);
            return;
        }
    }
    snprintf(dst, cap, "%s", ec_slave[slave].name[0] ? ec_slave[slave].name : "CiA402_Drive");
}

static void parse_existing_pdo_offsets(uint16 slave, uint16 sm_idx, int is_tx, SlavePdoLayout* L) {
    uint8 pdo_cnt = 0;
    int sz = sizeof(pdo_cnt);
    if (ec_SDOread(slave, sm_idx, 0x00, FALSE, &sz, &pdo_cnt, EC_TIMEOUTRXM) <= 0) return;

    int bit_off = 0;
    for (uint8 p = 1; p <= pdo_cnt; ++p) {
        uint16 pdo_idx = 0;
        sz = sizeof(pdo_idx);
        if (ec_SDOread(slave, sm_idx, p, FALSE, &sz, &pdo_idx, EC_TIMEOUTRXM) <= 0) continue;
        pdo_idx = etohs(pdo_idx);

        uint8 entry_cnt = 0;
        sz = sizeof(entry_cnt);
        if (ec_SDOread(slave, pdo_idx, 0x00, FALSE, &sz, &entry_cnt, EC_TIMEOUTRXM) <= 0) continue;

        for (uint8 e = 1; e <= entry_cnt; ++e) {
            uint32 map_val = 0;
            sz = sizeof(map_val);
            if (ec_SDOread(slave, pdo_idx, e, FALSE, &sz, &map_val, EC_TIMEOUTRXM) <= 0) continue;
            map_val = etohl(map_val);
            uint16 obj_idx = (uint16)((map_val >> 16) & 0xFFFFu);
            uint8  obj_sub = (uint8)((map_val >> 8) & 0xFFu);
            uint8  bit_len = (uint8)(map_val & 0xFFu);
            int16_t byte_off = (int16_t)(bit_off / 8);

            if (!is_tx) {
                if (obj_idx == 0x6040) L->cw   = byte_off;
                else if (obj_idx == 0x6060) L->mode = byte_off;
                else if (obj_idx == 0x607A) L->tpos = byte_off;
                else if (obj_idx == 0x60FF) L->tvel = byte_off;
                else if (obj_idx == 0x6081) L->pvel = byte_off;
                else if (obj_idx == 0x6083) L->pacc = byte_off;
                else if (obj_idx == 0x6084) L->pdec = byte_off;
                else if (obj_idx == 0x60FE && obj_sub == 0x01) L->dout = byte_off;
            } else {
                if (obj_idx == 0x6041) L->sw    = byte_off;
                else if (obj_idx == 0x6061) L->mdisp = byte_off;
                else if (obj_idx == 0x603F) L->err   = byte_off;
                else if (obj_idx == 0x6064) L->apos  = byte_off;
                else if (obj_idx == 0x606C) L->avel  = byte_off;
                else if (obj_idx == 0x60FD) L->din   = byte_off;
            }
            bit_off += bit_len;
        }
    }
}

static uint32_t read_sdo_steps_per_rev(uint16 slave) {
    uint8 buf[4];
    int sz = (int)sizeof(buf);
    memset(buf, 0, sizeof(buf));
    if (ec_SDOread(slave, 0x2001, 0x00, FALSE, &sz, buf, EC_TIMEOUTRXM) > 0) {
        if (sz >= 4) {
            uint32 raw32 = 0;
            memcpy(&raw32, buf, 4);
            return etohl(raw32);
        } else if (sz == 2) {
            uint16 raw16 = 0;
            memcpy(&raw16, buf, 2);
            return (uint32_t)etohs(raw16);
        }
    }
    return 0;
}

static uint16_t read_sdo_current_ma(uint16 slave) {
    uint8 buf[4];
    int sz = (int)sizeof(buf);
    memset(buf, 0, sizeof(buf));
    if (ec_SDOread(slave, 0x2000, 0x00, FALSE, &sz, buf, EC_TIMEOUTRXM) > 0) {
        if (sz == 2) {
            uint16 raw16 = 0;
            memcpy(&raw16, buf, 2);
            return etohs(raw16);
        } else if (sz >= 4) {
            uint32 raw32 = 0;
            memcpy(&raw32, buf, 4);
            uint32 v = etohl(raw32);
            return (v <= 65535u) ? (uint16_t)v : 0u;
        }
    }
    return 0;
}

static int8_t read_sdo_homing_method(uint16 slave) {
    int8_t hm = 0;
    int sz = (int)sizeof(hm);
    if (ec_SDOread(slave, 0x6098, 0x00, FALSE, &sz, &hm, EC_TIMEOUTRXM) > 0 && sz >= 1) {
        return hm;
    }
    return 0;
}

static int read_sdo_u8_ok(uint16 slave, uint16 idx, uint8 sub, uint8* out_v) {
    uint8 v = 0;
    int sz = (int)sizeof(v);
    if (ec_SDOread(slave, idx, sub, FALSE, &sz, &v, EC_TIMEOUTRXM) > 0 && sz >= 1) {
        if (out_v) *out_v = v;
        return 1;
    }
    return 0;
}

static int read_sdo_u16_ok(uint16 slave, uint16 idx, uint8 sub, uint16* out_v) {
    uint16 raw = 0;
    int sz = (int)sizeof(raw);
    if (ec_SDOread(slave, idx, sub, FALSE, &sz, &raw, EC_TIMEOUTRXM) > 0 && sz >= 2) {
        if (out_v) *out_v = etohs(raw);
        return 1;
    }
    return 0;
}

static int read_sdo_u32_ok(uint16 slave, uint16 idx, uint8 sub, uint32* out_v) {
    uint32 raw = 0;
    int sz = (int)sizeof(raw);
    if (ec_SDOread(slave, idx, sub, FALSE, &sz, &raw, EC_TIMEOUTRXM) > 0 && sz >= 4) {
        if (out_v) *out_v = etohl(raw);
        return 1;
    }
    return 0;
}

static int try_map_pdo_table(
    uint16 slave,
    uint16 sm_idx,
    uint16 pdo_idx,
    const uint32* entries,
    uint8 count,
    uint32 alt_last_entry
) {
    if (sdo_write_u8(slave, sm_idx, 0x00, 0) <= 0) return 0;
    if (sdo_write_u8(slave, pdo_idx, 0x00, 0) <= 0) return 0;
    for (uint8 i = 0; i < count; ++i) {
        if (sdo_write_u32(slave, pdo_idx, (uint8)(i + 1), entries[i]) <= 0) {
            if (i + 1 == count && alt_last_entry != 0u &&
                sdo_write_u32(slave, pdo_idx, (uint8)(i + 1), alt_last_entry) > 0) {
                continue;
            }
            return 0;
        }
    }
    if (sdo_write_u8(slave, pdo_idx, 0x00, count) <= 0) return 0;
    if (sdo_write_u16(slave, sm_idx, 0x01, pdo_idx) <= 0) return 0;
    if (sdo_write_u8(slave, sm_idx, 0x00, 1) <= 0) return 0;
    return 1;
}

static int cia402_po2so_setup(uint16 slave) {
    if (slave < 1 || slave > MECH_ECAT_MAX_SLAVES) return 0;
    SlavePdoLayout* L = &g_layouts[slave];
    reset_layout(L);

    /* 0. Disarm stale DC Sync0 & force SM2/SM3 Sync Mode = Free-Run (0x0000)
     * Prevents Rtelligent ECR60 (0x00000A88 / 0x0A880001) red ERR LED Sync Error
     * when running non-DC user-space 1 kHz cyclic PDO exchange. */
    ec_dcsync0(slave, FALSE, 0, 0);
    if (sdo_write_u16(slave, 0x1C32, 0x01, 0x0000u) <= 0) {
        sdo_write_u16(slave, 0x1C32, 0x01, 0x0001u); /* fallback: SM2-event */
    }
    if (sdo_write_u16(slave, 0x1C33, 0x01, 0x0000u) <= 0) {
        sdo_write_u16(slave, 0x1C33, 0x01, 0x0022u); /* fallback: SM2-sync */
    }

    /* Configure 1 ms (1 * 10^-3 s) CiA 402 Interpolation Time Period (0x60C2) for CSP (mode 8) */
    sdo_write_u8(slave, 0x60C2, 0x01, 1u);
    sdo_write_u8(slave, 0x60C2, 0x02, (uint8)(int8)(-3));

    /* 1. Vendor-gated Rtelligent ECR60 startup SDOs (0x2000:00 peak current mA, 0x2001:00 steps/rev).
     *    NEVER write manufacturer-specific 0x2000..0x5FFF objects onto non-Rtelligent drives! */
    g_slave_current_ma[slave] = 0;
    g_slave_steps_rev[slave]  = 0;
    if (ec_slave[slave].eep_man == RTELLIGENT_VENDOR_ID) {
        if (g_cfg_current_ma > 0) {
            sdo_write_u16(slave, 0x2000, 0x00, g_cfg_current_ma);
        }
        g_slave_current_ma[slave] = read_sdo_current_ma(slave);
        if (g_slave_current_ma[slave] == 0 && g_cfg_current_ma > 0) {
            g_slave_current_ma[slave] = g_cfg_current_ma;
        }
        if (g_cfg_steps_rev > 0) {
            if (sdo_write_u32(slave, 0x2001, 0x00, g_cfg_steps_rev) <= 0 && g_cfg_steps_rev <= 65535u) {
                sdo_write_u16(slave, 0x2001, 0x00, (uint16)g_cfg_steps_rev);
            }
        }
        g_slave_steps_rev[slave] = read_sdo_steps_per_rev(slave);
        if (g_slave_steps_rev[slave] == 0 && g_cfg_steps_rev > 0) {
            g_slave_steps_rev[slave] = g_cfg_steps_rev;
        }
    }

    /* Configure CiA 402 Homing Method 35 ("Homing on current position" / ZeroPos; 37 fallback) */
    if (sdo_write_u8(slave, 0x6098, 0x00, 35u) > 0) {
        g_slave_homing_method[slave] = 35;
    } else if (sdo_write_u8(slave, 0x6098, 0x00, 37u) > 0) {
        g_slave_homing_method[slave] = 37;
    } else {
        g_slave_homing_method[slave] = read_sdo_homing_method(slave);
    }

    /* Read live 0x6064 ActualPosition and initialize 0x607A TargetPosition = ActualPosition prior to SAFE-OP */
    uint32 init_apos_u32 = 0;
    if (read_sdo_u32_ok(slave, 0x6064, 0x00, &init_apos_u32)) {
        g_slave_init_apos[slave] = (int32_t)init_apos_u32;
    } else {
        g_slave_init_apos[slave] = 0;
    }
    sdo_write_u32(slave, 0x607A, 0x00, (uint32)g_slave_init_apos[slave]);
    sdo_write_u32(slave, 0x60FF, 0x00, 0u);

    /* Default CiA 402 PV mode (3), non-zero profile vel/accel/decel/qstop & unmask 0x60FE:02 outputs */
    sdo_write_u8(slave,  0x6060, 0x00, 3u);
    sdo_write_u32(slave, 0x6081, 0x00, 20000u);
    sdo_write_u32(slave, 0x6083, 0x00, 100000u);
    sdo_write_u32(slave, 0x6084, 0x00, 100000u);
    sdo_write_u32(slave, 0x6085, 0x00, 200000u);
    if (sdo_write_u32(slave, 0x60FE, 0x02, 0xFFFFFFFFu) <= 0) {
        sdo_write_u32(slave, 0x60FE, 0x02, 0x00030003u);
    }

    uint8 init_mdisp = 0;
    g_slave_csp_mode[slave] = 0;
    if (read_sdo_u8_ok(slave, 0x6061, 0x00, &init_mdisp) && (int8_t)init_mdisp == 8) {
        g_slave_csp_mode[slave] = 1;
        sdo_write_u8(slave, 0x6060, 0x00, 8u);
    }

    /* 2. Configure 16-bit word-aligned RxPDO 0x1600 (SM2 0x1C12) within strict <= 8 CiA 301 subindices:
     *    NEVER write subindex 9 (overflows 8-entry sRxPDO1600 arrays on C2000 SSC!) and NEVER map 0x0000! */
    int rx_mapped = 0;
    uint8 hm_pad = (g_slave_homing_method[slave] > 0) ? (uint8)g_slave_homing_method[slave] : 35u;
    const uint32 rx8_c2[8] = {
        0x60400010u, 0x607A0020u, 0x60FF0020u, 0x60810020u,
        0x60830020u, 0x60FE0120u, 0x60600008u, 0x60C20108u /* 24B even (12 words); 0x6084=100000 via SDO */
    };
    const uint32 rx8_hm[8] = {
        0x60400010u, 0x607A0020u, 0x60FF0020u, 0x60810020u,
        0x60830020u, 0x60FE0120u, 0x60600008u, 0x60980008u /* 24B even (12 words); 0x6084=100000 via SDO */
    };
    const uint32 rx7_even[7] = {
        0x60400010u, 0x607A0020u, 0x60FF0020u, 0x60810020u,
        0x60830020u, 0x60840020u, 0x60FE0120u /* 26B even (13 words); SDO 0x6060 active */
    };
    const uint32 rx8_odd[8] = {
        0x60400010u, 0x607A0020u, 0x60FF0020u, 0x60810020u,
        0x60830020u, 0x60840020u, 0x60FE0120u, 0x60600008u
    };

    if (try_map_pdo_table(slave, 0x1C12, 0x1600, rx8_c2, 8, 0u)) {
        L->cw = 0; L->tpos = 2; L->tvel = 6; L->pvel = 10;
        L->pacc = 14; L->pdec = -1; L->dout = 18; L->mode = 22; L->pad_val = 1u;
        rx_mapped = 1;
    } else if (try_map_pdo_table(slave, 0x1C12, 0x1600, rx8_hm, 8, 0u)) {
        L->cw = 0; L->tpos = 2; L->tvel = 6; L->pvel = 10;
        L->pacc = 14; L->pdec = -1; L->dout = 18; L->mode = 22; L->pad_val = hm_pad;
        rx_mapped = 1;
    } else if (try_map_pdo_table(slave, 0x1C12, 0x1600, rx7_even, 7, 0u)) {
        L->cw = 0; L->tpos = 2; L->tvel = 6; L->pvel = 10;
        L->pacc = 14; L->pdec = 18; L->dout = 22; L->mode = -1; L->pad_val = 0u;
        rx_mapped = 1;
    } else if (try_map_pdo_table(slave, 0x1C12, 0x1600, rx8_odd, 8, 0u)) {
        L->cw = 0; L->tpos = 2; L->tvel = 6; L->pvel = 10;
        L->pacc = 14; L->pdec = 18; L->dout = 22; L->mode = 26; L->pad_val = 0u;
        rx_mapped = 1;
    }
    parse_existing_pdo_offsets(slave, 0x1C12, 0, L);
    (void)rx_mapped;

    /* 3. Configure 16-bit word-aligned TxPDO 0x1A00 (SM3 0x1C13) within <= 8 subindices:
     *    Prefer 5-entry 16B even (or 7-entry 18B with 0x1001 Error Register, never duplicate 0x6061 or 0x0000!) */
    const uint32 tx7_err[7] = {
        0x60410010u, /* 0..2   Statusword (UINT16) */
        0x603F0010u, /* 2..4   Error Code (UINT16) */
        0x60640020u, /* 4..8   Actual Position (INT32) */
        0x606C0020u, /* 8..12  Actual Velocity (INT32) */
        0x60FD0020u, /* 12..16 Digital Inputs (UINT32) */
        0x60610008u, /* 16..17 Modes of Op Display (INT8) */
        0x10010008u  /* 17..18 Error Register (UINT8) -> 18B even */
    };
    const uint32 tx6_odd[6] = {
        0x60410010u, 0x603F0010u, 0x60640020u, 0x606C0020u, 0x60FD0020u, 0x60610008u
    };
    const uint32 tx5_even[5] = {
        0x60410010u, 0x603F0010u, 0x60640020u, 0x606C0020u, 0x60FD0020u
    };

    if (try_map_pdo_table(slave, 0x1C13, 0x1A00, tx7_err, 7, 0u)) {
        L->sw = 0; L->err = 2; L->apos = 4; L->avel = 8; L->din = 12; L->mdisp = 16;
    } else if (try_map_pdo_table(slave, 0x1C13, 0x1A00, tx6_odd, 6, 0u)) {
        L->sw = 0; L->err = 2; L->apos = 4; L->avel = 8; L->din = 12; L->mdisp = 16;
    } else if (try_map_pdo_table(slave, 0x1C13, 0x1A00, tx5_even, 5, 0u)) {
        L->sw = 0; L->err = 2; L->apos = 4; L->avel = 8; L->din = 12; L->mdisp = -1;
    }
    parse_existing_pdo_offsets(slave, 0x1C13, 1, L);

    return 1;
}

static void sleep_ms_portable(int ms) {
    if (ms <= 0) return;
    struct timespec ts;
    ts.tv_sec  = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static int read_sysfs_carrier_flag(const char* ifname) {
    if (!ifname || !ifname[0] || strlen(ifname) >= IFNAMSIZ) return -1;
    char cpath[128];
    snprintf(cpath, sizeof(cpath), "/sys/class/net/%s/carrier", ifname);
    int fd = open(cpath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char ch = 0;
    ssize_t nr = read(fd, &ch, 1);
    close(fd);
    if (nr < 1) return 0;
    return (ch == '1') ? 1 : 0;
}

/*
 * Safe NIC preflight before SOEM ecx_setupnic():
 * 1. Guards IFNAMSIZ (16B) so nicdrv.c strcpy(ifr.ifr_name, ifname) can NEVER overflow.
 * 2. Uses persistent AF_INET SOCK_DGRAM g_carrier_sock + sysfs /sys/class/net/<if>/carrier so
 *    carrier polling NEVER opens/closes PF_PACKET sockets or triggers synchronize_net()/igb resets.
 * 3. Only checks PF_PACKET CAP_NET_RAW when check_raw_cap != 0.
 * 4. Brings unconfigured dedicated EtherCAT NICs IFF_UP ONLY when currently DOWN.
 */
static int preflight_and_up_nic(
    const char* ifname,
    int wait_carrier_ms,
    int check_raw_cap,
    int* out_has_carrier,
    char* err_buf,
    int err_cap
) {
    if (out_has_carrier) *out_has_carrier = 0;
    if (err_buf && err_cap > 0) err_buf[0] = '\0';

    if (!ifname || !ifname[0]) {
        if (err_buf && err_cap > 0) snprintf(err_buf, (size_t)err_cap, "empty interface name");
        return -1;
    }
    size_t nlen = strlen(ifname);
    if (nlen >= IFNAMSIZ) {
        if (err_buf && err_cap > 0) snprintf(err_buf, (size_t)err_cap, "interface name '%s' exceeds IFNAMSIZ (%d)", ifname, IFNAMSIZ - 1);
        return -1;
    }

    if (check_raw_cap) {
        int raw_fd = socket(PF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(0x88A4));
        if (raw_fd < 0) {
            int e = errno;
            if (err_buf && err_cap > 0) {
                snprintf(err_buf, (size_t)err_cap, "raw socket failed (%s — check sudo / CAP_NET_RAW)", strerror(e));
            }
            return -1;
        }
        close(raw_fd);
    }

    if (g_carrier_sock < 0) {
        g_carrier_sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (g_carrier_sock < 0) {
            int e = errno;
            if (err_buf && err_cap > 0) snprintf(err_buf, (size_t)err_cap, "DGRAM ioctl socket failed (%s)", strerror(e));
            return -1;
        }
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    memcpy(ifr.ifr_name, ifname, nlen);
    ifr.ifr_name[nlen] = '\0';

    if (ioctl(g_carrier_sock, SIOCGIFINDEX, &ifr) < 0) {
        int e = errno;
        if (err_buf && err_cap > 0) snprintf(err_buf, (size_t)err_cap, "interface '%s' not found (%s)", ifname, strerror(e));
        return -1;
    }

    memset(&ifr, 0, sizeof(ifr));
    memcpy(ifr.ifr_name, ifname, nlen);
    if (ioctl(g_carrier_sock, SIOCGIFFLAGS, &ifr) < 0) {
        int e = errno;
        if (err_buf && err_cap > 0) snprintf(err_buf, (size_t)err_cap, "SIOCGIFFLAGS(%s) failed (%s)", ifname, strerror(e));
        return -1;
    }

    int brought_up = 0;
    if ((ifr.ifr_flags & IFF_UP) == 0) {
        ifr.ifr_flags |= IFF_UP;
        if (ioctl(g_carrier_sock, SIOCSIFFLAGS, &ifr) < 0) {
            int e = errno;
            if (err_buf && err_cap > 0) {
                snprintf(err_buf, (size_t)err_cap, "cannot bring '%s' UP (%s — check sudo / CAP_NET_ADMIN)", ifname, strerror(e));
            }
            return -1;
        }
        brought_up = 1;
    }

    if (wait_carrier_ms > 0) {
        int elapsed = 0;
        while (elapsed <= wait_carrier_ms) {
            int sys_car = read_sysfs_carrier_flag(ifname);
            int has_car = 0;
            if (sys_car >= 0) {
                has_car = (sys_car == 1);
            } else {
                memset(&ifr, 0, sizeof(ifr));
                memcpy(ifr.ifr_name, ifname, nlen);
                if (ioctl(g_carrier_sock, SIOCGIFFLAGS, &ifr) == 0 &&
                    ((ifr.ifr_flags & IFF_RUNNING) != 0 || (ifr.ifr_flags & IFF_LOWER_UP) != 0)) {
                    has_car = 1;
                }
            }
            if (has_car) {
                if (brought_up) {
                    /* Brief ESC PHY settle after fresh 100BASE-TX link-up */
                    sleep_ms_portable(60);
                }
                if (out_has_carrier) *out_has_carrier = 1;
                return 0;
            }
            if (!brought_up && elapsed >= 150) {
                /* Already UP with no cable attached: do not stall scan */
                break;
            }
            sleep_ms_portable(50);
            elapsed += 50;
        }
    } else {
        int sys_car = read_sysfs_carrier_flag(ifname);
        if (sys_car == 1) {
            if (out_has_carrier) *out_has_carrier = 1;
        } else if (sys_car < 0 && ((ifr.ifr_flags & IFF_RUNNING) != 0 || (ifr.ifr_flags & IFF_LOWER_UP) != 0)) {
            if (out_has_carrier) *out_has_carrier = 1;
        }
    }

    return 0;
}

int mech_ecat_scan_iface_ex(
    const char* ifname,
    MechEcatSlaveInfo* out_slaves,
    int max_slaves,
    int* out_has_carrier,
    char* err_buf,
    int err_cap
) {
    if (out_has_carrier) *out_has_carrier = 0;
    if (err_buf && err_cap > 0) err_buf[0] = '\0';
    if (!ifname || !ifname[0]) {
        if (err_buf && err_cap > 0) snprintf(err_buf, (size_t)err_cap, "empty interface name");
        return -1;
    }

    if (g_mock.enabled) {
        if (!g_mock.carrier) {
            if (out_has_carrier) *out_has_carrier = 0;
            return 0;
        }
        if (out_has_carrier) *out_has_carrier = 1;
        if (g_mock.present_slaves <= 0) {
            return 0;
        }
        int mlim = (out_slaves && max_slaves > 0) ? ((g_mock.present_slaves < max_slaves) ? g_mock.present_slaves : max_slaves) : 0;
        for (int i = 0; i < mlim; ++i) {
            int is_coupler = (i == 0 && g_mock.slot1_coupler);
            uint32_t vid = is_coupler ? 0x00000002u : g_mock.vendor_id;
            uint32_t pid = is_coupler ? 0x044C2C52u : g_mock.product_code;
            memset(&out_slaves[i], 0, sizeof(MechEcatSlaveInfo));
            out_slaves[i].slave_index      = (uint16_t)(i + 1);
            out_slaves[i].vendor_id        = vid;
            out_slaves[i].product_code     = pid;
            out_slaves[i].revision         = 0x00010001u;
            out_slaves[i].al_state         = MECH_EC_STATE_PRE_OP;
            if (!is_coupler && vid == RTELLIGENT_VENDOR_ID) {
                out_slaves[i].steps_per_rev    = g_mock.sdo_steps_per_rev > 0 ? g_mock.sdo_steps_per_rev : 10000u;
                out_slaves[i].motor_current_ma = g_mock.sdo_current_ma > 0 ? g_mock.sdo_current_ma : 1500u;
            }
            out_slaves[i].boot_gen = g_slave_boot_gen[i + 1];
            snprintf(out_slaves[i].name, sizeof(out_slaves[i].name), is_coupler ? "EK1100" : (vid == RTELLIGENT_VENDOR_ID ? "ECR60" : "CiA402_Drive"));
        }
        return g_mock.present_slaves;
    }

    int carrier = 0;
    if (preflight_and_up_nic(ifname, 2200, 1, &carrier, err_buf, err_cap) < 0) {
        return -1;
    }
    if (out_has_carrier) *out_has_carrier = carrier;

    if (ec_init(ifname) <= 0) {
        if (err_buf && err_cap > 0 && err_buf[0] == '\0') {
            snprintf(err_buf, (size_t)err_cap, "ec_init(%s) failed", ifname);
        }
        return -1;
    }
    int wkc = ec_config_init(FALSE);
    if (wkc <= 0 || ec_slavecount <= 0) {
        ec_close();
        return 0;
    }
    ec_readstate();
    int count = ec_slavecount;
    int limit = (out_slaves && max_slaves > 0) ? ((count < max_slaves) ? count : max_slaves) : 0;
    for (int i = 0; i < limit; ++i) {
        uint16 s = (uint16)(i + 1);
        memset(&out_slaves[i], 0, sizeof(MechEcatSlaveInfo));
        out_slaves[i].slave_index      = s;
        out_slaves[i].vendor_id        = ec_slave[s].eep_man;
        out_slaves[i].product_code     = ec_slave[s].eep_id;
        out_slaves[i].revision         = ec_slave[s].eep_rev;
        out_slaves[i].al_state         = ec_slave[s].state;
        out_slaves[i].al_status_code   = ec_slave[s].ALstatuscode;
        if (ec_slave[s].eep_man == RTELLIGENT_VENDOR_ID && (ec_slave[s].mbx_proto & ECT_MBXPROT_COE) != 0) {
            out_slaves[i].steps_per_rev    = read_sdo_steps_per_rev(s);
            out_slaves[i].motor_current_ma = read_sdo_current_ma(s);
        }
        if ((ec_slave[s].mbx_proto & ECT_MBXPROT_COE) != 0) {
            out_slaves[i].homing_method = read_sdo_homing_method(s);
            read_coe_device_name(s, out_slaves[i].name, sizeof(out_slaves[i].name));
        } else {
            snprintf(out_slaves[i].name, sizeof(out_slaves[i].name), "%s", ec_slave[s].name[0] ? ec_slave[s].name : "EtherCAT_Slice");
        }
        out_slaves[i].name[sizeof(out_slaves[i].name) - 1] = '\0';
    }
    ec_close();
    return count;
}

int mech_ecat_scan_iface(const char* ifname, MechEcatSlaveInfo* out_slaves, int max_slaves) {
    return mech_ecat_scan_iface_ex(ifname, out_slaves, max_slaves, NULL, NULL, 0);
}

static void diag_print_pdo_sm(uint16 slave, uint16 sm_idx, const char* label) {
    uint8 pdo_cnt = 0;
    if (!read_sdo_u8_ok(slave, sm_idx, 0x00, &pdo_cnt)) {
        printf("    %s (0x%04X): <unreadable>\n", label, sm_idx);
        return;
    }
    printf("    %s (0x%04X): %u assigned PDO(s)\n", label, sm_idx, (unsigned)pdo_cnt);
    int total_bits = 0;
    for (uint8 p = 1; p <= pdo_cnt; ++p) {
        uint16 pdo_idx = 0;
        if (!read_sdo_u16_ok(slave, sm_idx, p, &pdo_idx)) continue;
        uint8 ecnt = 0;
        if (!read_sdo_u8_ok(slave, pdo_idx, 0x00, &ecnt)) continue;
        printf("      [0x%04X] %u entries:\n", pdo_idx, (unsigned)ecnt);
        for (uint8 e = 1; e <= ecnt; ++e) {
            uint32 mv = 0;
            if (!read_sdo_u32_ok(slave, pdo_idx, e, &mv)) continue;
            uint16 oidx = (uint16)((mv >> 16) & 0xFFFFu);
            uint8  osub = (uint8)((mv >> 8) & 0xFFu);
            uint8  blen = (uint8)(mv & 0xFFu);
            printf("        #%u: 0x%04X:%02X (%2u bits) @ byte %2d (bit %3d)\n",
                (unsigned)e, oidx, osub, (unsigned)blen, total_bits / 8, total_bits);
            total_bits += blen;
        }
    }
    int total_bytes = (total_bits + 7) / 8;
    printf("      Total %s: %d bits = %d bytes (%s)\n",
        label, total_bits, total_bytes, (total_bytes % 2 == 0) ? "16-bit word-aligned" : "ODD byte length");
}

int mech_ecat_diag_iface(const char* ifname, int json_out) {
    if (!ifname || !ifname[0]) return -1;
    if (g_mock.enabled) {
        if (!g_mock.carrier || g_mock.present_slaves <= 0) {
            if (json_out) printf("{\"ok\":false,\"slave_count\":0}\n");
            return 0;
        }
        if (json_out) {
            printf("{\"ok\":true,\"iface\":\"%s\",\"slave_count\":%d,\"mode_display\":%d,\"statusword\":\"0x%04X\",\"actual_pos\":%d,\"sm2_sync\":\"0x%04X\"}\n",
                ifname, g_mock.present_slaves, (int)g_mock.mode_disp, g_mock.statusword, g_mock.actual_pos, g_mock.sdo_sm2_sync);
        } else {
            printf("[DIAG-MOCK] iface=%s slaves=%d sw=0x%04X mode_disp=%d apos=%d\n",
                ifname, g_mock.present_slaves, g_mock.statusword, (int)g_mock.mode_disp, g_mock.actual_pos);
        }
        fflush(stdout);
        return g_mock.present_slaves;
    }

    char err_buf[256];
    int carrier = 0;
    if (preflight_and_up_nic(ifname, 1200, 1, &carrier, err_buf, (int)sizeof(err_buf)) < 0) {
        if (json_out) printf("{\"ok\":false,\"error\":\"%s\"}\n", err_buf);
        else fprintf(stderr, "[MECH-ETHERCAT --diag] ERROR: %s\n", err_buf);
        return -1;
    }
    if (!carrier) {
        if (json_out) printf("{\"ok\":false,\"error\":\"no link carrier\",\"iface\":\"%s\"}\n", ifname);
        else fprintf(stderr, "[MECH-ETHERCAT --diag] No link carrier on %s\n", ifname);
        return 0;
    }
    if (ec_init(ifname) <= 0) {
        if (json_out) printf("{\"ok\":false,\"error\":\"ec_init failed\",\"iface\":\"%s\"}\n", ifname);
        else fprintf(stderr, "[MECH-ETHERCAT --diag] ec_init(%s) failed\n", ifname);
        return -1;
    }
    int wkc = ec_config_init(FALSE);
    if (wkc <= 0 || ec_slavecount <= 0) {
        ec_close();
        if (json_out) printf("{\"ok\":true,\"iface\":\"%s\",\"slave_count\":0}\n", ifname);
        else printf("[MECH-ETHERCAT --diag] 0 slaves responded on %s\n", ifname);
        return 0;
    }
    ec_readstate();
    /* If slave PDI remained stuck in OPERATIONAL after ecx_set_slaves_to_default wrote ALCTL=INIT|ACK,
     * issue standard ETG.1000.4 Section 6.2 'R'->'E'->'S' PDI/ESC Reset (0x0041 / 0x0040) and re-enumerate. */
    if ((ec_slave[1].state & 0x0Fu) == EC_STATE_OPERATIONAL && ec_slave[1].eep_man == 0u) {
        uint16 cadr = ec_slave[1].configadr ? ec_slave[1].configadr : 0x1001u;
        const uint8 res_seq[3] = { 0x52u, 0x45u, 0x53u }; /* Strictly consecutive 'R', 'E', 'S' per ETG.1000.4 6.2 */
        for (int k = 0; k < 3; ++k) {
            uint8 v = res_seq[k];
            ec_FPWR(cadr, 0x0041, sizeof(v), &v, EC_TIMEOUTRET3); /* ESC Reset PDI */
        }
        sleep_ms_portable(300);
        for (int k = 0; k < 3; ++k) {
            uint8 v = res_seq[k];
            ec_FPWR(cadr, 0x0040, sizeof(v), &v, EC_TIMEOUTRET3); /* ESC Reset ECAT */
        }
        sleep_ms_portable(300);
        for (int k = 0; k < 3; ++k) {
            uint8 v = res_seq[k];
            ec_APWR(0x0000, 0x0041, sizeof(v), &v, EC_TIMEOUTRET3);
        }
        sleep_ms_portable(300);
        for (int k = 0; k < 3; ++k) {
            uint8 v = res_seq[k];
            ec_APWR(0x0000, 0x0040, sizeof(v), &v, EC_TIMEOUTRET3);
        }
        ec_close();
        sleep_ms_portable(500);
        if (ec_init(ifname) <= 0 || ec_config_init(FALSE) <= 0) {
            ec_close();
            return -1;
        }
        ec_readstate();
    }
    if (ec_slave[1].mbx_proto == 0 || ec_slave[1].eep_man == 0u || (ec_slave[1].state & 0x0Fu) != EC_STATE_PRE_OP) {
        ec_slave[0].state = EC_STATE_INIT;
        ec_writestate(0);
        ec_statecheck(0, EC_STATE_INIT, EC_TIMEOUTSTATE);
        ec_close();
        sleep_ms_portable(60);
        if (ec_init(ifname) <= 0 || ec_config_init(FALSE) <= 0) {
            ec_close();
            return -1;
        }
        ec_statecheck(0, EC_STATE_PRE_OP, EC_TIMEOUTSTATE);
        ec_readstate();
    }
    int count = ec_slavecount;

    if (json_out) {
        uint16 s = 1;
        uint16 sw = 0, cw = 0, errc = 0, sm2_type = 0, sm2_sup = 0, sm3_type = 0;
        uint32 sup_modes = 0, pvel = 0, pacc = 0, pdec = 0, sm2_cyc = 0;
        uint32 tpos = 0, dpos = 0, apos = 0, avel = 0;
        uint8 m6060 = 0, m6061 = 0, c2_u = 0, c2_i = 0;
        read_sdo_u32_ok(s, 0x6502, 0x00, &sup_modes);
        read_sdo_u16_ok(s, 0x6040, 0x00, &cw);
        read_sdo_u16_ok(s, 0x6041, 0x00, &sw);
        read_sdo_u16_ok(s, 0x603F, 0x00, &errc);
        read_sdo_u8_ok(s,  0x6060, 0x00, &m6060);
        read_sdo_u8_ok(s,  0x6061, 0x00, &m6061);
        read_sdo_u32_ok(s, 0x607A, 0x00, &tpos);
        read_sdo_u32_ok(s, 0x6062, 0x00, &dpos);
        read_sdo_u32_ok(s, 0x6064, 0x00, &apos);
        read_sdo_u32_ok(s, 0x606C, 0x00, &avel);
        read_sdo_u32_ok(s, 0x6081, 0x00, &pvel);
        read_sdo_u32_ok(s, 0x6083, 0x00, &pacc);
        read_sdo_u32_ok(s, 0x6084, 0x00, &pdec);
        read_sdo_u8_ok(s,  0x60C2, 0x01, &c2_u);
        read_sdo_u8_ok(s,  0x60C2, 0x02, &c2_i);
        read_sdo_u16_ok(s, 0x1C32, 0x01, &sm2_type);
        read_sdo_u32_ok(s, 0x1C32, 0x02, &sm2_cyc);
        read_sdo_u16_ok(s, 0x1C32, 0x04, &sm2_sup);
        read_sdo_u16_ok(s, 0x1C33, 0x01, &sm3_type);
        printf("{\"ok\":true,\"iface\":\"%s\",\"slave_count\":%d,\"vendor_id\":\"0x%08X\",\"product_code\":\"0x%08X\",\"al_state\":\"0x%02X\",\"al_status\":\"0x%04X\",\"supported_modes\":\"0x%08X\",\"mode_op\":%d,\"mode_display\":%d,\"controlword\":\"0x%04X\",\"statusword\":\"0x%04X\",\"error_code\":\"0x%04X\",\"target_pos\":%d,\"demand_pos\":%d,\"actual_pos\":%d,\"actual_vel\":%d,\"profile_vel\":%u,\"profile_acc\":%u,\"profile_dec\":%u,\"interp_units\":%u,\"interp_index\":%d,\"sm2_sync\":\"0x%04X\",\"sm2_cycle_ns\":%u,\"sm2_supported\":\"0x%04X\",\"sm3_sync\":\"0x%04X\"}\n",
            ifname, count, ec_slave[s].eep_man, ec_slave[s].eep_id, ec_slave[s].state, ec_slave[s].ALstatuscode,
            sup_modes, (int)(int8_t)m6060, (int)(int8_t)m6061, cw, sw, errc,
            (int32_t)tpos, (int32_t)dpos, (int32_t)apos, (int32_t)avel,
            pvel, pacc, pdec, (unsigned)c2_u, (int)(int8_t)c2_i,
            sm2_type, sm2_cyc, sm2_sup, sm3_type);
        ec_close();
        fflush(stdout);
        return count;
    }

    printf("==============================================================================\n");
    printf(" MECH-ETHERCAT — CoE SDO & SYNCMANAGER PDO DIAGNOSTIC (%s)\n", ifname);
    printf("==============================================================================\n");
    for (int i = 1; i <= count && i <= MECH_ECAT_MAX_SLAVES; ++i) {
        uint16 s = (uint16)i;
        char dname[64] = {0};
        char hwver[32] = {0};
        char swver[32] = {0};
        if ((ec_slave[s].mbx_proto & ECT_MBXPROT_COE) != 0) {
            read_coe_device_name(s, dname, sizeof(dname));
            int hsz = (int)sizeof(hwver) - 1;
            ec_SDOread(s, 0x1009, 0x00, FALSE, &hsz, hwver, EC_TIMEOUTRXM);
            int ssz = (int)sizeof(swver) - 1;
            ec_SDOread(s, 0x100A, 0x00, FALSE, &ssz, swver, EC_TIMEOUTRXM);
        } else {
            snprintf(dname, sizeof(dname), "%s", ec_slave[s].name);
        }
        uint32 esc_info = 0;
        uint16 esc_sup = 0, pdi_ctl = 0, eep_cfg = 0, al_ctl = 0;
        uint16 wd_div = 0, wd_pdi = 0, wd_sm = 0, wd_st = 0;
        ec_FPRD(ec_slave[s].configadr, 0x0000, sizeof(esc_info), &esc_info, EC_TIMEOUTRET);
        ec_FPRD(ec_slave[s].configadr, 0x0008, sizeof(esc_sup),  &esc_sup,  EC_TIMEOUTRET);
        ec_FPRD(ec_slave[s].configadr, 0x0120, sizeof(al_ctl),   &al_ctl,   EC_TIMEOUTRET);
        ec_FPRD(ec_slave[s].configadr, 0x0140, sizeof(pdi_ctl),  &pdi_ctl,  EC_TIMEOUTRET);
        ec_FPRD(ec_slave[s].configadr, 0x0500, sizeof(eep_cfg),  &eep_cfg,  EC_TIMEOUTRET);
        ec_FPRD(ec_slave[s].configadr, 0x0400, sizeof(wd_div), &wd_div, EC_TIMEOUTRET);
        ec_FPRD(ec_slave[s].configadr, 0x0410, sizeof(wd_pdi), &wd_pdi, EC_TIMEOUTRET);
        ec_FPRD(ec_slave[s].configadr, 0x0420, sizeof(wd_sm),  &wd_sm,  EC_TIMEOUTRET);
        ec_FPRD(ec_slave[s].configadr, 0x0440, sizeof(wd_st),  &wd_st,  EC_TIMEOUTRET);

        printf("  Slave #%u: %s | Vendor=0x%08X Product=0x%08X Rev=0x%08X | HW='%s' SW='%s'\n",
            s, dname, ec_slave[s].eep_man, ec_slave[s].eep_id, ec_slave[s].eep_rev, hwver, swver);
        printf("    ESC Chip   : info=0x%08X (0x0000) sup=0x%04X (0x0008) pdi=0x%04X (0x0140) eep=0x%04X (0x0500)\n",
            etohl(esc_info), etohs(esc_sup), etohs(pdi_ctl), etohs(eep_cfg));
        printf("    AL State   : 0x%02X (ALctl=0x%04X) | ALstatus=0x%04X (%s)\n",
            ec_slave[s].state, etohs(al_ctl), ec_slave[s].ALstatuscode, ec_ALstatuscode2string(ec_slave[s].ALstatuscode));
        printf("    ESC WD     : div=%u (0x0400) pdi=%u (0x0410) sm=%u (0x0420) status=0x%04X (0x0440)\n",
            etohs(wd_div), etohs(wd_pdi), etohs(wd_sm), etohs(wd_st));

        if ((ec_slave[s].mbx_proto & ECT_MBXPROT_COE) != 0) {
            uint16 sw = 0, cw = 0, errc = 0, sm2_type = 0, sm2_sup = 0, sm3_type = 0, sm3_sup = 0;
            uint32 sup_modes = 0, pvel = 0, pacc = 0, pdec = 0, sm2_cyc = 0;
            uint32 tpos = 0, dpos = 0, apos = 0, avel = 0;
            uint8 m6060 = 0, m6061 = 0, c2_u = 0, c2_i = 0;
            read_sdo_u32_ok(s, 0x6502, 0x00, &sup_modes);
            read_sdo_u16_ok(s, 0x6040, 0x00, &cw);
            read_sdo_u16_ok(s, 0x6041, 0x00, &sw);
            read_sdo_u16_ok(s, 0x603F, 0x00, &errc);
            read_sdo_u8_ok(s,  0x6060, 0x00, &m6060);
            read_sdo_u8_ok(s,  0x6061, 0x00, &m6061);
            read_sdo_u32_ok(s, 0x607A, 0x00, &tpos);
            read_sdo_u32_ok(s, 0x6062, 0x00, &dpos);
            read_sdo_u32_ok(s, 0x6064, 0x00, &apos);
            read_sdo_u32_ok(s, 0x606C, 0x00, &avel);
            read_sdo_u32_ok(s, 0x6081, 0x00, &pvel);
            read_sdo_u32_ok(s, 0x6083, 0x00, &pacc);
            read_sdo_u32_ok(s, 0x6084, 0x00, &pdec);
            read_sdo_u8_ok(s,  0x60C2, 0x01, &c2_u);
            read_sdo_u8_ok(s,  0x60C2, 0x02, &c2_i);
            read_sdo_u16_ok(s, 0x1C32, 0x01, &sm2_type);
            read_sdo_u32_ok(s, 0x1C32, 0x02, &sm2_cyc);
            read_sdo_u16_ok(s, 0x1C32, 0x04, &sm2_sup);
            read_sdo_u16_ok(s, 0x1C33, 0x01, &sm3_type);
            read_sdo_u16_ok(s, 0x1C33, 0x04, &sm3_sup);

            printf("    CiA 402    : 0x6502(Modes)=0x%08X | 0x6060=%d | 0x6061=%d | CW=0x%04X | SW=0x%04X | Err=0x%04X\n",
                sup_modes, (int)(int8_t)m6060, (int)(int8_t)m6061, cw, sw, errc);
            printf("    Position   : 0x607A(Target)=%d | 0x6062(Demand)=%d | 0x6064(Actual)=%d | 0x606C(Vel)=%d\n",
                (int32_t)tpos, (int32_t)dpos, (int32_t)apos, (int32_t)avel);
            printf("    Dynamics   : 0x6081(ProfVel)=%u | 0x6083(Acc)=%u | 0x6084(Dec)=%u | 0x60C2=%u*10^(%d)s\n",
                pvel, pacc, pdec, (unsigned)c2_u, (int)(int8_t)c2_i);
            printf("    SyncMgr    : SM2(0x1C32) type=0x%04X cycle=%u ns sup=0x%04X | SM3(0x1C33) type=0x%04X sup=0x%04X\n",
                sm2_type, sm2_cyc, sm2_sup, sm3_type, sm3_sup);
            if (ec_slave[s].eep_man == RTELLIGENT_VENDOR_ID) {
                printf("    RTelligent : 0x2000(PeakCurrent)=%u mA | 0x2001(Steps/Rev)=%u\n",
                    read_sdo_current_ma(s), read_sdo_steps_per_rev(s));
            }
            diag_print_pdo_sm(s, 0x1C12, "RxPDO SM2");
            diag_print_pdo_sm(s, 0x1C13, "TxPDO SM3");
            for (uint16 pidx = 0x1600; pidx <= 0x1603; ++pidx) {
                uint8 ecnt = 0;
                if (read_sdo_u8_ok(s, pidx, 0x00, &ecnt) && ecnt > 0) {
                    printf("    Dict RxPDO 0x%04X (%u entries):", pidx, (unsigned)ecnt);
                    for (uint8 e = 1; e <= ecnt; ++e) {
                        uint32 mv = 0;
                        if (read_sdo_u32_ok(s, pidx, e, &mv)) printf(" 0x%08X", mv);
                    }
                    printf("\n");
                }
            }
            for (uint16 pidx = 0x1A00; pidx <= 0x1A03; ++pidx) {
                uint8 ecnt = 0;
                if (read_sdo_u8_ok(s, pidx, 0x00, &ecnt) && ecnt > 0) {
                    printf("    Dict TxPDO 0x%04X (%u entries):", pidx, (unsigned)ecnt);
                    for (uint8 e = 1; e <= ecnt; ++e) {
                        uint32 mv = 0;
                        if (read_sdo_u32_ok(s, pidx, e, &mv)) printf(" 0x%08X", mv);
                    }
                    printf("\n");
                }
            }
        }
    }
    printf("==============================================================================\n");
    ec_close();
    fflush(stdout);
    return count;
}

void mech_ecat_apply_nic_power_tuning(const char* ifname) {
    if (!ifname || !ifname[0]) return;
    size_t nlen = strlen(ifname);
    if (nlen == 0 || nlen >= IFNAMSIZ) return;
    for (size_t i = 0; i < nlen; ++i) {
        char c = ifname[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.')) {
            return;
        }
    }
    /* Force PCIe/USB runtime power management to "on" (including parent USB device/../power/control) */
    char pm_path[160];
    snprintf(pm_path, sizeof(pm_path), "/sys/class/net/%s/device/power/control", ifname);
    int fd = open(pm_path, O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t wr = write(fd, "on\n", 3);
        (void)wr;
        close(fd);
    }
    snprintf(pm_path, sizeof(pm_path), "/sys/class/net/%s/device/../power/control", ifname);
    int pfd = open(pm_path, O_WRONLY | O_CLOEXEC);
    if (pfd >= 0) {
        ssize_t wr2 = write(pfd, "on\n", 3);
        (void)wr2;
        close(pfd);
    }
}

int mech_ecat_check_nic_carrier(const char* ifname) {
    if (!ifname || !ifname[0]) return -1;
    if (g_mock.enabled) {
        return g_mock.carrier ? 1 : 0;
    }
    size_t nlen = strlen(ifname);
    if (nlen >= IFNAMSIZ) return -1;
    if (g_carrier_sock < 0) {
        g_carrier_sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (g_carrier_sock < 0) return -1;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    memcpy(ifr.ifr_name, ifname, nlen);
    ifr.ifr_name[nlen] = '\0';
    if (ioctl(g_carrier_sock, SIOCGIFFLAGS, &ifr) < 0) {
        return -1;
    }
    int up = (ifr.ifr_flags & IFF_UP) != 0;
    if (!up) return 0;
    int sys_car = read_sysfs_carrier_flag(ifname);
    if (sys_car >= 0) {
        return sys_car;
    }
    int carrier = ((ifr.ifr_flags & IFF_RUNNING) != 0) || ((ifr.ifr_flags & IFF_LOWER_UP) != 0);
    return carrier ? 1 : 0;
}

int mech_ecat_probe_nic_carrier(const char* ifname, int bring_up_if_dark) {
    if (!ifname || !ifname[0]) return -1;
    if (g_mock.enabled) {
        return g_mock.carrier ? 1 : 0;
    }
    if (!bring_up_if_dark) {
        return mech_ecat_check_nic_carrier(ifname);
    }
    int cur = mech_ecat_check_nic_carrier(ifname);
    if (cur == 1) {
        return 1;
    }
    int carrier = 0;
    if (preflight_and_up_nic(ifname, 100, 0, &carrier, NULL, 0) < 0) {
        return mech_ecat_check_nic_carrier(ifname);
    }
    return carrier ? 1 : 0;
}

int mech_ecat_iface_has_ipv4(const char* ifname) {
    if (!ifname || !ifname[0]) return 0;
    size_t nlen = strlen(ifname);
    if (nlen >= IFNAMSIZ) return 0;
    if (g_carrier_sock < 0) {
        g_carrier_sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (g_carrier_sock < 0) return 0;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    memcpy(ifr.ifr_name, ifname, nlen);
    ifr.ifr_name[nlen] = '\0';
    if (ioctl(g_carrier_sock, SIOCGIFADDR, &ifr) == 0) {
        return 1;
    }
    return 0;
}

#ifndef IFF_SLAVE
#define IFF_SLAVE 0x800
#endif

int mech_ecat_iface_is_slave(const char* ifname) {
    if (!ifname || !ifname[0]) return 0;
    size_t nlen = strlen(ifname);
    if (nlen >= IFNAMSIZ) return 0;
    if (g_carrier_sock < 0) {
        g_carrier_sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (g_carrier_sock < 0) return 0;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    memcpy(ifr.ifr_name, ifname, nlen);
    ifr.ifr_name[nlen] = '\0';
    if (ioctl(g_carrier_sock, SIOCGIFFLAGS, &ifr) == 0 && (ifr.ifr_flags & IFF_SLAVE) != 0) {
        return 1;
    }
    return 0;
}

static int is_slave_cia402_drive(uint16 s) {
    if (s < 1 || s > MECH_ECAT_MAX_SLAVES) return 0;
    /* Passive couplers (e.g. EK1100) and non-CoE DIO slices (EL1008/EL2008) lack CoE mailbox */
    if ((ec_slave[s].mbx_proto & ECT_MBXPROT_COE) == 0) {
        return 0;
    }
    uint32 dev_type = 0;
    int sz = (int)sizeof(dev_type);
    if (ec_SDOread(s, 0x1000, 0x00, FALSE, &sz, &dev_type, EC_TIMEOUTRXM) > 0 && sz >= 4) {
        uint16 profile = (uint16)(etohl(dev_type) & 0xFFFFu);
        if (profile == 402u) return 1;
        if (profile != 0u) {
            uint16 sw_probe = 0;
            int sw_sz = (int)sizeof(sw_probe);
            return (ec_SDOread(s, 0x6041, 0x00, FALSE, &sw_sz, &sw_probe, EC_TIMEOUTRXM) > 0) ? 1 : 0;
        }
    }
    uint16 sw_probe = 0;
    int sw_sz = (int)sizeof(sw_probe);
    if (ec_SDOread(s, 0x6041, 0x00, FALSE, &sw_sz, &sw_probe, EC_TIMEOUTRXM) > 0) {
        return 1;
    }
    /* Known Rtelligent vendor fallback */
    if (ec_slave[s].eep_man == RTELLIGENT_VENDOR_ID) {
        return 1;
    }
    return 0;
}

static inline void put_u16_le(uint8* base, int16_t off, uint16_t v) {
    if (off >= 0) { base[off] = (uint8)(v & 0xFFu); base[off + 1] = (uint8)((v >> 8) & 0xFFu); }
}
static inline void put_u32_le(uint8* base, int16_t off, uint32_t v) {
    if (off >= 0) {
        base[off]     = (uint8)(v & 0xFFu);
        base[off + 1] = (uint8)((v >> 8) & 0xFFu);
        base[off + 2] = (uint8)((v >> 16) & 0xFFu);
        base[off + 3] = (uint8)((v >> 24) & 0xFFu);
    }
}
static inline uint16_t get_u16_le(const uint8* base, int16_t off) {
    if (off < 0) return 0;
    return (uint16_t)base[off] | ((uint16_t)base[off + 1] << 8);
}
static inline uint32_t get_u32_le(const uint8* base, int16_t off) {
    if (off < 0) return 0;
    return (uint32_t)base[off] | ((uint32_t)base[off + 1] << 8) |
           ((uint32_t)base[off + 2] << 16) | ((uint32_t)base[off + 3] << 24);
}

static void prime_slave_safe_shutdown_pdo(int s) {
    if (s < 1 || s > MECH_ECAT_MAX_SLAVES || !g_slave_is_drive[s]) return;
    uint8* outp = ec_slave[s].outputs;
    if (!outp) return;
    const SlavePdoLayout* L = &g_layouts[s];
    if (ec_slave[s].Obytes > 0 && ec_slave[s].Obytes <= 64) {
        memset(outp, 0, ec_slave[s].Obytes);
    }
    put_u16_le(outp, L->cw,   0x0006u); /* Shutdown -> Ready to Switch On (Enable=false) */
    if (L->mode >= 0) {
        outp[L->mode] = g_slave_csp_mode[s] ? 8u : 3u;
        if ((uint32)(L->mode + 1) < ec_slave[s].Obytes) {
            outp[L->mode + 1] = L->pad_val;
        }
    }
    put_u32_le(outp, L->tpos, (uint32_t)g_slave_init_apos[s]);
    put_u32_le(outp, L->tvel, 0u);
    put_u32_le(outp, L->pvel, 20000u);
    put_u32_le(outp, L->pacc, 100000u);
    put_u32_le(outp, L->pdec, 100000u);
    put_u32_le(outp, L->dout, 0u);
}

static void unpack_slave_txpdo(int s, int8_t fallback_mode, MechCia402InPdo* dst) {
    if (!dst || s < 1 || s > MECH_ECAT_MAX_SLAVES) return;
    const uint8* inp = ec_slave[s].inputs;
    const SlavePdoLayout* L = &g_layouts[s];
    if (!inp) return;
    if (L->sw == 0 && L->err == 2 && L->apos == 4 && L->avel == 8 &&
        L->din == 12 && L->mdisp == 16 && ec_slave[s].Ibytes >= (uint32)sizeof(MechCia402InPdo)) {
        memcpy(dst, inp, sizeof(MechCia402InPdo));
    } else {
        dst->statusword = get_u16_le(inp, L->sw);
        dst->error_code = get_u16_le(inp, L->err);
        dst->actual_pos = (int32_t)get_u32_le(inp, L->apos);
        dst->actual_vel = (int32_t)get_u32_le(inp, L->avel);
        dst->digital_in = get_u32_le(inp, L->din);
        dst->mode_disp  = (L->mdisp >= 0) ? (int8_t)inp[L->mdisp] : fallback_mode;
    }
}

static int check_pinned_topology_match(
    const char* ifname,
    int discovered_count,
    const uint32_t* vendor_ids,
    const uint32_t* product_codes,
    char* err_buf,
    int err_cap
) {
    if (!g_pinned_valid) {
        return 0;
    }
    if (discovered_count != g_pinned_count) {
        if (err_buf && err_cap > 0) {
            snprintf(err_buf, (size_t)err_cap,
                "TOPOLOGY MISMATCH on %s: expected %d slave(s), found %d",
                ifname ? ifname : "ecat", g_pinned_count, discovered_count);
        }
        return MECH_ECAT_ERR_TOPOLOGY_MISMATCH;
    }
    for (int s = 1; s <= g_pinned_count && s <= MECH_ECAT_MAX_SLAVES; ++s) {
        if (vendor_ids[s] != g_pinned_vendor[s] || product_codes[s] != g_pinned_product[s]) {
            if (err_buf && err_cap > 0) {
                snprintf(err_buf, (size_t)err_cap,
                    "TOPOLOGY MISMATCH at slave #%d on %s: expected 0x%08X:0x%08X, found 0x%08X:0x%08X",
                    s, ifname ? ifname : "ecat",
                    g_pinned_vendor[s], g_pinned_product[s],
                    vendor_ids[s], product_codes[s]);
            }
            return MECH_ECAT_ERR_TOPOLOGY_MISMATCH;
        }
    }
    return 0;
}

/* Commit topology pin and advance g_bus_boot_gen strictly ONCE per actual transition into OPERATIONAL */
static void commit_operational_topology_and_generations(
    int discovered_count,
    const uint32_t* vendor_ids,
    const uint32_t* product_codes,
    const uint8_t* dropped_non_op
) {
    if (!g_pinned_valid) {
        uint32_t init_boot   = (g_bus_boot_gen != 0u)   ? next_gen_non_zero_one(g_bus_boot_gen)   : seed_non_repeating_u32(0x424F4F54u);
        uint32_t init_disarm = (g_bus_disarm_gen != 0u) ? next_gen_non_zero_one(g_bus_disarm_gen) : seed_non_repeating_u32(0x44495341u);
        g_pinned_count = discovered_count;
        for (int s = 1; s <= discovered_count && s <= MECH_ECAT_MAX_SLAVES; ++s) {
            g_pinned_vendor[s]        = vendor_ids[s];
            g_pinned_product[s]       = product_codes[s];
            g_slave_boot_gen[s]       = (g_slave_boot_gen[s] != 0u) ? next_gen_non_zero_one(g_slave_boot_gen[s]) : init_boot;
            g_slave_dropped_non_op[s] = 0u;
        }
        g_bus_boot_gen   = init_boot;
        g_bus_disarm_gen = init_disarm;
        g_pinned_valid   = 1;
        return;
    }
    g_bus_boot_gen = next_gen_non_zero_one(g_bus_boot_gen);
    mech_ecat_bump_bus_disarm_gen();
    for (int s = 1; s <= g_pinned_count && s <= MECH_ECAT_MAX_SLAVES; ++s) {
        int did_drop = (!dropped_non_op || dropped_non_op[s] != 0u || g_slave_dropped_non_op[s] != 0u);
        if (did_drop) {
            g_slave_boot_gen[s] = next_gen_non_zero_one(g_slave_boot_gen[s]);
        }
        g_slave_dropped_non_op[s] = 0u;
    }
}

int mech_ecat_master_open(
    const char* ifname,
    uint16_t motor_current_ma,
    uint32_t steps_per_rev,
    MechEcatSlaveInfo* out_slaves,
    int max_slaves,
    int* out_expected_wkc,
    char* err_buf,
    int err_cap
) {
    if (err_buf && err_cap > 0) err_buf[0] = '\0';
    g_cfg_current_ma = motor_current_ma;
    g_cfg_steps_rev  = steps_per_rev;

    if (g_mock.enabled) {
        if (!g_mock.carrier) {
            if (err_buf && err_cap > 0) snprintf(err_buf, (size_t)err_cap, "No link carrier on %s", ifname ? ifname : "mock0");
            return 0;
        }
        if (g_mock.present_slaves <= 0) {
            if (err_buf && err_cap > 0) snprintf(err_buf, (size_t)err_cap, "No EtherCAT slaves responded on %s", ifname ? ifname : "mock0");
            return 0;
        }
        uint32_t mv[MECH_ECAT_MAX_SLAVES + 1]      = {0};
        uint32_t mp[MECH_ECAT_MAX_SLAVES + 1]      = {0};
        uint8_t  dropped[MECH_ECAT_MAX_SLAVES + 1] = {0};
        for (int s = 1; s <= g_mock.present_slaves && s <= MECH_ECAT_MAX_SLAVES; ++s) {
            int is_coupler = (s == 1 && g_mock.slot1_coupler);
            mv[s] = is_coupler ? 0x00000002u : g_mock.vendor_id;
            mp[s] = is_coupler ? 0x044C2C52u : g_mock.product_code;
            uint16_t eff_al = g_mock.slave_al_override[s] != 0u ? g_mock.slave_al_override[s] : g_mock.al_state;
            dropped[s] = ((eff_al & 0x0Fu) != MECH_EC_STATE_OPERATIONAL || g_slave_dropped_non_op[s] != 0u) ? 1u : 0u;
        }
        int topo_rc = check_pinned_topology_match(ifname, g_mock.present_slaves, mv, mp, err_buf, err_cap);
        if (topo_rc < 0) {
            g_bus_open  = 0;
            g_mock.open = 0;
            return topo_rc;
        }
        commit_operational_topology_and_generations(g_mock.present_slaves, mv, mp, dropped);

        g_drive_axis_count = 0;
        memset(g_axis_to_slave,  0, sizeof(g_axis_to_slave));
        memset(g_slave_is_drive, 0, sizeof(g_slave_is_drive));
        for (int s = 1; s <= g_mock.present_slaves && s <= MECH_ECAT_MAX_SLAVES; ++s) {
            if (s == 1 && g_mock.slot1_coupler) {
                g_slave_is_drive[s] = 0u;
            } else {
                g_slave_is_drive[s] = 1u;
                if (g_drive_axis_count < MECH_ECAT_MAX_SLAVES) {
                    g_axis_to_slave[g_drive_axis_count++] = s;
                }
            }
            g_mock.slave_al_override[s] = MECH_EC_STATE_OPERATIONAL;
        }

        g_mock.al_state          = MECH_EC_STATE_PRE_OP;
        g_mock.al_status_code    = 0u;
        g_mock.sdo_sm2_sync      = 0x0000u; /* Free-Run */
        g_mock.sdo_sm3_sync      = 0x0000u; /* Free-Run */
        if (g_drive_axis_count > 0 && g_mock.vendor_id == RTELLIGENT_VENDOR_ID) {
            g_mock.sdo_current_ma = motor_current_ma;
            if (steps_per_rev > 0u) {
                g_mock.sdo_steps_per_rev = steps_per_rev;
            } else if (g_mock.sdo_steps_per_rev == 0u) {
                g_mock.sdo_steps_per_rev = 10000u;
            }
        } else {
            g_mock.sdo_current_ma    = 0u;
            g_mock.sdo_steps_per_rev = 0u;
        }
        g_mock.sdo_dout_mask     = 0xFFFFFFFFu; /* 0x60FE:02 output bitmask unmasked */
        g_mock.sdo_homing_method = 35;          /* 0x6098:00 Homing Method 35 (Zero Current Position) */
        g_mock.mode_disp         = g_mock.csp_locked ? 8 : 3;
        g_mock.pending_mode      = g_mock.mode_disp;
        g_mock.statusword        = 0x1231u;     /* Safe disarmed Ready to Switch On */
        g_mock.al_state          = MECH_EC_STATE_SAFE_OP;
        g_mock.al_state          = MECH_EC_STATE_OPERATIONAL;
        g_mock.run_led           = 1;
        g_mock.err_led           = 0;
        g_mock.open              = 1;
        g_bus_open               = 1;
        g_slave_count            = g_mock.present_slaves;
        g_expected_wkc           = 3 * (g_drive_axis_count > 0 ? g_drive_axis_count : 1);
        if (out_expected_wkc) *out_expected_wkc = g_expected_wkc;

        memset(g_cached_in_pdos, 0, sizeof(g_cached_in_pdos));
        for (int a = 0; a < g_drive_axis_count; ++a) {
            g_cached_in_pdos[a].statusword = g_mock.statusword;
            g_cached_in_pdos[a].error_code = g_mock.error_code;
            g_cached_in_pdos[a].actual_pos = g_mock.actual_pos;
            g_cached_in_pdos[a].actual_vel = g_mock.actual_vel;
            g_cached_in_pdos[a].digital_in = g_mock.digital_in;
            g_cached_in_pdos[a].mode_disp  = g_mock.mode_disp;
        }

        int out_lim = (g_drive_axis_count < max_slaves) ? g_drive_axis_count : max_slaves;
        for (int i = 0; i < out_lim && out_slaves; ++i) {
            int s = g_axis_to_slave[i];
            memset(&out_slaves[i], 0, sizeof(MechEcatSlaveInfo));
            out_slaves[i].slave_index      = (uint16_t)s;
            out_slaves[i].vendor_id        = g_mock.vendor_id;
            out_slaves[i].product_code     = g_mock.product_code;
            out_slaves[i].revision         = 0x00010001u;
            out_slaves[i].al_state         = MECH_EC_STATE_OPERATIONAL;
            out_slaves[i].obytes           = 28;
            out_slaves[i].ibytes           = 18;
            out_slaves[i].steps_per_rev    = g_mock.sdo_steps_per_rev;
            out_slaves[i].boot_gen         = g_slave_boot_gen[s];
            out_slaves[i].homing_method    = g_mock.sdo_homing_method;
            out_slaves[i].motor_current_ma = g_mock.sdo_current_ma;
            snprintf(out_slaves[i].name, sizeof(out_slaves[i].name),
                g_mock.vendor_id == RTELLIGENT_VENDOR_ID ? "ECR60" : "CiA402_Drive");
        }
        return g_drive_axis_count;
    }

    mech_ecat_apply_nic_power_tuning(ifname);

    int carrier = 0;
    if (preflight_and_up_nic(ifname, 1200, 1, &carrier, err_buf, err_cap) < 0) {
        return -1;
    }
    if (!carrier) {
        for (int s = 1; s <= MECH_ECAT_MAX_SLAVES; ++s) g_slave_dropped_non_op[s] = 1u;
        if (err_buf && err_cap > 0) snprintf(err_buf, (size_t)err_cap, "No link carrier on %s", ifname);
        return 0;
    }

    if (ec_init(ifname) <= 0) {
        if (err_buf && err_cap > 0 && err_buf[0] == '\0') {
            snprintf(err_buf, (size_t)err_cap, "ec_init(%s) failed (check CAP_NET_RAW / NIC name)", ifname);
        }
        return -1;
    }
    if (ec_config_init(FALSE) <= 0 || ec_slavecount <= 0) {
        ec_close();
        if (err_buf && err_cap > 0) snprintf(err_buf, (size_t)err_cap, "No EtherCAT slaves responded on %s", ifname);
        return 0;
    }
    ec_readstate();

    int limit = ec_slavecount < MECH_ECAT_MAX_SLAVES ? ec_slavecount : MECH_ECAT_MAX_SLAVES;
    uint32_t disc_vendor[MECH_ECAT_MAX_SLAVES + 1]  = {0};
    uint32_t disc_product[MECH_ECAT_MAX_SLAVES + 1] = {0};
    uint8_t  dropped[MECH_ECAT_MAX_SLAVES + 1]      = {0};
    for (int s = 1; s <= limit; ++s) {
        disc_vendor[s]  = ec_slave[s].eep_man;
        disc_product[s] = ec_slave[s].eep_id;
        dropped[s]      = ((ec_slave[s].state & 0x0Fu) != EC_STATE_OPERATIONAL || g_slave_dropped_non_op[s] != 0u) ? 1u : 0u;
    }
    int topo_rc = check_pinned_topology_match(ifname, limit, disc_vendor, disc_product, err_buf, err_cap);
    if (topo_rc < 0) {
        ec_close();
        g_bus_open = 0;
        return topo_rc;
    }

    g_drive_axis_count = 0;
    memset(g_axis_to_slave,  0, sizeof(g_axis_to_slave));
    memset(g_slave_is_drive, 0, sizeof(g_slave_is_drive));
    for (int s = 1; s <= limit; ++s) {
        ec_dcsync0((uint16)s, FALSE, 0, 0);
        if (is_slave_cia402_drive((uint16)s)) {
            g_slave_is_drive[s]     = 1u;
            ec_slave[s].PO2SOconfig = cia402_po2so_setup;
            if (g_drive_axis_count < MECH_ECAT_MAX_SLAVES) {
                g_axis_to_slave[g_drive_axis_count++] = s;
            }
        } else {
            g_slave_is_drive[s]     = 0u;
            ec_slave[s].PO2SOconfig = NULL;
        }
    }

    memset(g_iomap, 0, sizeof(g_iomap));
    ec_config_map(&g_iomap);
    /* Intentionally do NOT call ec_configdc() in Free-Run cyclic mode:
     * arming DC latch without SYNC0 generation causes ECR60 Sync Error flashing. */
    ec_statecheck(0, EC_STATE_SAFE_OP, EC_TIMEOUTSTATE * 4);

    g_expected_wkc = (ec_group[0].outputsWKC * 2) + ec_group[0].inputsWKC;
    if (out_expected_wkc) *out_expected_wkc = g_expected_wkc;

    /* Pre-seed Shutdown (0x0006), PV mode (3) & non-zero dynamics and pump 15 steady 1 ms frames
     * in SAFE_OP so SM2 watchdog & profile registers are primed before requesting OPERATIONAL */
    for (int s = 1; s <= limit; ++s) {
        prime_slave_safe_shutdown_pdo(s);
    }
    for (int w = 0; w < 15; ++w) {
        ec_send_processdata();
        ec_receive_processdata(EC_TIMEOUTRET);
        sleep_ms_portable(1);
    }

    /* Transition Safe-Op -> Operational (solid green RUN LED on ECR60, dark ERR LED) */
    ec_slave[0].state = EC_STATE_OPERATIONAL;
    ec_send_processdata();
    ec_receive_processdata(EC_TIMEOUTRET);
    ec_writestate(0);

    int chk = 200;
    do {
        ec_send_processdata();
        ec_receive_processdata(EC_TIMEOUTRET);
        ec_statecheck(0, EC_STATE_OPERATIONAL, 50000);
    } while (chk-- > 0 && (ec_slave[0].state != EC_STATE_OPERATIONAL));

    ec_readstate();
    if (ec_slave[0].state != EC_STATE_OPERATIONAL) {
        if (err_buf && err_cap > 0) {
            snprintf(err_buf, (size_t)err_cap,
                "Slaves failed to reach OPERATIONAL (master state=0x%02X, slave1 ALstatus=0x%04X %s)",
                ec_slave[0].state, ec_slave[1].ALstatuscode, ec_ALstatuscode2string(ec_slave[1].ALstatuscode));
        }
        ec_close();
        return MECH_ECAT_ERR_OP_TRANSITION;
    }

    commit_operational_topology_and_generations(limit, disc_vendor, disc_product, dropped);
    snprintf(g_active_ifname, sizeof(g_active_ifname), "%s", ifname);

    /* Capture live initial TxPDO (0x6064 actual_pos) so TargetPos = ActualPos is seeded before cyclic motion */
    memset(g_cached_in_pdos, 0, sizeof(g_cached_in_pdos));
    ec_send_processdata();
    if (ec_receive_processdata(EC_TIMEOUTRET) >= g_expected_wkc) {
        for (int a = 0; a < g_drive_axis_count; ++a) {
            unpack_slave_txpdo(g_axis_to_slave[a], 3, &g_cached_in_pdos[a]);
        }
    }

    g_bus_open    = 1;
    g_slave_count = limit;
    int out_lim   = (g_drive_axis_count < max_slaves) ? g_drive_axis_count : max_slaves;
    for (int i = 0; i < out_lim && out_slaves; ++i) {
        uint16 s = (uint16)g_axis_to_slave[i];
        memset(&out_slaves[i], 0, sizeof(MechEcatSlaveInfo));
        out_slaves[i].slave_index      = s;
        out_slaves[i].vendor_id        = ec_slave[s].eep_man;
        out_slaves[i].product_code     = ec_slave[s].eep_id;
        out_slaves[i].revision         = ec_slave[s].eep_rev;
        out_slaves[i].al_state         = ec_slave[s].state;
        out_slaves[i].al_status_code   = ec_slave[s].ALstatuscode;
        out_slaves[i].obytes           = (uint16)ec_slave[s].Obytes;
        out_slaves[i].ibytes           = (uint16)ec_slave[s].Ibytes;
        out_slaves[i].steps_per_rev    = g_slave_steps_rev[s];
        out_slaves[i].boot_gen         = g_slave_boot_gen[s];
        out_slaves[i].homing_method    = g_slave_homing_method[s];
        out_slaves[i].motor_current_ma = g_slave_current_ma[s];
        read_coe_device_name(s, out_slaves[i].name, sizeof(out_slaves[i].name));
    }
    return g_drive_axis_count;
}

int mech_ecat_tier1_check(
    MechCia402InPdo* axis_in,
    int axis_count,
    uint32_t* out_reboot_mask,
    char* event_buf,
    int event_cap
) {
    if (out_reboot_mask) *out_reboot_mask = 0u;
    if (event_buf && event_cap > 0) event_buf[0] = '\0';
    if (!g_bus_open || g_slave_count <= 0) return 0;

    if (g_mock.enabled) {
        if (!g_mock.carrier || g_mock.present_slaves < g_pinned_count) {
            return 0;
        }
        uint16_t st = g_mock.al_state;
        if (st == (MECH_EC_STATE_SAFE_OP | MECH_EC_STATE_ERROR)) {
            if (event_buf && event_cap > 0) {
                snprintf(event_buf, (size_t)event_cap,
                    "Slave #1 SAFE_OP+ERROR (ALstatus=0x%04X %s) -> ACK -> OPERATIONAL",
                    g_mock.al_status_code, ec_ALstatuscode2string(g_mock.al_status_code));
            }
            g_mock.al_status_code = 0u;
            g_mock.err_led        = 0;
            g_mock.statusword     = 0x1231u;
            g_mock.al_state       = MECH_EC_STATE_OPERATIONAL;
            g_mock.run_led        = 1;
            g_mock.force_wkc_drop = 0;
            g_slave_dropped_non_op[1] = 0u;
            mech_ecat_bump_bus_disarm_gen();
        } else if (st == MECH_EC_STATE_SAFE_OP) {
            if (event_buf && event_cap > 0) {
                snprintf(event_buf, (size_t)event_cap, "Slave #1 SAFE_OP -> OPERATIONAL");
            }
            g_mock.statusword     = 0x1231u;
            g_mock.al_state       = MECH_EC_STATE_OPERATIONAL;
            g_mock.run_led        = 1;
            g_mock.force_wkc_drop = 0;
            g_slave_dropped_non_op[1] = 0u;
            mech_ecat_bump_bus_disarm_gen();
        } else if (st == MECH_EC_STATE_NONE || (st & 0x0Fu) < MECH_EC_STATE_SAFE_OP) {
            /* Verify slave identity before re-applying SDOs / entering OPERATIONAL */
            if (g_pinned_valid &&
                (g_mock.vendor_id != g_pinned_vendor[1] || g_mock.product_code != g_pinned_product[1])) {
                if (event_buf && event_cap > 0) {
                    snprintf(event_buf, (size_t)event_cap,
                        "TOPOLOGY MISMATCH at slave #1: expected 0x%08X:0x%08X, found 0x%08X:0x%08X",
                        g_pinned_vendor[1], g_pinned_product[1], g_mock.vendor_id, g_mock.product_code);
                }
                return MECH_ECAT_ERR_TOPOLOGY_MISMATCH;
            }
            if (event_buf && event_cap > 0) {
                snprintf(event_buf, (size_t)event_cap,
                    "Slave #1 reset (AL=0x%02X) -> ec_reconfig_slave + SDOs (0x2000=%u mA) -> OPERATIONAL",
                    st, g_cfg_current_ma);
            }
            /* Re-execute vendor-gated cia402_po2so_setup SDO writes on slave reboot */
            g_mock.sdo_sm2_sync = 0x0000u;
            g_mock.sdo_sm3_sync = 0x0000u;
            if (g_mock.vendor_id == RTELLIGENT_VENDOR_ID) {
                g_mock.sdo_current_ma = g_cfg_current_ma;
                if (g_cfg_steps_rev > 0u) g_mock.sdo_steps_per_rev = g_cfg_steps_rev;
                else if (g_mock.sdo_steps_per_rev == 0u) g_mock.sdo_steps_per_rev = 10000u;
            } else {
                g_mock.sdo_current_ma    = 0u;
                g_mock.sdo_steps_per_rev = 0u;
            }
            g_mock.sdo_dout_mask     = 0xFFFFFFFFu;
            g_mock.sdo_homing_method = 35;
            g_mock.mode_disp         = g_mock.csp_locked ? 8 : 3;
            g_mock.pending_mode      = g_mock.mode_disp;
            g_mock.statusword        = 0x1231u;
            g_mock.al_status_code    = 0u;
            g_mock.err_led           = 0;
            g_mock.al_state          = MECH_EC_STATE_OPERATIONAL;
            g_mock.run_led           = 1;
            g_mock.force_wkc_drop    = 0;
            g_slave_dropped_non_op[1] = 0u;
            g_slave_boot_gen[1]      = next_gen_non_zero_one(g_slave_boot_gen[1]);
            mech_ecat_bump_bus_disarm_gen();
            if (out_reboot_mask) *out_reboot_mask |= 1u;
        } else if (g_mock.force_wkc_drop) {
            return 0;
        }

        for (int s = 2; s <= g_slave_count && s <= MECH_ECAT_MAX_SLAVES; ++s) {
            uint16_t sst = g_mock.slave_al_override[s];
            if (sst != 0u && sst != MECH_EC_STATE_OPERATIONAL) {
                if ((sst & 0x0Fu) < MECH_EC_STATE_SAFE_OP) {
                    g_slave_boot_gen[s] = next_gen_non_zero_one(g_slave_boot_gen[s]);
                    if (out_reboot_mask) *out_reboot_mask |= (1u << (s - 1));
                }
                g_mock.slave_al_override[s] = MECH_EC_STATE_OPERATIONAL;
                g_slave_dropped_non_op[s]   = 0u;
                mech_ecat_bump_bus_disarm_gen();
            }
        }

        if (g_mock.al_state == MECH_EC_STATE_OPERATIONAL && !g_mock.force_wkc_drop) {
            if (axis_in && axis_count >= 1) {
                axis_in[0].statusword = g_mock.statusword;
                axis_in[0].error_code = g_mock.error_code;
                axis_in[0].actual_pos = g_mock.actual_pos;
                axis_in[0].actual_vel = g_mock.actual_vel;
                axis_in[0].digital_in = g_mock.digital_in;
                axis_in[0].mode_disp  = g_mock.mode_disp;
                g_cached_in_pdos[0]   = axis_in[0];
            }
            return 1;
        }
        return 0;
    }

    /* Real SOEM Tier-1 non-RT slave state watchdog (`ecatcheck`) */
    for (int s = 1; s <= g_slave_count; ++s) {
        prime_slave_safe_shutdown_pdo(s);
    }
    ec_send_processdata();
    ec_receive_processdata(EC_TIMEOUTRET);

    ec_group[0].docheckstate = FALSE;
    ec_readstate();

    int all_op = 1;
    uint32_t reboot_bits = 0u;

    for (uint16 s = 1; s <= (uint16)g_slave_count; ++s) {
        uint16 st = ec_slave[s].state;
        if (st == EC_STATE_OPERATIONAL && !ec_slave[s].islost) {
            g_slave_dropped_non_op[s] = 0u;
            continue;
        }
        all_op = 0;
        g_slave_dropped_non_op[s] = 1u;

        if (st == (EC_STATE_SAFE_OP + EC_STATE_ERROR)) {
            if (event_buf && event_cap > 0 && event_buf[0] == '\0') {
                snprintf(event_buf, (size_t)event_cap,
                    "Slave #%u SAFE_OP+ERROR (ALstatus=0x%04X %s) -> ACK",
                    s, ec_slave[s].ALstatuscode, ec_ALstatuscode2string(ec_slave[s].ALstatuscode));
            }
            ec_slave[s].state = EC_STATE_SAFE_OP + EC_STATE_ACK;
            ec_writestate(s);
            ec_statecheck(s, EC_STATE_SAFE_OP, EC_TIMEOUTSTATE / 4);
            prime_slave_safe_shutdown_pdo((int)s);
            for (int w = 0; w < 5; ++w) {
                ec_send_processdata();
                ec_receive_processdata(EC_TIMEOUTRET);
                sleep_ms_portable(1);
            }
            ec_slave[s].state = EC_STATE_OPERATIONAL;
            ec_writestate(s);
            if (ec_statecheck(s, EC_STATE_OPERATIONAL, 50000) == EC_STATE_OPERATIONAL) {
                ec_slave[s].islost = FALSE;
                g_slave_dropped_non_op[s] = 0u;
            }
            mech_ecat_bump_bus_disarm_gen();
        } else if (st == EC_STATE_SAFE_OP) {
            if (event_buf && event_cap > 0 && event_buf[0] == '\0') {
                snprintf(event_buf, (size_t)event_cap, "Slave #%u SAFE_OP -> requesting OPERATIONAL", s);
            }
            prime_slave_safe_shutdown_pdo((int)s);
            for (int w = 0; w < 5; ++w) {
                ec_send_processdata();
                ec_receive_processdata(EC_TIMEOUTRET);
                sleep_ms_portable(1);
            }
            ec_slave[s].state = EC_STATE_OPERATIONAL;
            ec_writestate(s);
            if (ec_statecheck(s, EC_STATE_OPERATIONAL, 50000) == EC_STATE_OPERATIONAL) {
                ec_slave[s].islost = FALSE;
                g_slave_dropped_non_op[s] = 0u;
            }
            mech_ecat_bump_bus_disarm_gen();
        } else if (st > EC_STATE_NONE && (st & 0x0Fu) < EC_STATE_SAFE_OP) {
            /* Slave reset through INIT / PRE-OP (drive rebooted!) */
            if ((st & EC_STATE_ERROR) != 0) {
                ec_slave[s].state = (uint16)((st & 0x0Fu) + EC_STATE_ACK);
                ec_writestate(s);
            }
            uint32 s_man  = ec_readeeprom(s, ECT_SII_MANUF, EC_TIMEOUTEEP);
            uint32 s_prod = ec_readeeprom(s, ECT_SII_ID,    EC_TIMEOUTEEP);
            if (s_man == 0u) s_man   = ec_slave[s].eep_man;
            if (s_prod == 0u) s_prod = ec_slave[s].eep_id;
            if (g_pinned_valid && (s_man != g_pinned_vendor[s] || s_prod != g_pinned_product[s])) {
                if (event_buf && event_cap > 0) {
                    snprintf(event_buf, (size_t)event_cap,
                        "TOPOLOGY MISMATCH at slave #%u: expected 0x%08X:0x%08X, found 0x%08X:0x%08X",
                        s, g_pinned_vendor[s], g_pinned_product[s], s_man, s_prod);
                }
                ec_slave[s].state = EC_STATE_INIT;
                ec_writestate(s);
                return MECH_ECAT_ERR_TOPOLOGY_MISMATCH;
            }
            ec_dcsync0(s, FALSE, 0, 0);
            ec_slave[s].PO2SOconfig = g_slave_is_drive[s] ? cia402_po2so_setup : NULL;
            if (ec_reconfig_slave(s, EC_TIMEOUTRET3) > 0) {
                ec_slave[s].islost        = FALSE;
                g_slave_dropped_non_op[s] = 0u;
                g_slave_boot_gen[s]       = next_gen_non_zero_one(g_slave_boot_gen[s]);
                mech_ecat_bump_bus_disarm_gen();
                reboot_bits |= (1u << (s - 1));
                prime_slave_safe_shutdown_pdo((int)s);
                for (int w = 0; w < 10; ++w) {
                    ec_send_processdata();
                    ec_receive_processdata(EC_TIMEOUTRET);
                    sleep_ms_portable(1);
                }
                ec_slave[s].state = EC_STATE_OPERATIONAL;
                ec_writestate(s);
                ec_statecheck(s, EC_STATE_OPERATIONAL, 50000);
                if (event_buf && event_cap > 0 && event_buf[0] == '\0') {
                    snprintf(event_buf, (size_t)event_cap,
                        "Slave #%u reconfigured from INIT/PRE-OP -> state=0x%02X (boot_gen=%u)",
                        s, ec_slave[s].state, g_slave_boot_gen[s]);
                }
            }
        } else {
            /* State == 0: slave lost -> attempt ec_recover_slave once link is back */
            ec_slave[s].islost = TRUE;
            if (ec_recover_slave(s, EC_TIMEOUTRET3) > 0) {
                uint32 s_man  = ec_readeeprom(s, ECT_SII_MANUF, EC_TIMEOUTEEP);
                uint32 s_prod = ec_readeeprom(s, ECT_SII_ID,    EC_TIMEOUTEEP);
                if (s_man == 0u) s_man   = ec_slave[s].eep_man;
                if (s_prod == 0u) s_prod = ec_slave[s].eep_id;
                if (g_pinned_valid && (s_man != g_pinned_vendor[s] || s_prod != g_pinned_product[s])) {
                    if (event_buf && event_cap > 0) {
                        snprintf(event_buf, (size_t)event_cap,
                            "TOPOLOGY MISMATCH on recovered slave #%u: expected 0x%08X:0x%08X, found 0x%08X:0x%08X",
                            s, g_pinned_vendor[s], g_pinned_product[s], s_man, s_prod);
                    }
                    ec_slave[s].state = EC_STATE_INIT;
                    ec_writestate(s);
                    return MECH_ECAT_ERR_TOPOLOGY_MISMATCH;
                }
                ec_slave[s].islost        = FALSE;
                g_slave_dropped_non_op[s] = 0u;
                g_slave_boot_gen[s]       = next_gen_non_zero_one(g_slave_boot_gen[s]);
                mech_ecat_bump_bus_disarm_gen();
                reboot_bits |= (1u << (s - 1));
                prime_slave_safe_shutdown_pdo((int)s);
                for (int w = 0; w < 10; ++w) {
                    ec_send_processdata();
                    ec_receive_processdata(EC_TIMEOUTRET);
                    sleep_ms_portable(1);
                }
                ec_slave[s].state = EC_STATE_OPERATIONAL;
                ec_writestate(s);
                ec_statecheck(s, EC_STATE_OPERATIONAL, 50000);
                if (event_buf && event_cap > 0 && event_buf[0] == '\0') {
                    snprintf(event_buf, (size_t)event_cap,
                        "Slave #%u recovered via ec_recover_slave -> state=0x%02X (boot_gen=%u)",
                        s, ec_slave[s].state, g_slave_boot_gen[s]);
                }
            }
        }
    }

    if (out_reboot_mask) *out_reboot_mask = reboot_bits;

    /* Re-verify all slaves reached OPERATIONAL and cyclic WKC is healthy */
    ec_readstate();
    all_op = 1;
    for (uint16 s = 1; s <= (uint16)g_slave_count; ++s) {
        if (ec_slave[s].state != EC_STATE_OPERATIONAL || ec_slave[s].islost) {
            all_op = 0;
            break;
        }
    }
    if (!all_op) return 0;

    ec_send_processdata();
    int vwkc = ec_receive_processdata(EC_TIMEOUTRET);
    if (vwkc >= g_expected_wkc && g_expected_wkc > 0) {
        int n = axis_count < g_drive_axis_count ? axis_count : g_drive_axis_count;
        for (int i = 0; i < n; ++i) {
            MechCia402InPdo snap;
            memset(&snap, 0, sizeof(snap));
            unpack_slave_txpdo(g_axis_to_slave[i], 3, &snap);
            g_cached_in_pdos[i] = snap;
            if (axis_in) axis_in[i] = snap;
        }
        return 1;
    }
    return 0;
}

int mech_ecat_cycle_exchange(
    const MechCia402OutPdo* axis_out,
    MechCia402InPdo* axis_in,
    int axis_count
) {
    if (!g_bus_open || !axis_out || !axis_in) return -1;

    if (g_mock.enabled) {
        if (!g_mock.carrier || g_mock.present_slaves < g_slave_count ||
            g_mock.force_wkc_drop || g_mock.al_state != MECH_EC_STATE_OPERATIONAL) {
            return 0; /* Simulated cable unplug / slave error / WKC loss */
        }
        if (axis_count >= 1 && g_drive_axis_count >= 1) {
            mock_step_cia402(&axis_out[0], &axis_in[0]);
        }
        return g_expected_wkc;
    }

    /* Zero sysfs / rtnl_lock syscalls on the 1 kHz SCHED_FIFO hot path!
     * Any link loss immediately returns EC_NOFRAME within 3 ms and hands control to
     * BUS_GATE_SUPERVISOR on the SCHED_OTHER supervisor thread (0 TX storm, 0 priority inversion). */
    int n = axis_count < g_drive_axis_count ? axis_count : g_drive_axis_count;
    for (int i = 0; i < n; ++i) {
        int s = g_axis_to_slave[i];
        uint8* outp = ec_slave[s].outputs;
        const SlavePdoLayout* L = &g_layouts[s];
        if (!outp) continue;
        put_u16_le(outp, L->cw,   axis_out[i].controlword);
        if (L->mode >= 0) {
            outp[L->mode] = (uint8)axis_out[i].mode_op;
            if ((uint32)(L->mode + 1) < ec_slave[s].Obytes) {
                outp[L->mode + 1] = L->pad_val; /* Real 8-bit CoE word-align pad value */
            }
        }
        put_u32_le(outp, L->tpos, (uint32_t)axis_out[i].target_pos);
        put_u32_le(outp, L->tvel, (uint32_t)axis_out[i].target_vel);
        put_u32_le(outp, L->pvel, axis_out[i].profile_vel);
        put_u32_le(outp, L->pacc, axis_out[i].profile_acc);
        put_u32_le(outp, L->pdec, axis_out[i].profile_dec);
        put_u32_le(outp, L->dout, axis_out[i].digital_out);
    }

    ec_send_processdata();
    int wkc = ec_receive_processdata(EC_TIMEOUTRET);

    if (wkc >= g_expected_wkc) {
        for (int i = 0; i < n; ++i) {
            unpack_slave_txpdo(g_axis_to_slave[i], axis_out[i].mode_op, &axis_in[i]);
        }
    } else {
        ec_group[0].docheckstate = TRUE;
    }
    return wkc;
}

void mech_ecat_master_close(void) {
    if (!g_bus_open) return;
    if (g_mock.enabled) {
        g_mock.al_state = MECH_EC_STATE_INIT;
        g_mock.run_led  = 0;
        g_mock.open     = 0;
        g_mock.raw_dout = 0u;
        g_bus_open      = 0;
        return;
    }
    int carrier_alive = 1;
    if (g_active_ifname[0] != '\0') {
        int sc = read_sysfs_carrier_flag(g_active_ifname);
        if (sc == 0) {
            carrier_alive = 0;
        }
    }
    if (carrier_alive) {
        ec_readstate();
        for (int s = 1; s <= g_slave_count && s <= MECH_ECAT_MAX_SLAVES; ++s) {
            if (ec_slave[s].state != EC_STATE_OPERATIONAL || ec_slave[s].islost) {
                g_slave_dropped_non_op[s] = 1u;
            }
            if (ec_slave[s].outputs && g_slave_is_drive[s]) {
                put_u16_le(ec_slave[s].outputs, g_layouts[s].cw,   0x0000u);
                put_u32_le(ec_slave[s].outputs, g_layouts[s].tvel, 0u);
                put_u32_le(ec_slave[s].outputs, g_layouts[s].dout, 0u);
            }
        }
        ec_send_processdata();
        ec_receive_processdata(EC_TIMEOUTRET);
        ec_slave[0].state = EC_STATE_INIT;
        ec_writestate(0);
    } else {
        for (int s = 1; s <= g_slave_count && s <= MECH_ECAT_MAX_SLAVES; ++s) {
            g_slave_dropped_non_op[s] = 1u;
        }
    }
    ec_close();
    g_bus_open = 0;
}
