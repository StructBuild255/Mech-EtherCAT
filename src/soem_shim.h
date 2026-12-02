#ifndef MECH_SOEM_SHIM_H
#define MECH_SOEM_SHIM_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MECH_ECAT_MAX_SLAVES 8

/* EtherCAT Application Layer (AL) states */
#define MECH_EC_STATE_NONE        0x00
#define MECH_EC_STATE_INIT        0x01
#define MECH_EC_STATE_PRE_OP      0x02
#define MECH_EC_STATE_BOOT        0x03
#define MECH_EC_STATE_SAFE_OP     0x04
#define MECH_EC_STATE_OPERATIONAL 0x08
#define MECH_EC_STATE_ACK         0x10
#define MECH_EC_STATE_ERROR       0x10

/* Master open / recovery error codes */
#define MECH_ECAT_ERR_GENERAL           (-1)
#define MECH_ECAT_ERR_OP_TRANSITION     (-2)
#define MECH_ECAT_ERR_TOPOLOGY_MISMATCH (-3)

typedef struct {
    uint16_t slave_index;     /* 1-based SOEM slave address */
    uint32_t vendor_id;
    uint32_t product_code;
    uint32_t revision;
    uint16_t al_state;
    uint16_t al_status_code;
    uint16_t obytes;
    uint16_t ibytes;
    uint32_t steps_per_rev;   /* CoE 0x2001:00 active steps/rev */
    uint32_t boot_gen;        /* Monotonic per-slave power-up / re-init generation */
    int8_t   homing_method;   /* CoE 0x6098:00 active homing method (35 = zero here) */
    uint8_t  _pad_hm;
    uint16_t motor_current_ma;/* CoE 0x2000:00 peak phase current mA (if readable) */
    char     name[64];
} MechEcatSlaveInfo;

#if defined(__GNUC__) || defined(__clang__)
#define MECH_PACKED __attribute__((packed))
#else
#define MECH_PACKED
#endif

/* 27-byte 1-byte-packed CiA 402 RxPDO (0x1600): exact wire byte offsets 0,2,3,7,11,15,19,23 */
typedef struct MECH_PACKED {
    uint16_t controlword;     /* 0..2   0x6040:00 Controlword (UINT16) */
    int8_t   mode_op;         /* 2..3   0x6060:00 Modes of Operation (INT8) */
    int32_t  target_pos;      /* 3..7   0x607A:00 Target Position (INT32) */
    int32_t  target_vel;      /* 7..11  0x60FF:00 Target Velocity (INT32) */
    uint32_t profile_vel;     /* 11..15 0x6081:00 Profile Velocity (UINT32) */
    uint32_t profile_acc;     /* 15..19 0x6083:00 Profile Acceleration (UINT32) */
    uint32_t profile_dec;     /* 19..23 0x6084:00 Profile Deceleration (UINT32) */
    uint32_t digital_out;     /* 23..27 0x60FE:01 Physical Outputs (UINT32) */
} MechCia402OutPdo;

/* 17-byte 1-byte-packed CiA 402 TxPDO (0x1A00):
 * All 16-bit & 32-bit objects sit on natural 2/4-byte boundaries (0,2,4,8,12),
 * with 8-bit 0x6061 (Modes of Operation Display) packed at byte offset 16. */
typedef struct MECH_PACKED {
    uint16_t statusword;      /* 0..2   0x6041:00 Statusword (UINT16) */
    uint16_t error_code;      /* 2..4   0x603F:00 Error Code (UINT16) */
    int32_t  actual_pos;      /* 4..8   0x6064:00 Actual Position (INT32) */
    int32_t  actual_vel;      /* 8..12  0x606C:00 Actual Velocity (INT32) */
    uint32_t digital_in;      /* 12..16 0x60FD:00 Digital Inputs (UINT32) */
    int8_t   mode_disp;       /* 16..17 0x6061:00 Modes of Operation Display (INT8) */
} MechCia402InPdo;

/* Broadcast discovery scan on a single wired NIC (safe Pre-Op probe + ec_close) */
int mech_ecat_scan_iface(
    const char* ifname,
    MechEcatSlaveInfo* out_slaves,
    int max_slaves
);

int mech_ecat_scan_iface_ex(
    const char* ifname,
    MechEcatSlaveInfo* out_slaves,
    int max_slaves,
    int* out_has_carrier,
    char* err_buf,
    int err_cap
);

/* Non-RT CoE SDO & SyncManager PDO diagnostic dump on a single wired NIC (Pre-Op probe + ec_close) */
int mech_ecat_diag_iface(const char* ifname, int json_out);

/* Best-effort OS NIC power-management, IPv4/slave guard & carrier helpers (non-RT only) */
void mech_ecat_set_persistent_socket(int enable);
void mech_ecat_apply_nic_power_tuning(const char* ifname);
int  mech_ecat_check_nic_carrier(const char* ifname);
int  mech_ecat_probe_nic_carrier(const char* ifname, int bring_up_if_dark);
int  mech_ecat_iface_has_ipv4(const char* ifname);
int  mech_ecat_iface_is_slave(const char* ifname);

/* Topology pinning, bus disarm counter & monotonic slave reboot generation accessors */
void     mech_ecat_reset_pinned_topology(void);
int      mech_ecat_is_topology_pinned(void);
uint32_t mech_ecat_get_bus_boot_gen(void);
uint32_t mech_ecat_get_bus_disarm_gen(void);
void     mech_ecat_bump_bus_disarm_gen(void);
uint32_t mech_ecat_get_slave_boot_gen(int axis_idx);
void     mech_ecat_read_cached_inputs(MechCia402InPdo* axis_in, int axis_count);

/* Full bus initialization: Init -> Pre-Op -> Topology Check -> SDO/PDO -> Safe-Op -> Operational */
int mech_ecat_master_open(
    const char* ifname,
    uint16_t motor_current_ma,
    uint32_t steps_per_rev,
    MechEcatSlaveInfo* out_slaves,
    int max_slaves,
    int* out_expected_wkc,
    char* err_buf,
    int err_cap
);

/* Tier-1 non-RT SOEM slave state watchdog (ecatcheck: SAFE_OP+ERR ACK, ec_reconfig_slave, ec_recover_slave).
 * Returns 1 when all pinned slaves are OPERATIONAL with valid WKC, 0 while recovering, -3 on topology mismatch. */
int mech_ecat_tier1_check(
    MechCia402InPdo* axis_in,
    int axis_count,
    uint32_t* out_reboot_mask,
    char* event_buf,
    int event_cap
);

/* Real-time (@nogc nothrow) cyclic PDO frame exchange; returns actual WKC (<0 on error) */
int mech_ecat_cycle_exchange(
    const MechCia402OutPdo* axis_out,
    MechCia402InPdo* axis_in,
    int axis_count
);

/* Gracefully disarm slaves to Safe-Op/Init and close raw socket */
void mech_ecat_master_close(void);

/* Deterministic in-memory Mock Rtelligent ECR60 CiA 402 slave controls for --selftest */
void     mech_ecat_mock_enable(int enable);
uint16_t mech_ecat_mock_get_sdo_current_ma(void);
uint32_t mech_ecat_mock_get_sdo_steps_per_rev(void);
uint32_t mech_ecat_mock_get_sdo_dout_mask(void);
int8_t   mech_ecat_mock_get_sdo_homing_method(void);
uint16_t mech_ecat_mock_get_sm2_sync_mode(void);
uint16_t mech_ecat_mock_get_sm3_sync_mode(void);
uint16_t mech_ecat_mock_get_al_state(void);
int      mech_ecat_mock_get_run_led(void);
int      mech_ecat_mock_get_err_led(void);
uint32_t mech_ecat_mock_get_raw_dout(void);
void     mech_ecat_mock_set_din_in1_to_6(uint8_t mask6);
void     mech_ecat_mock_inject_fault(uint16_t err_code);
void     mech_ecat_mock_inject_fault_reaction(uint16_t err_code, int ramp_cycles);
int      mech_ecat_mock_get_fault_reaction_aborted(void);
void     mech_ecat_mock_set_fault_reset_min_cycles(int min_cycles);
void     mech_ecat_mock_suppress_pp_ack(int suppress);
void     mech_ecat_mock_inject_homing_error(int inject);
void     mech_ecat_mock_set_hm_target_reached_delay(int delay_cycles);
void     mech_ecat_mock_set_slot1_coupler(int is_coupler);
void     mech_ecat_mock_set_slave_al_state(int slave_idx, uint16_t al_state);
void     mech_ecat_mock_force_wkc_drop(int drop);
void     mech_ecat_mock_set_carrier(int has_carrier);
void     mech_ecat_mock_set_present_slaves(int count);
void     mech_ecat_mock_set_slave_identity(uint32_t vendor_id, uint32_t product_code);
void     mech_ecat_mock_set_actual_pos(int32_t pos_pulses);
void     mech_ecat_mock_force_al_state(uint16_t al_state, uint16_t al_status_code, int wipe_pos_on_reset);
void     mech_ecat_mock_set_csp_locked(int locked);
void     mech_ecat_mock_seed_generations(uint32_t boot_gen, uint32_t disarm_gen, uint32_t slave1_boot_gen);

#ifdef __cplusplus
}
#endif

#endif /* MECH_SOEM_SHIM_H */
