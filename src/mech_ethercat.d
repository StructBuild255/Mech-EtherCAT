module mech_ethercat;

import core.atomic : atomicLoad, atomicStore, atomicOp, atomicFence, cas, MemoryOrder;
import core.stdc.math : fabs, llround, sqrt;
import core.stdc.stdint : int8_t, uint8_t, int16_t, uint16_t, int32_t, uint32_t;
import core.stdc.stdio : printf, fprintf, stderr, stdout, fflush, snprintf;
import core.stdc.string : memset, memcpy, strlen;
import core.sys.posix.fcntl : open, O_CREAT, O_RDWR, O_RDONLY, O_WRONLY, O_EXCL;
import core.sys.posix.grp : getgrnam;
import core.sys.posix.pthread : pthread_self, pthread_setschedparam;
import core.sys.posix.sched : sched_param, SCHED_FIFO;
import core.sys.posix.signal : signal, SIGINT, SIGTERM, SIGPIPE, SIG_IGN;
import core.sys.posix.sys.mman : mmap, munmap, mlockall, MCL_CURRENT, MCL_FUTURE, PROT_READ, PROT_WRITE, MAP_SHARED, MAP_FAILED;
import core.sys.posix.sys.stat : stat_t, stat, lstat, fstat, fchmod;
import core.sys.posix.time : clock_gettime, timespec, CLOCK_MONOTONIC;
import core.sys.posix.unistd : close, ftruncate, unlink, getpid, fchown, geteuid, usleep, posixWrite = write;
import core.thread : Thread;
import core.thread.osthread : createLowLevelThread, joinLowLevelThread;
import core.thread.threadbase : findLowLevelThread;
import core.thread.types : ThreadID;
import core.time : dur;

import std.algorithm : canFind, sort;
import std.conv : to, octal;
import std.file : exists, readText, write, dirEntries, SpanMode, mkdirRecurse, rmdirRecurse, rename, symlink, thisExePath;
import std.format : format;
import std.json;
import std.path : baseName, buildPath, dirName;
import std.process : environment, execute;
import std.socket : TcpSocket, InternetAddress;
import std.string : strip, split, toLower, toUpper, startsWith, indexOf, fromStringz, toStringz;

import mech.abi;

// Enforce strict Mech-ABI v3 binary layout match at compile time
static assert(SHM_GVL_VERSION == 3, "Mech-ABI SHM_GVL_VERSION must be 3");
static assert(MECH_MAX_GLOBALS == 4096, "Mech-ABI MECH_MAX_GLOBALS must be 4096");
static assert(ShmHeader.sizeof == 1024, "Mech-ABI ShmHeader must be 1024 bytes");
static assert(ShmVarSlot.sizeof == 360, "Mech-ABI ShmVarSlot must be 360 bytes");
static assert(ShmTaskSlot.sizeof == 160, "Mech-ABI ShmTaskSlot must be 160 bytes");
static assert(MechShmLayout.sizeof == 1_637_632, "Mech-ABI MechShmLayout must be 1637632 bytes");

enum string MECH_ETHERCAT_VERSION    = "0.2.2";
enum string DEFAULT_ECAT_CONF_PATH   = "/etc/mech/ethercat.conf";
enum string DEFAULT_HW_MANIFEST      = "/run/mech/hardware.d/ethercat.json";
enum string DEFAULT_DISCOVERY_JSON   = "/run/mech/ethercat_discovery.json";
enum string DEFAULT_DAEMON_LOCK_PATH = "/run/mech/ethercat.lock";
enum int    MECH_ECAT_MAX_SLAVES     = 8;
enum int    LINUX_O_CLOEXEC          = 0x80000;
enum int    LINUX_O_NOFOLLOW         = 0x20000;
enum uint   LINUX_S_IFMT             = 0xF000u;
enum uint   LINUX_S_IFLNK            = 0xA000u;
enum int    TIMER_ABSTIME            = 1;
enum int    LOCK_EX                  = 2;
enum int    LOCK_NB                  = 4;
enum int    LOCK_UN                  = 8;

enum uint16_t CIA402_SW_FAULT_REACTION_ACTIVE = 0x000Fu;
enum uint16_t CIA402_SW_FAULT_LATCHED         = 0x0008u;
enum uint16_t CIA402_SW_BIT_HOMING_ERROR      = (1u << 13); // 0x2000
enum uint16_t MECH_ECAT_ERR_PP_HANDSHAKE      = 0xFF11u;
enum uint16_t MECH_ECAT_ERR_HM_HANDSHAKE      = 0xFF12u;

enum int MECH_ECAT_ERR_GENERAL           = -1;
enum int MECH_ECAT_ERR_OP_TRANSITION     = -2;
enum int MECH_ECAT_ERR_TOPOLOGY_MISMATCH = -3;

extern (C) nothrow @nogc {
    int clock_nanosleep(int clock_id, int flags, const(timespec)* request, timespec* remain);
    int flock(int fd, int operation);

    enum uint16_t MECH_EC_STATE_NONE        = 0x00;
    enum uint16_t MECH_EC_STATE_INIT        = 0x01;
    enum uint16_t MECH_EC_STATE_PRE_OP      = 0x02;
    enum uint16_t MECH_EC_STATE_BOOT        = 0x03;
    enum uint16_t MECH_EC_STATE_SAFE_OP     = 0x04;
    enum uint16_t MECH_EC_STATE_OPERATIONAL = 0x08;
    enum uint16_t MECH_EC_STATE_ACK         = 0x10;
    enum uint16_t MECH_EC_STATE_ERROR       = 0x10;

    struct MechEcatSlaveInfo {
        uint16_t  slave_index;
        uint32_t  vendor_id;
        uint32_t  product_code;
        uint32_t  revision;
        uint16_t  al_state;
        uint16_t  al_status_code;
        uint16_t  obytes;
        uint16_t  ibytes;
        uint32_t  steps_per_rev;
        uint32_t  boot_gen;
        int8_t    homing_method;
        uint8_t   _pad_hm;
        uint16_t  motor_current_ma;
        char[64]  name;
    }

    align(1) struct MechCia402OutPdo {
    align(1):
        uint16_t controlword; /* 0..2   0x6040:00 */
        int8_t   mode_op;     /* 2..3   0x6060:00 */
        int32_t  target_pos;  /* 3..7   0x607A:00 */
        int32_t  target_vel;  /* 7..11  0x60FF:00 */
        uint32_t profile_vel; /* 11..15 0x6081:00 */
        uint32_t profile_acc; /* 15..19 0x6083:00 */
        uint32_t profile_dec; /* 19..23 0x6084:00 */
        uint32_t digital_out; /* 23..27 0x60FE:01 */
    }

    align(1) struct MechCia402InPdo {
    align(1):
        uint16_t statusword;  /* 0..2   0x6041:00 */
        uint16_t error_code;  /* 2..4   0x603F:00 */
        int32_t  actual_pos;  /* 4..8   0x6064:00 */
        int32_t  actual_vel;  /* 8..12  0x606C:00 */
        uint32_t digital_in;  /* 12..16 0x60FD:00 */
        int8_t   mode_disp;   /* 16..17 0x6061:00 */
    }

    int  mech_ecat_scan_iface(const(char)* ifname, MechEcatSlaveInfo* out_slaves, int max_slaves);
    int  mech_ecat_scan_iface_ex(const(char)* ifname, MechEcatSlaveInfo* out_slaves, int max_slaves,
                                 int* out_has_carrier, char* err_buf, int err_cap);
    int  mech_ecat_diag_iface(const(char)* ifname, int json_out);
    void mech_ecat_set_persistent_socket(int enable);
    void mech_ecat_apply_nic_power_tuning(const(char)* ifname);
    int  mech_ecat_check_nic_carrier(const(char)* ifname);
    int  mech_ecat_probe_nic_carrier(const(char)* ifname, int bring_up_if_dark);
    int  mech_ecat_iface_has_ipv4(const(char)* ifname);
    int  mech_ecat_iface_is_slave(const(char)* ifname);

    void     mech_ecat_reset_pinned_topology();
    int      mech_ecat_is_topology_pinned();
    uint32_t mech_ecat_get_bus_boot_gen();
    uint32_t mech_ecat_get_bus_disarm_gen();
    void     mech_ecat_bump_bus_disarm_gen();
    uint32_t mech_ecat_get_slave_boot_gen(int axis_idx);
    void     mech_ecat_read_cached_inputs(MechCia402InPdo* axis_in, int axis_count);

    int  mech_ecat_master_open(const(char)* ifname, uint16_t motor_current_ma, uint32_t steps_per_rev,
                               MechEcatSlaveInfo* out_slaves, int max_slaves, int* out_expected_wkc,
                               char* err_buf, int err_cap);
    int  mech_ecat_tier1_check(MechCia402InPdo* axis_in, int axis_count, uint32_t* out_reboot_mask,
                               char* event_buf, int event_cap);
    int  mech_ecat_cycle_exchange(const(MechCia402OutPdo)* axis_out, MechCia402InPdo* axis_in, int axis_count);
    void mech_ecat_master_close();

    void     mech_ecat_mock_enable(int enable);
    uint16_t mech_ecat_mock_get_sdo_current_ma();
    uint32_t mech_ecat_mock_get_sdo_steps_per_rev();
    uint32_t mech_ecat_mock_get_sdo_dout_mask();
    int8_t   mech_ecat_mock_get_sdo_homing_method();
    uint16_t mech_ecat_mock_get_sm2_sync_mode();
    uint16_t mech_ecat_mock_get_sm3_sync_mode();
    uint16_t mech_ecat_mock_get_al_state();
    int      mech_ecat_mock_get_run_led();
    int      mech_ecat_mock_get_err_led();
    uint32_t mech_ecat_mock_get_raw_dout();
    void     mech_ecat_mock_set_din_in1_to_6(uint8_t mask6);
    void     mech_ecat_mock_inject_fault(uint16_t err_code);
    void     mech_ecat_mock_inject_fault_reaction(uint16_t err_code, int ramp_cycles);
    int      mech_ecat_mock_get_fault_reaction_aborted();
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
}

static assert(MechCia402OutPdo.sizeof == 27, "MechCia402OutPdo must be 27 packed bytes");
static assert(MechCia402OutPdo.controlword.offsetof == 0);
static assert(MechCia402OutPdo.mode_op.offsetof     == 2);
static assert(MechCia402OutPdo.target_pos.offsetof  == 3);
static assert(MechCia402OutPdo.target_vel.offsetof  == 7);
static assert(MechCia402OutPdo.profile_vel.offsetof == 11);
static assert(MechCia402OutPdo.profile_acc.offsetof == 15);
static assert(MechCia402OutPdo.profile_dec.offsetof == 19);
static assert(MechCia402OutPdo.digital_out.offsetof == 23);

static assert(MechCia402InPdo.sizeof == 17, "MechCia402InPdo must be 17 packed bytes");
static assert(MechCia402InPdo.statusword.offsetof == 0);
static assert(MechCia402InPdo.error_code.offsetof == 2);
static assert(MechCia402InPdo.actual_pos.offsetof == 4);
static assert(MechCia402InPdo.actual_vel.offsetof == 8);
static assert(MechCia402InPdo.digital_in.offsetof == 12);
static assert(MechCia402InPdo.mode_disp.offsetof  == 16);

__gshared shared(bool)  g_stop_requested = false;
__gshared shared(ulong) g_wkc_glitches   = 0UL;

extern (C) void onEcatSignal(int) nothrow @nogc {
    atomicStore!(MemoryOrder.rel)(g_stop_requested, true);
}

ulong monoNs() nothrow @nogc {
    timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return cast(ulong)ts.tv_sec * 1_000_000_000UL + cast(ulong)ts.tv_nsec;
    }
    return 0;
}

struct EcatConfig {
    string   iface           = "auto";
    string   busId           = "ECAT";
    uint     cycleUs         = 1000;
    uint16_t motorCurrentMa  = 1500;
    uint32_t stepsPerRev     = 0;
    string   shmPath         = "/dev/shm/mech_gvl";
    uint     shmLeaseMs      = 250;
    uint     homingTimeoutMs = 30_000;
    string   hwManifestPath  = DEFAULT_HW_MANIFEST;
    string   discoveryPath   = DEFAULT_DISCOVERY_JSON;
    string   studioUrl       = "http://127.0.0.1:12000";
}

__gshared char[16] g_active_bus_id = ['E','C','A','T',0,0,0,0,0,0,0,0,0,0,0,0];
__gshared size_t   g_active_bus_len = 4;

void setActiveEcatBusId(const(char)[] rawBus) nothrow @nogc {
    g_active_bus_len = normalizeMotionBusId(g_active_bus_id, rawBus);
}

const(char)[] activeEcatBusSlice() nothrow @nogc {
    return g_active_bus_id[0 .. g_active_bus_len];
}

bool parseEcatConfigFile(string confPath, ref EcatConfig cfg) {
    if (confPath.length == 0 || !exists(confPath)) return false;
    string raw = readText(confPath);
    foreach (line; raw.split("\n")) {
        string s = line.strip();
        if (s.length == 0 || s[0] == '#' || s[0] == ';') continue;
        auto eq = s.indexOf("=");
        if (eq <= 0) continue;
        string k = s[0 .. eq].strip().toUpper();
        string v = s[eq + 1 .. $].strip();
        if (v.length >= 2 && ((v[0] == '"' && v[$ - 1] == '"') || (v[0] == '\'' && v[$ - 1] == '\''))) {
            v = v[1 .. $ - 1].strip();
        }
        if (v.length == 0) continue;
        switch (k) {
            case "MECH_ECAT_IFACE", "IFACE":
                cfg.iface = v;
                break;
            case "MECH_ECAT_BUS_ID", "BUS_ID":
                cfg.busId = v;
                break;
            case "MECH_ECAT_CYCLE_US", "CYCLE_US":
                try { uint c = v.to!uint; if (c >= 100 && c <= 100_000) cfg.cycleUs = c; } catch (Exception) {}
                break;
            case "MECH_ECAT_MOTOR_CURRENT_MA", "MOTOR_CURRENT_MA":
                try { cfg.motorCurrentMa = v.to!uint16_t; } catch (Exception) {}
                break;
            case "MECH_ECAT_STEPS_PER_REV", "STEPS_PER_REV":
                try { cfg.stepsPerRev = v.to!uint32_t; } catch (Exception) {}
                break;
            case "MECH_SHM_PATH", "SHM_PATH":
                cfg.shmPath = v;
                break;
            case "MECH_ECAT_STUDIO_TIMEOUT_MS", "STUDIO_TIMEOUT_MS", "MECH_ECAT_SHM_LEASE_MS", "SHM_LEASE_MS":
                try { uint lm = v.to!uint; if (lm >= 20 && lm <= 60_000) cfg.shmLeaseMs = lm; } catch (Exception) {}
                break;
            case "MECH_ECAT_HOMING_TIMEOUT_MS", "HOMING_TIMEOUT_MS":
                try { uint hm = v.to!uint; if (hm >= 50 && hm <= 600_000) cfg.homingTimeoutMs = hm; } catch (Exception) {}
                break;
            case "MECH_ECAT_HW_MANIFEST", "HW_MANIFEST":
                cfg.hwManifestPath = v;
                break;
            case "MECH_ECAT_DISCOVERY_JSON", "DISCOVERY_JSON":
                cfg.discoveryPath = v;
                break;
            case "MECH_STUDIO_URL", "STUDIO_URL":
                cfg.studioUrl = v;
                break;
            default:
                break;
        }
    }
    return true;
}

void applyEnvOverrides(ref EcatConfig cfg) {
    try {
        string v;
        v = environment.get("MECH_ECAT_IFACE", "").strip(); if (v.length) cfg.iface = v;
        v = environment.get("MECH_ECAT_BUS_ID", "").strip(); if (v.length) cfg.busId = v;
        v = environment.get("MECH_ECAT_CYCLE_US", "").strip(); if (v.length) cfg.cycleUs = v.to!uint;
        v = environment.get("MECH_ECAT_MOTOR_CURRENT_MA", "").strip(); if (v.length) cfg.motorCurrentMa = v.to!uint16_t;
        v = environment.get("MECH_ECAT_STEPS_PER_REV", "").strip(); if (v.length) cfg.stepsPerRev = v.to!uint32_t;
        v = environment.get("MECH_SHM_PATH", "").strip(); if (v.length) cfg.shmPath = v;
        v = environment.get("MECH_ECAT_SHM_LEASE_MS", "").strip(); if (v.length) { uint lm = v.to!uint; if (lm >= 20 && lm <= 60_000) cfg.shmLeaseMs = lm; }
        v = environment.get("MECH_ECAT_STUDIO_TIMEOUT_MS", "").strip(); if (v.length) { uint lm = v.to!uint; if (lm >= 20 && lm <= 60_000) cfg.shmLeaseMs = lm; }
        v = environment.get("MECH_ECAT_HOMING_TIMEOUT_MS", "").strip(); if (v.length) { uint hm = v.to!uint; if (hm >= 50 && hm <= 600_000) cfg.homingTimeoutMs = hm; }
        v = environment.get("MECH_ECAT_HW_MANIFEST", "").strip(); if (v.length) cfg.hwManifestPath = v;
        v = environment.get("MECH_ECAT_DISCOVERY_JSON", "").strip(); if (v.length) cfg.discoveryPath = v;
    } catch (Exception) {}
}

// ============================================================================
// Safe Wired Ethernet NIC Discovery & CoE Drive Recipe Catalog
// ============================================================================
struct SkippedNicEntry {
    string iface;
    string reason;
}

struct DriveCatalogEntry {
    uint32_t vendorId;
    uint32_t productCode;      /* 0xFFFFFFFF = vendor wildcard */
    string   model;
    string   vendorName;
    string   driveClass;       /* "open_loop_stepper", "closed_loop_stepper", "cia402_servo" */
    uint32_t defaultStepsRev;
    uint16_t minCurrentMa;
    uint16_t maxCurrentMa;
    uint16_t defaultCurrentMa;
    uint16_t currentSdoIdx;    /* 0x2000 on Rtelligent ECR60, 0 if N/A */
    uint16_t stepsRevSdoIdx;   /* 0x2001 on Rtelligent ECR60, 0 if N/A */
    ubyte    diCount;          /* 6 on ECR60 (DI1..DI6) */
    ubyte    doCount;          /* 2 on ECR60 (OUT1..OUT2) */
    bool     matched;
}

static immutable DriveCatalogEntry[2] g_drive_catalog = [
    DriveCatalogEntry(
        0x00000A88u, 0x0A880001u,
        "ECR60", "Rtelligent", "open_loop_stepper",
        10000u, 500u, 6000u, 1500u, 0x2000u, 0x2001u, 6, 2, true
    ),
    DriveCatalogEntry(
        0x00000A88u, 0xFFFFFFFFu,
        "ECR-Series Stepper", "Rtelligent", "open_loop_stepper",
        10000u, 500u, 6000u, 1500u, 0x2000u, 0x2001u, 6, 2, true
    ),
];

DriveCatalogEntry lookupDriveCatalog(uint32_t vendorId, uint32_t productCode, string fallbackName = "") nothrow @safe pure {
    foreach (ref entry; g_drive_catalog) {
        if (entry.vendorId == vendorId && entry.productCode == productCode) {
            return entry;
        }
    }
    foreach (ref entry; g_drive_catalog) {
        if (entry.vendorId == vendorId && entry.productCode == 0xFFFFFFFFu) {
            return entry;
        }
    }
    return DriveCatalogEntry(
        vendorId, productCode,
        fallbackName.length ? fallbackName : "Generic CiA 402 Drive",
        "CiA 402",
        "cia402_servo",
        10000u, 0u, 0u, 0u, 0u, 0u, 4, 2, false
    );
}

string[] detectProtectedGatewayIfaces(
    string procRoutePath     = "/proc/net/route",
    string sshConnOverride   = "",
    string procIpv6RoutePath = "/proc/net/ipv6_route",
    string procInet6Path     = "/proc/net/if_inet6"
) nothrow {
    string[] prot;
    /* 1. IPv4 default route (00000000) */
    try {
        if (procRoutePath.length > 0 && exists(procRoutePath)) {
            foreach (ln; readText(procRoutePath).split("\n")) {
                auto cols = ln.strip().split();
                if (cols.length >= 2 && cols[0].length > 0 && cols[1] == "00000000") {
                    if (!prot.canFind(cols[0])) prot ~= cols[0];
                }
            }
        }
    } catch (Throwable) {}

    /* 2. IPv6 default route (00000000000000000000000000000000 00) */
    try {
        if (procIpv6RoutePath.length > 0 && exists(procIpv6RoutePath)) {
            foreach (ln; readText(procIpv6RoutePath).split("\n")) {
                auto cols = ln.strip().split();
                if (cols.length >= 10 && cols[0] == "00000000000000000000000000000000" && cols[1] == "00") {
                    string dev = cols[9];
                    if (dev.length > 0 && dev != "lo" && !prot.canFind(dev)) prot ~= dev;
                }
            }
        }
    } catch (Throwable) {}

    /* 3. Non-link-local IPv6 subnet addresses (reject ANY scope != 0x20 link-local) */
    try {
        if (procInet6Path.length > 0 && exists(procInet6Path)) {
            foreach (ln; readText(procInet6Path).split("\n")) {
                auto cols = ln.strip().split();
                if (cols.length >= 6) {
                    string scopeHex = cols[3].toLower();
                    string dev      = cols[5];
                    if (dev.length > 0 && dev != "lo" && scopeHex != "20") {
                        if (!prot.canFind(dev)) prot ~= dev;
                    }
                }
            }
        }
    } catch (Throwable) {}

    /* 4. Active SSH session interface (both IPv4 and IPv6) */
    try {
        string sshConn = sshConnOverride.length ? sshConnOverride : environment.get("SSH_CONNECTION", "");
        auto sp = sshConn.strip().split();
        if (sp.length >= 3 && sp[2].length > 0) {
            string localIp = sp[2];
            auto pct = localIp.indexOf("%");
            if (pct > 0) localIp = localIp[0 .. cast(size_t)pct];
            if (localIp.startsWith("::ffff:")) localIp = localIp[7 .. $];
            localIp = localIp.toLower();

            string ipBin = "ip";
            foreach (cand; ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"]) {
                if (exists(cand)) { ipBin = cand; break; }
            }
            auto r = execute([ipBin, "-o", "addr", "show"]);
            if (r.status == 0) {
                foreach (ln; r.output.split("\n")) {
                    auto cols = ln.strip().split();
                    if (cols.length >= 4 && cols[1].length > 0 && cols[3].length > 0) {
                        auto slash = cols[3].indexOf("/");
                        string ipPart = (slash > 0 && cast(size_t)slash <= cols[3].length) ? cols[3][0 .. cast(size_t)slash] : cols[3];
                        auto z = ipPart.indexOf("%");
                        if (z > 0) ipPart = ipPart[0 .. cast(size_t)z];
                        if (ipPart.toLower() == localIp && !prot.canFind(cols[1])) {
                            prot ~= cols[1];
                        }
                    }
                }
            }
        }
    } catch (Throwable) {}

    return prot;
}

bool shouldSkipEcatCandidateIface(
    string ifname,
    const string[] protectedIfaces,
    string sysNetRoot,
    out string skipReason,
    bool checkLiveIpv4 = false,
    const string[] mockIpv4Ifaces = null,
    string procVlanPath = "/proc/net/vlan/config"
) nothrow {
    skipReason = "";
    try {
        if (ifname.length == 0 || ifname == "lo") {
            skipReason = "loopback";
            return true;
        }
        if (ifname.indexOf(".") >= 0) {
            skipReason = "vlan subinterface";
            return true;
        }
        foreach (pfx; ["wlan", "wlp", "wlo", "wlx", "wifi", "wwan", "wwp"]) {
            if (ifname.startsWith(pfx)) {
                skipReason = "wireless";
                return true;
            }
        }
        foreach (vpfx; ["docker", "br", "veth", "virbr", "wg", "mech", "tun", "tap", "sit", "ip6tnl", "tailscale", "zt", "bond", "dummy", "can"]) {
            if (ifname.startsWith(vpfx)) {
                skipReason = "virtual/overlay";
                return true;
            }
        }
        bool allowUsb = false;
        try {
            string uEnv = environment.get("MECH_ALLOW_USB_ECAT", "").strip();
            allowUsb = (uEnv == "1" || uEnv.toLower() == "true");
        } catch (Exception) {}
        if (!allowUsb && ifname.startsWith("enx")) {
            skipReason = "usb ethernet adapter";
            return true;
        }
        if (sysNetRoot.length > 0) {
            string ifDir = buildPath(sysNetRoot, ifname);
            if (exists(ifDir)) {
                if (exists(buildPath(ifDir, "wireless")) || exists(buildPath(ifDir, "phy80211"))) {
                    skipReason = "wireless";
                    return true;
                }
                if (exists(buildPath(ifDir, "bridge")) || exists(buildPath(ifDir, "tun_flags"))) {
                    skipReason = "bridge/tun virtual";
                    return true;
                }
                if (exists(buildPath(ifDir, "master")) || exists(buildPath(ifDir, "brport"))) {
                    skipReason = "bridge/bond slave member";
                    return true;
                }
                foreach (de; dirEntries(ifDir, SpanMode.shallow)) {
                    string entryName = baseName(de.name);
                    if (entryName.startsWith("upper_")) {
                        skipReason = "upper bridge/vlan/macvlan attached (" ~ entryName ~ ")";
                        return true;
                    }
                }
                string typeFile = buildPath(ifDir, "type");
                if (exists(typeFile)) {
                    string arpType = readText(typeFile).strip();
                    if (arpType != "1") {
                        skipReason = "non-ethernet type=" ~ arpType;
                        return true;
                    }
                }
                string devEntry = buildPath(ifDir, "device");
                if (!exists(devEntry)) {
                    skipReason = "virtual (no hardware device symlink)";
                    return true;
                }
                if (!allowUsb) {
                    import std.file : isSymlink, readLink;
                    if (exists(buildPath(devEntry, "bInterfaceClass"))) {
                        skipReason = "usb ethernet adapter";
                        return true;
                    }
                    if (isSymlink(devEntry)) {
                        string lnk = readLink(devEntry).toLower();
                        if (lnk.indexOf("/usb") >= 0 || lnk.startsWith("usb")) {
                            skipReason = "usb ethernet adapter";
                            return true;
                        }
                    }
                }
            }
        }
        if (procVlanPath.length > 0 && exists(procVlanPath)) {
            foreach (ln; readText(procVlanPath).split("\n")) {
                auto pipeCols = ln.split("|");
                if (pipeCols.length >= 3 && pipeCols[2].strip() == ifname) {
                    skipReason = "vlan parent trunk interface";
                    return true;
                }
            }
        }
        if (protectedIfaces.canFind(ifname)) {
            skipReason = "default-route/SSH/IPv6-subnet protected";
            return true;
        }
        if (checkLiveIpv4 && mech_ecat_iface_is_slave(ifname.toStringz()) != 0) {
            skipReason = "IFF_SLAVE bonded/bridged member";
            return true;
        }
        if (mockIpv4Ifaces !is null && mockIpv4Ifaces.canFind(ifname)) {
            skipReason = "active IPv4 subnet address assigned";
            return true;
        }
        if (checkLiveIpv4 && mech_ecat_iface_has_ipv4(ifname.toStringz()) != 0) {
            skipReason = "active IPv4 subnet address assigned";
            return true;
        }
    } catch (Throwable) {
        skipReason = "unreadable sysfs entry";
        return true;
    }
    return false;
}

string[] enumerateSafeWiredCandidateIfaces(
    string sysNetRoot        = "/sys/class/net",
    string procRoutePath     = "/proc/net/route",
    string procInet6Path     = "/proc/net/if_inet6",
    string procIpv6RoutePath = "/proc/net/ipv6_route",
    string sshConnOverride   = "",
    bool   checkLiveIpv4     = true,
    const string[] mockIpv4Ifaces = null,
    out SkippedNicEntry[] skippedOut,
    string procVlanPath      = "/proc/net/vlan/config"
) nothrow {
    skippedOut = [];
    string[] candidates;
    string[] prot = detectProtectedGatewayIfaces(procRoutePath, sshConnOverride, procIpv6RoutePath, procInet6Path);
    try {
        if (sysNetRoot.length == 0 || !exists(sysNetRoot)) return candidates;
        string[] allIfs;
        foreach (de; dirEntries(sysNetRoot, SpanMode.shallow)) {
            string bn = baseName(de.name);
            if (bn.length > 0) allIfs ~= bn;
        }
        allIfs.sort();
        foreach (ifn; allIfs) {
            string reason;
            if (shouldSkipEcatCandidateIface(ifn, prot, sysNetRoot, reason, checkLiveIpv4, mockIpv4Ifaces, procVlanPath)) {
                skippedOut ~= SkippedNicEntry(ifn, reason);
            } else {
                candidates ~= ifn;
            }
        }
    } catch (Throwable) {}
    return candidates;
}

void runTuneEthercatNicHelper(string confPath, string claimedIface) nothrow {
    if (claimedIface.length == 0 || claimedIface == "none" || claimedIface == "auto") return;
    mech_ecat_apply_nic_power_tuning(claimedIface.toStringz());
    try {
        enum string helperPath = "/usr/lib/mech/mech-ethercat/libexec/tune-ethercat-nic";
        if (exists(helperPath)) {
            execute([helperPath, confPath.length ? confPath : DEFAULT_ECAT_CONF_PATH, claimedIface]);
        }
    } catch (Throwable) {}
}

string alStateToStr(uint16_t st) nothrow @nogc pure {
    uint16_t base = st & 0x0Fu;
    switch (base) {
        case MECH_EC_STATE_INIT:        return "INIT";
        case MECH_EC_STATE_PRE_OP:      return "PRE_OP";
        case 0x03:                      return "BOOT";
        case MECH_EC_STATE_SAFE_OP:     return "SAFE_OP";
        case MECH_EC_STATE_OPERATIONAL: return "OPERATIONAL";
        default:                        return "UNKNOWN";
    }
}

string decodeCia402StatuswordState(uint16_t sw) nothrow @nogc pure {
    if ((sw & 0x004Fu) == 0x0000u) return "Not Ready to Switch On";
    if ((sw & 0x004Fu) == 0x0040u) return "Switch On Disabled";
    if ((sw & 0x006Fu) == 0x0021u) return "Ready to Switch On";
    if ((sw & 0x006Fu) == 0x0023u) return "Switched On";
    if ((sw & 0x006Fu) == 0x0027u) return "Operation Enabled";
    if ((sw & 0x006Fu) == 0x0007u) return "Quick Stop Active";
    if ((sw & 0x004Fu) == 0x000Fu) return "Fault Reaction Active";
    if ((sw & 0x004Fu) == 0x0008u) return "Fault";
    return "Unknown/Transition";
}

string decodeCia402ModeStr(long mode) nothrow @nogc pure {
    switch (mode) {
        case 1:  return "1 (PP Profile Position)";
        case 3:  return "3 (PV Profile Velocity)";
        case 6:  return "6 (HM Homing)";
        case 8:  return "8 (CSP Cyclic Sync Pos)";
        default: return "Other";
    }
}

private int acquireDaemonLockFile(string lockPath, string ifaceName) nothrow {
    if (lockPath.length == 0) return -1;
    try {
        string dir = dirName(lockPath);
        if (dir.length > 0 && !exists(dir)) {
            mkdirRecurse(dir);
        }
        int fd = open(lockPath.toStringz(), O_CREAT | O_RDWR | LINUX_O_CLOEXEC | LINUX_O_NOFOLLOW, octal!644);
        if (fd < 0) return -1;
        if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
            close(fd);
            return -1;
        }
        ftruncate(fd, 0);
        string bodyStr = format("pid=%d\niface=%s\n", cast(int)getpid(), ifaceName);
        if (bodyStr.length > 0) {
            posixWrite(fd, bodyStr.ptr, bodyStr.length);
        }
        return fd;
    } catch (Throwable) {
        return -1;
    }
}

private bool checkDaemonLockOwnedIface(string lockPath, out string lockedIface) nothrow {
    lockedIface = "";
    if (lockPath.length == 0) return false;
    try {
        if (!exists(lockPath)) return false;
        int fd = open(lockPath.toStringz(), O_RDONLY | LINUX_O_CLOEXEC | LINUX_O_NOFOLLOW);
        if (fd < 0) return false;
        scope(exit) close(fd);
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
            flock(fd, LOCK_UN);
            return false;
        }
        foreach (ln; readText(lockPath).split("\n")) {
            string s = ln.strip();
            if (s.startsWith("iface=")) {
                string v = s[6 .. $].strip();
                if (v.length > 0 && v != "none" && v.toLower() != "auto") {
                    lockedIface = v;
                }
            }
        }
        return true;
    } catch (Throwable) {
        return false;
    }
}

private bool checkLiveOperationalMaster(string shmPath, string hwManifestPath, out string activeIface, out JSONValue cachedHwJson, string lockPath = DEFAULT_DAEMON_LOCK_PATH) nothrow {
    activeIface = "";
    try {
        string manifestIface = "";
        if (exists(hwManifestPath)) {
            cachedHwJson = parseJSON(readText(hwManifestPath));
            if (cachedHwJson.type == JSONType.object && "interface" in cachedHwJson) {
                string ifn = cachedHwJson["interface"].str;
                if (ifn.length > 0 && ifn != "none") {
                    manifestIface = ifn;
                }
            }
        }

        string lockedIface = "";
        if (checkDaemonLockOwnedIface(lockPath, lockedIface)) {
            activeIface = lockedIface.length ? lockedIface : manifestIface;
            if (activeIface.length > 0) {
                return true;
            }
        }

        if (manifestIface.length == 0 || !exists(shmPath)) return false;

        int fd = open(shmPath.toStringz(), O_RDONLY | LINUX_O_CLOEXEC);
        if (fd < 0) return false;
        scope(exit) close(fd);
        stat_t st;
        if (fstat(fd, &st) != 0 || st.st_size < cast(long)MECH_SHM_TOTAL_BYTES) return false;
        void* ptr = mmap(null, MECH_SHM_TOTAL_BYTES, PROT_READ, MAP_SHARED, fd, 0);
        if (ptr is null || ptr is MAP_FAILED) return false;
        scope(exit) munmap(ptr, MECH_SHM_TOTAL_BYTES);
        auto shm = cast(const(MechShmLayout)*)ptr;
        if (shm.header.magic != MECH_SHM_MAGIC || shm.header.version_ != SHM_GVL_VERSION) return false;

        int busUpIdx = shmFindSlotBySlice(shm, ECAT_TAG_BUS_UP, false);
        int hbIdx    = shmFindSlotBySlice(shm, ECAT_TAG_HEARTBEAT, false);
        if (busUpIdx < 0 || hbIdx < 0) return false;
        bool busUp = shmReadSlotBool(&shm.globals[busUpIdx]) != 0;
        ulong updNs = shm.globals[hbIdx].updated_ns;
        ulong now = monoNs();
        bool fresh = (updNs > 0 && now >= updNs && (now - updNs) <= 2_500_000_000UL);
        if (busUp && fresh) {
            activeIface = manifestIface;
            return true;
        }
    } catch (Throwable) {}
    return false;
}

int runCliBusScan(string explicitIface = "", bool jsonOut = false, string shmPath = "/dev/shm/mech_gvl", string hwManifestPath = DEFAULT_HW_MANIFEST) {
    string[] protectedIfs = detectProtectedGatewayIfaces();
    string[] probeIfs;
    JSONValue[] skippedJson;
    JSONValue[] probedJson;

    string liveActiveIface;
    JSONValue liveHwJson;
    bool hasLiveBus = (explicitIface.length == 0) && checkLiveOperationalMaster(shmPath, hwManifestPath, liveActiveIface, liveHwJson);

    if (!jsonOut) {
        printf("==============================================================================\n");
        printf(" MECH-ETHERCAT v%s — SAFE WIRED ETHERCAT BUS DISCOVERY\n", MECH_ETHERCAT_VERSION.ptr);
        printf("==============================================================================\n");
    }

    if (explicitIface.length > 0 && explicitIface != "none") {
        probeIfs ~= explicitIface;
    } else if (exists("/sys/class/net")) {
        string[] allIfs;
        try {
            foreach (de; dirEntries("/sys/class/net", SpanMode.shallow)) {
                string bn = baseName(de.name);
                if (bn.length > 0) allIfs ~= bn;
            }
            allIfs.sort();
        } catch (Throwable) {}
        foreach (ifn; allIfs) {
            string reason;
            if (shouldSkipEcatCandidateIface(ifn, protectedIfs, "/sys/class/net", reason, true)) {
                if (!jsonOut) {
                    printf("  [SKIP] %-14s (%s)\n", ifn.toStringz(), reason.toStringz());
                }
                JSONValue sj = parseJSON("{}");
                sj["iface"]  = JSONValue(ifn);
                sj["reason"] = JSONValue(reason);
                skippedJson ~= sj;
            } else {
                probeIfs ~= ifn;
            }
        }
    }

    if (probeIfs.length == 0) {
        if (jsonOut) {
            JSONValue root = parseJSON("{}");
            root["ok"]                = JSONValue(true);
            root["version"]           = JSONValue(MECH_ETHERCAT_VERSION);
            JSONValue[] pArr;
            foreach (p; protectedIfs) pArr ~= JSONValue(p);
            root["protected_ifaces"]  = JSONValue(pArr);
            root["skipped"]           = JSONValue(skippedJson);
            root["probed"]            = JSONValue(probedJson);
            root["total_slaves"]      = JSONValue(0);
            root["recommended_iface"] = JSONValue("");
            printf("%s\n", root.toString().toStringz());
            fflush(stdout);
            return 0;
        }
        printf("\n  No dedicated non-gateway wired Ethernet NICs available to scan.\n");
        printf("  Attach a secondary USB/PCIe Ethernet adapter for EtherCAT or pass --iface <nic>.\n");
        printf("==============================================================================\n");
        fflush(stdout);
        return 0;
    }

    int totalFound = 0;
    string matchedNic = "";
    MechEcatSlaveInfo[MECH_ECAT_MAX_SLAVES] slaves;

    foreach (ifn; probeIfs) {
        if (hasLiveBus && ifn == liveActiveIface) {
            int nLive = 0;
            JSONValue[] sArr;
            try {
                if ("slaves" in liveHwJson && liveHwJson["slaves"].type == JSONType.array) {
                    sArr  = liveHwJson["slaves"].array;
                    nLive = cast(int)sArr.length;
                }
            } catch (Exception) {}
            if (nLive > 0) {
                matchedNic = ifn;
                totalFound += nLive;
                if (!jsonOut) {
                    printf("  [LIVE] Active master %-12s ... %d slave(s) OPERATIONAL (preserved without bus reset)\n",
                        ifn.toStringz(), nLive);
                    foreach (ref sj; sArr) {
                        string sname = ("name" in sj && sj["name"].type == JSONType.string) ? sj["name"].str : "Slave";
                        string svend = ("vendor_id" in sj && sj["vendor_id"].type == JSONType.string) ? sj["vendor_id"].str : "0x00000000";
                        string sprod = ("product_code" in sj && sj["product_code"].type == JSONType.string) ? sj["product_code"].str : "0x00000000";
                        long sidx    = ("slave_index" in sj && sj["slave_index"].type == JSONType.integer) ? sj["slave_index"].integer : 1;
                        printf("         └─ Slave #%lld : %-16s Vendor=%s Product=%s AL=OPERATIONAL (live)\n",
                            sidx, sname.toStringz(), svend.toStringz(), sprod.toStringz());
                    }
                }
                JSONValue pj = parseJSON("{}");
                pj["iface"]            = JSONValue(ifn);
                pj["has_carrier"]      = JSONValue(true);
                pj["live_operational"] = JSONValue(true);
                pj["slave_count"]      = JSONValue(cast(long)nLive);
                pj["error"]            = JSONValue("");
                pj["slaves"]           = JSONValue(sArr);
                probedJson ~= pj;
                continue;
            }
        }

        if (!jsonOut) {
            printf("  [SCAN] Probing wired interface %-12s ... ", ifn.toStringz());
            fflush(stdout);
        }
        int hasCarrier = 0;
        char[256] errBuf = 0;
        int n = mech_ecat_scan_iface_ex(
            ifn.toStringz(),
            slaves.ptr,
            MECH_ECAT_MAX_SLAVES,
            &hasCarrier,
            errBuf.ptr,
            cast(int)errBuf.length
        );
        errBuf[errBuf.length - 1] = 0;

        JSONValue pj = parseJSON("{}");
        pj["iface"]            = JSONValue(ifn);
        pj["has_carrier"]      = JSONValue(hasCarrier != 0);
        pj["live_operational"] = JSONValue(false);
        JSONValue[] sArr;

        if (n < 0) {
            string emsg = errBuf[0] != 0 ? fromStringz(errBuf.ptr).idup : "open failed (check sudo / CAP_NET_RAW)";
            if (!jsonOut) printf("skip (%s)\n", emsg.toStringz());
            pj["slave_count"] = JSONValue(0);
            pj["error"]       = JSONValue(emsg);
        } else if (n == 0) {
            if (!jsonOut) {
                if (hasCarrier == 0) {
                    printf("0 slaves (no link carrier — check Cat6 cable & drive power)\n");
                } else {
                    printf("0 slaves (link UP, no EtherCAT slave responded)\n");
                }
            }
            pj["slave_count"] = JSONValue(0);
            pj["error"]       = JSONValue("");
        } else {
            if (!jsonOut) printf("%d slave(s) FOUND!\n", n);
            matchedNic = ifn;
            totalFound += n;
            int lim = n < MECH_ECAT_MAX_SLAVES ? n : MECH_ECAT_MAX_SLAVES;
            for (int i = 0; i < lim; ++i) {
                slaves[i].name[slaves[i].name.length - 1] = 0;
                string sname = fromStringz(slaves[i].name.ptr).idup;
                string alStr = alStateToStr(slaves[i].al_state);
                if (!jsonOut) {
                    printf("         └─ Slave #%u : %-16s Vendor=0x%08X Product=0x%08X AL=%s (0x%02X)\n",
                        slaves[i].slave_index,
                        sname.toStringz(),
                        slaves[i].vendor_id,
                        slaves[i].product_code,
                        alStr.ptr,
                        slaves[i].al_state);
                }
                JSONValue sj = parseJSON("{}");
                sj["slave_index"]  = JSONValue(cast(long)slaves[i].slave_index);
                sj["name"]         = JSONValue(sname);
                sj["vendor_id"]    = JSONValue(format("0x%08X", slaves[i].vendor_id));
                sj["product_code"] = JSONValue(format("0x%08X", slaves[i].product_code));
                sj["al_state"]     = JSONValue(alStr);
                sj["al_state_hex"] = JSONValue(format("0x%02X", slaves[i].al_state));
                sArr ~= sj;
            }
            pj["slave_count"] = JSONValue(cast(long)n);
            pj["error"]       = JSONValue("");
        }
        pj["slaves"] = JSONValue(sArr);
        probedJson ~= pj;
    }

    if (jsonOut) {
        JSONValue root = parseJSON("{}");
        root["ok"]                = JSONValue(true);
        root["version"]           = JSONValue(MECH_ETHERCAT_VERSION);
        JSONValue[] pArr;
        foreach (p; protectedIfs) pArr ~= JSONValue(p);
        root["protected_ifaces"]  = JSONValue(pArr);
        root["skipped"]           = JSONValue(skippedJson);
        root["probed"]            = JSONValue(probedJson);
        root["total_slaves"]      = JSONValue(cast(long)totalFound);
        root["recommended_iface"] = JSONValue(matchedNic);
        printf("%s\n", root.toString().toStringz());
        fflush(stdout);
        return 0;
    }

    printf("------------------------------------------------------------------------------\n");
    if (totalFound > 0 && matchedNic.length > 0) {
        printf("  NEXT STEP: Activate EtherCAT master on %s:\n", matchedNic.toStringz());
        printf("    sudo sed -i 's/^MECH_ECAT_IFACE=.*/MECH_ECAT_IFACE=%s/' /etc/mech/ethercat.conf\n", matchedNic.toStringz());
        printf("    sudo systemctl enable --now mech-ethercat\n");
    } else {
        printf("  0 EtherCAT slaves detected. Verify 24V/48V drive power & Cat6 cable into IN port.\n");
    }
    printf("==============================================================================\n");
    fflush(stdout);
    return 0;
}

int runCliDiag(string explicitIface, string confPath, bool jsonOut) {
    EcatConfig cfg;
    parseEcatConfigFile(confPath, cfg);
    applyEnvOverrides(cfg);
    string iface = explicitIface.length > 0 ? explicitIface : cfg.iface;
    if (iface.length == 0 || iface == "none" || iface.toLower() == "auto") {
        if (jsonOut) printf("{\"ok\":false,\"error\":\"Specify --iface <nic> or set MECH_ECAT_IFACE in ethercat.conf\"}\n");
        else fprintf(stderr, "[MECH-ETHERCAT --diag] ERROR: Specify --iface <nic> or set MECH_ECAT_IFACE in %s\n", confPath.toStringz());
        return 2;
    }
    string[] protectedIfs = detectProtectedGatewayIfaces();
    string skipReason;
    if (shouldSkipEcatCandidateIface(iface, protectedIfs, "/sys/class/net", skipReason, true)) {
        if (jsonOut) printf("{\"ok\":false,\"iface\":\"%s\",\"error\":\"Refusing protected/management NIC (%s)\"}\n", iface.toStringz(), skipReason.toStringz());
        else fprintf(stderr, "[MECH-ETHERCAT --diag] ERROR: Refusing protected/management NIC '%s' (%s)\n", iface.toStringz(), skipReason.toStringz());
        return 2;
    }
    string lockedIface;
    if (checkDaemonLockOwnedIface(DEFAULT_DAEMON_LOCK_PATH, lockedIface) && (lockedIface.length == 0 || lockedIface == iface)) {
        if (jsonOut) printf("{\"ok\":false,\"iface\":\"%s\",\"error\":\"mech-ethercat daemon holds %s; stop service before SDO probe or use --status\"}\n", iface.toStringz(), DEFAULT_DAEMON_LOCK_PATH.ptr);
        else fprintf(stderr, "[MECH-ETHERCAT --diag] ERROR: mech-ethercat daemon is active on %s (%s); stop service before SDO probe, or use --status.\n", iface.toStringz(), DEFAULT_DAEMON_LOCK_PATH.ptr);
        return 1;
    }
    int rc = mech_ecat_diag_iface(iface.toStringz(), jsonOut ? 1 : 0);
    return (rc > 0) ? 0 : 1;
}

int runCliStatus(string shmPath, string hwManifestPath, string confPath, bool jsonOut) {
    EcatConfig cfg;
    parseEcatConfigFile(confPath, cfg);
    applyEnvOverrides(cfg);
    if (shmPath.length == 0) shmPath = cfg.shmPath;
    if (hwManifestPath.length == 0) hwManifestPath = cfg.hwManifestPath;

    JSONValue root = parseJSON("{}");
    root["ok"]               = JSONValue(true);
    root["version"]          = JSONValue(MECH_ETHERCAT_VERSION);
    root["configured_iface"] = JSONValue(cfg.iface);
    root["cycle_us"]         = JSONValue(cast(long)cfg.cycleUs);
    root["motor_current_ma"] = JSONValue(cast(long)cfg.motorCurrentMa);
    root["shm_path"]         = JSONValue(shmPath);
    root["hw_manifest_path"] = JSONValue(hwManifestPath);

    bool manifestPresent = exists(hwManifestPath);
    JSONValue hwManifest = parseJSON("{}");
    if (manifestPresent) {
        try { hwManifest = parseJSON(readText(hwManifestPath)); } catch (Exception) { manifestPresent = false; }
    }
    root["manifest_present"] = JSONValue(manifestPresent);
    if (manifestPresent) root["manifest"] = hwManifest;

    bool shmMapped = false;
    string shmError = "";
    bool busUp = false;
    bool heartbeatFresh = false;
    double heartbeatAgeMs = -1.0;
    long heartbeat = 0;
    long slaveCount = 0;
    long wkcActual = 0;
    long wkcExpected = 0;
    double cycleJitterUs = 0.0;
    JSONValue[] axesJson;

    int fd = open(shmPath.toStringz(), O_RDONLY | LINUX_O_CLOEXEC);
    if (fd < 0) {
        shmError = exists(shmPath) ? "permission denied opening " ~ shmPath : "SHM backplane not yet created (" ~ shmPath ~ ")";
    } else {
        scope(exit) close(fd);
        stat_t st;
        if (fstat(fd, &st) != 0 || st.st_size < cast(long)MECH_SHM_TOTAL_BYTES) {
            shmError = "SHM segment smaller than MechShmLayout v2";
        } else {
            void* ptr = mmap(null, MECH_SHM_TOTAL_BYTES, PROT_READ, MAP_SHARED, fd, 0);
            if (ptr is null || ptr is MAP_FAILED) {
                shmError = "mmap PROT_READ failed on " ~ shmPath;
            } else {
                scope(exit) munmap(ptr, MECH_SHM_TOTAL_BYTES);
                auto shm = cast(const(MechShmLayout)*)ptr;
                if (shm.header.magic != MECH_SHM_MAGIC || shm.header.version_ != SHM_GVL_VERSION) {
                    shmError = "SHM header magic/version mismatch";
                } else {
                    shmMapped = true;
                    auto rdBool = (string tag) {
                        int idx = shmFindSlotBySlice(shm, tag, false);
                        return idx >= 0 ? (shmReadSlotBool(&shm.globals[idx]) != 0) : false;
                    };
                    auto rdInt = (string tag) {
                        int idx = shmFindSlotBySlice(shm, tag, false);
                        return idx >= 0 ? shmReadSlotInt(&shm.globals[idx]) : 0L;
                    };
                    auto rdFloat = (string tag) {
                        int idx = shmFindSlotBySlice(shm, tag, false);
                        return idx >= 0 ? shmReadSlotFloat(&shm.globals[idx]) : 0.0;
                    };

                    int hbIdx = shmFindSlotBySlice(shm, ECAT_TAG_HEARTBEAT, false);
                    if (hbIdx >= 0) {
                        heartbeat = shmReadSlotInt(&shm.globals[hbIdx]);
                        ulong upd = shm.globals[hbIdx].updated_ns;
                        ulong now = monoNs();
                        if (upd > 0 && now >= upd) {
                            heartbeatAgeMs = cast(double)(now - upd) / 1_000_000.0;
                            heartbeatFresh = (now - upd) <= 2_500_000_000UL;
                        }
                    }
                    busUp         = rdBool(ECAT_TAG_BUS_UP);
                    slaveCount    = rdInt(ECAT_TAG_SLAVE_COUNT);
                    wkcActual     = rdInt(ECAT_TAG_WKC_ACTUAL);
                    wkcExpected   = rdInt(ECAT_TAG_WKC_EXPECTED);
                    cycleJitterUs = rdFloat(ECAT_TAG_CYCLE_JITTER_US);

                    int scSlot = shmFindSlotBySlice(shm, ECAT_TAG_SLAVE_COUNT, false);
                        uint disarmGen = scSlot >= 0 ? shmReadSlotAuxU32(&shm.globals[scSlot]) : 0u;
                        root["disarm_gen"] = JSONValue(cast(long)disarmGen);
                        int maxScanAxes = slaveCount > 0 ? cast(int)slaveCount : 1;
                    if (maxScanAxes > MECH_ECAT_MAX_SLAVES) maxScanAxes = MECH_ECAT_MAX_SLAVES;
                    for (int a = 0; a < maxScanAxes; ++a) {
                        string p = format("MOTION.AXIS%d.", a);
                        if (shmFindSlotBySlice(shm, p ~ "Enable", false) < 0 &&
                            shmFindSlotBySlice(shm, p ~ "ActualPos", false) < 0) {
                            continue;
                        }
                        int swSlot    = shmFindSlotBySlice(shm, p ~ "Statusword", false);
                        uint16_t sw   = cast(uint16_t)(rdInt(p ~ "Statusword") & 0xFFFF);
                        int8_t mDisp  = swSlot >= 0 ? cast(int8_t)(shmReadSlotAuxU32(&shm.globals[swSlot]) & 0xFFu) : 0;
                        uint16_t errC = cast(uint16_t)(rdInt(p ~ "ErrorCode") & 0xFFFF);
                        long modeVal  = rdInt(p ~ "Mode");
                        long effMode  = mDisp != 0 ? cast(long)mDisp : modeVal;
                        int readySlot = shmFindSlotBySlice(shm, p ~ "Ready", false);
                        uint bootGen  = readySlot >= 0 ? shmReadSlotAuxU32(&shm.globals[readySlot]) : 0u;
                        int dinSlot   = shmFindSlotBySlice(shm, p ~ "DinMask", false);
                        uint dinMask  = cast(uint)(rdInt(p ~ "DinMask") & 0x3F);
                        uint dinRaw   = dinSlot >= 0 ? shmReadSlotAuxU32(&shm.globals[dinSlot]) : 0u;
                        bool out1Val  = rdBool(p ~ "Out1");
                        bool out2Val  = rdBool(p ~ "Out2");

                        JSONValue ax = parseJSON("{}");
                        ax["axis"]               = JSONValue(cast(long)a);
                        ax["prefix"]             = JSONValue(format("MOTION.AXIS%d", a));
                        ax["boot_gen"]           = JSONValue(cast(long)bootGen);
                        ax["statusword"]         = JSONValue(cast(long)sw);
                        ax["statusword_hex"]     = JSONValue(format("0x%04X", sw));
                        ax["ds402_state"]        = JSONValue(decodeCia402StatuswordState(sw));
                        ax["error_code"]         = JSONValue(cast(long)errC);
                        ax["error_code_hex"]     = JSONValue(format("0x%04X", errC));
                        ax["mode"]               = JSONValue(modeVal);
                        ax["mode_label"]         = JSONValue(decodeCia402ModeStr(modeVal));
                        ax["mode_display"]       = JSONValue(effMode);
                        ax["mode_display_label"] = JSONValue(decodeCia402ModeStr(effMode));
                        ax["manual_lease"]      = JSONValue(rdBool(p ~ "ManualLease"));
                        ax["enable_cmd"]        = JSONValue(rdBool(p ~ "Enable"));
                        ax["ready"]             = JSONValue(rdBool(p ~ "Ready"));
                        ax["enabled"]           = JSONValue(rdBool(p ~ "Enabled"));
                        ax["fault"]             = JSONValue(rdBool(p ~ "Fault"));
                        ax["target_reached"]    = JSONValue(rdBool(p ~ "TargetReached"));
                        ax["actual_pos"]        = JSONValue(rdFloat(p ~ "ActualPos"));
                        ax["actual_vel"]        = JSONValue(rdFloat(p ~ "ActualVel"));
                        ax["target_pos"]        = JSONValue(rdFloat(p ~ "TargetPos"));
                        ax["jog_vel"]           = JSONValue(rdFloat(p ~ "JogVel"));
                        ax["profile_vel"]       = JSONValue(rdFloat(p ~ "ProfileVel"));
                        ax["accel"]             = JSONValue(rdFloat(p ~ "Accel"));
                        ax["decel"]             = JSONValue(rdFloat(p ~ "Decel"));
                        ax["din_raw"]           = JSONValue(cast(long)dinRaw);
                        ax["din_raw_hex"]       = JSONValue(format("0x%08X", dinRaw));
                        ax["din_mask"]          = JSONValue(cast(long)dinMask);
                        ax["din_mask_hex"]      = JSONValue(format("0x%02X", dinMask));
                        ax["in1"]               = JSONValue((dinMask & (1u << 0)) != 0);
                        ax["in2"]               = JSONValue((dinMask & (1u << 1)) != 0);
                        ax["in3"]               = JSONValue(rdBool(p ~ "In3"));
                        ax["in4"]               = JSONValue(rdBool(p ~ "In4"));
                        ax["in5"]               = JSONValue(rdBool(p ~ "In5"));
                        ax["in6"]               = JSONValue(rdBool(p ~ "In6"));
                        ax["out1"]              = JSONValue(out1Val);
                        ax["out2"]              = JSONValue(out2Val);
                        axesJson ~= ax;
                    }
                }
            }
        }
    }

    root["shm_mapped"]        = JSONValue(shmMapped);
    root["shm_error"]         = JSONValue(shmError);
    root["bus_up"]            = JSONValue(busUp);
    root["heartbeat"]         = JSONValue(heartbeat);
    root["heartbeat_fresh"]   = JSONValue(heartbeatFresh);
    root["heartbeat_age_ms"]  = JSONValue(heartbeatAgeMs);
    root["slave_count"]       = JSONValue(slaveCount);
    root["wkc_actual"]        = JSONValue(wkcActual);
    root["wkc_expected"]      = JSONValue(wkcExpected);
    root["wkc_glitches"]      = JSONValue(cast(long)atomicLoad!(MemoryOrder.acq)(g_wkc_glitches));
    root["cycle_jitter_us"]   = JSONValue(cycleJitterUs);
    root["axes"]              = JSONValue(axesJson);

    if (jsonOut) {
        printf("%s\n", root.toString().toStringz());
        fflush(stdout);
        return 0;
    }

    printf("==============================================================================\n");
    printf(" MECH-ETHERCAT v%s — LIVE CiA 402 MASTER & SHM DIAGNOSTIC STATUS\n", MECH_ETHERCAT_VERSION.ptr);
    printf("==============================================================================\n");
    printf("  Config File    : %s (MECH_ECAT_IFACE=%s, Cycle=%u us, Current=%u mA)\n",
        confPath.toStringz(), cfg.iface.toStringz(), cfg.cycleUs, cfg.motorCurrentMa);

    if (manifestPresent && "slaves" in hwManifest && hwManifest["slaves"].type == JSONType.array) {
        auto slArr = hwManifest["slaves"].array;
        printf("  HW Manifest    : %s (%d slave(s) recorded)\n", hwManifestPath.toStringz(), cast(int)slArr.length);
        foreach (ref sj; slArr) {
            string sname = ("name" in sj && sj["name"].type == JSONType.string) ? sj["name"].str : "Slave";
            string svend = ("vendor_id" in sj && sj["vendor_id"].type == JSONType.string) ? sj["vendor_id"].str : "0x00000000";
            string sprod = ("product_code" in sj && sj["product_code"].type == JSONType.string) ? sj["product_code"].str : "0x00000000";
            string sal   = ("al_state" in sj && sj["al_state"].type == JSONType.string) ? sj["al_state"].str : "?";
            long rxB     = ("rx_pdo_bytes" in sj && sj["rx_pdo_bytes"].type == JSONType.integer) ? sj["rx_pdo_bytes"].integer : 0;
            long txB     = ("tx_pdo_bytes" in sj && sj["tx_pdo_bytes"].type == JSONType.integer) ? sj["tx_pdo_bytes"].integer : 0;
            long sidx    = ("slave_index" in sj && sj["slave_index"].type == JSONType.integer) ? sj["slave_index"].integer : 1;
            long spr     = ("steps_per_rev" in sj && sj["steps_per_rev"].type == JSONType.integer) ? sj["steps_per_rev"].integer : 0;
            long hm      = ("homing_method" in sj && sj["homing_method"].type == JSONType.integer) ? sj["homing_method"].integer : 0;
            printf("    └─ Slave #%lld  : %s | Vendor=%s Product=%s | AL=%s | PDO=%lldB/%lldB | Steps/Rev=%lld (0x2001) | Homing=%lld (0x6098)\n",
                sidx, sname.toStringz(), svend.toStringz(), sprod.toStringz(), sal.toStringz(), rxB, txB, spr, hm);
        }
    } else {
        printf("  HW Manifest    : not present (%s)\n", hwManifestPath.toStringz());
    }

    if (!shmMapped) {
        printf("  SHM Backplane  : OFFLINE — %s\n", shmError.toStringz());
        printf("==============================================================================\n");
        fflush(stdout);
        return 0;
    }

    printf("  Bus Status     : %s | WKC=%lld/%lld | Slaves=%lld | Jitter=%.2f us\n",
        (busUp && heartbeatFresh) ? "UP (OPERATIONAL)".ptr : (busUp ? "STALE (daemon stopped)".ptr : "DOWN".ptr),
        wkcActual, wkcExpected, slaveCount, cycleJitterUs);
    if (heartbeatAgeMs >= 0.0) {
        printf("  Heartbeat      : %lld (age %.1f ms — %s)\n",
            heartbeat, heartbeatAgeMs, heartbeatFresh ? "LIVE".ptr : "STALE".ptr);
    } else {
        printf("  Heartbeat      : %lld (never updated)\n", heartbeat);
    }

    if (axesJson.length == 0) {
        printf("  Axes           : No MOTION.AXIS* tags registered in %s\n", shmPath.toStringz());
    } else {
        foreach (ref ax; axesJson) {
            printf("------------------------------------------------------------------------------\n");
            printf("  [%s] DS402: %s | Statusword(0x6041)=%s | ErrorCode(0x603F)=%s\n",
                ax["prefix"].str.toStringz(),
                ax["ds402_state"].str.toStringz(),
                ax["statusword_hex"].str.toStringz(),
                ax["error_code_hex"].str.toStringz());
            printf("    Flags        : Ready=%d Enabled=%d Fault=%d TargetReached=%d ManualLease=%d\n",
                ax["ready"].boolean ? 1 : 0,
                ax["enabled"].boolean ? 1 : 0,
                ax["fault"].boolean ? 1 : 0,
                ax["target_reached"].boolean ? 1 : 0,
                ax["manual_lease"].boolean ? 1 : 0);
            printf("    Motion       : ModeDisplay(0x6061)=%s | ActualPos=%.1f | ActualVel=%.1f | TargetPos=%.1f\n",
                ax["mode_display_label"].str.toStringz(),
                ax["actual_pos"].floating,
                ax["actual_vel"].floating,
                ax["target_pos"].floating);
            printf("    Dynamics     : JogVel=%.0f | ProfileVel=%.0f | Accel=%.0f | Decel=%.0f\n",
                ax["jog_vel"].floating,
                ax["profile_vel"].floating,
                ax["accel"].floating,
                ax["decel"].floating);
            printf("    Digital I/O  : 0x60FD=%s DinMask=%s [IN1=%d IN2=%d IN3=%d IN4=%d IN5=%d IN6=%d] | OUT1=%d OUT2=%d\n",
                ax["din_raw_hex"].str.toStringz(),
                ax["din_mask_hex"].str.toStringz(),
                ax["in1"].boolean ? 1 : 0,
                ax["in2"].boolean ? 1 : 0,
                ax["in3"].boolean ? 1 : 0,
                ax["in4"].boolean ? 1 : 0,
                ax["in5"].boolean ? 1 : 0,
                ax["in6"].boolean ? 1 : 0,
                ax["out1"].boolean ? 1 : 0,
                ax["out2"].boolean ? 1 : 0);
        }
    }
    printf("==============================================================================\n");
    fflush(stdout);
    return 0;
}

int runCliBenchJog(
    string shmPath,
    string confPath,
    int axisIdx,
    double velPulsesS,
    int durationMs,
    bool jsonOut
) {
    EcatConfig cfg;
    parseEcatConfigFile(confPath, cfg);
    applyEnvOverrides(cfg);
    if (shmPath.length == 0) shmPath = cfg.shmPath;
    if (axisIdx < 0) axisIdx = 0;
    if (durationMs < 0) durationMs = 0;
    if (durationMs > 60_000) durationMs = 60_000;

    int fd = open(shmPath.toStringz(), O_RDWR | LINUX_O_CLOEXEC);
    if (fd < 0) {
        string emsg = exists(shmPath)
            ? ("permission denied opening " ~ shmPath ~ " O_RDWR (run with sudo)")
            : ("SHM backplane not found at " ~ shmPath ~ " (is mech-ethercat.service running?)");
        if (jsonOut) {
            printf("{\"ok\":false,\"error\":\"%s\"}\n", emsg.toStringz());
        } else {
            fprintf(stderr, "[BENCH-JOG] ERROR: %s\n", emsg.toStringz());
        }
        return 1;
    }
    scope(exit) close(fd);

    stat_t st;
    if (fstat(fd, &st) != 0 || st.st_size < cast(long)MECH_SHM_TOTAL_BYTES) {
        if (jsonOut) printf("{\"ok\":false,\"error\":\"SHM segment smaller than MechShmLayout v2\"}\n");
        else fprintf(stderr, "[BENCH-JOG] ERROR: SHM segment smaller than MechShmLayout v2\n");
        return 1;
    }

    void* ptr = mmap(null, MECH_SHM_TOTAL_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ptr is null || ptr is MAP_FAILED) {
        if (jsonOut) printf("{\"ok\":false,\"error\":\"mmap PROT_READ|PROT_WRITE failed\"}\n");
        else fprintf(stderr, "[BENCH-JOG] ERROR: mmap failed on %s\n", shmPath.toStringz());
        return 1;
    }
    scope(exit) munmap(ptr, MECH_SHM_TOTAL_BYTES);

    auto shm = cast(MechShmLayout*)ptr;
    if (shm.header.magic != MECH_SHM_MAGIC || shm.header.version_ != SHM_GVL_VERSION) {
        if (jsonOut) printf("{\"ok\":false,\"error\":\"SHM magic/version mismatch\"}\n");
        else fprintf(stderr, "[BENCH-JOG] ERROR: SHM header magic/version mismatch\n");
        return 1;
    }

    int sHb     = shmFindSlotBySlice(shm, ECAT_TAG_HEARTBEAT, false);
    int sBusUp  = shmFindSlotBySlice(shm, ECAT_TAG_BUS_UP, false);
    int sWkcAct = shmFindSlotBySlice(shm, ECAT_TAG_WKC_ACTUAL, false);
    int sWkcExp = shmFindSlotBySlice(shm, ECAT_TAG_WKC_EXPECTED, false);

    string pfx = format("MOTION.AXIS%d.", axisIdx);
    int sLease  = shmFindSlotBySlice(shm, pfx ~ "ManualLease", false);
    int sEnable = shmFindSlotBySlice(shm, pfx ~ "Enable", false);
    int sJogFwd = shmFindSlotBySlice(shm, pfx ~ "JogFwd", false);
    int sJogRev = shmFindSlotBySlice(shm, pfx ~ "JogRev", false);
    int sMoveAb = shmFindSlotBySlice(shm, pfx ~ "MoveAbs", false);
    int sQStop  = shmFindSlotBySlice(shm, pfx ~ "QuickStop", false);
    int sMode   = shmFindSlotBySlice(shm, pfx ~ "Mode", false);
    int sJogVel = shmFindSlotBySlice(shm, pfx ~ "JogVel", false);
    int sProfV  = shmFindSlotBySlice(shm, pfx ~ "ProfileVel", false);
    int sAccel  = shmFindSlotBySlice(shm, pfx ~ "Accel", false);
    int sDecel  = shmFindSlotBySlice(shm, pfx ~ "Decel", false);
    int sSw     = shmFindSlotBySlice(shm, pfx ~ "Statusword", false);
    int sEnab   = shmFindSlotBySlice(shm, pfx ~ "Enabled", false);
    int sFault  = shmFindSlotBySlice(shm, pfx ~ "Fault", false);
    int sErr    = shmFindSlotBySlice(shm, pfx ~ "ErrorCode", false);
    int sActPos = shmFindSlotBySlice(shm, pfx ~ "ActualPos", false);
    int sActVel = shmFindSlotBySlice(shm, pfx ~ "ActualVel", false);

    if (sHb < 0 || sBusUp < 0 || sEnable < 0 || sJogFwd < 0 || sJogRev < 0 || sSw < 0 || sEnab < 0 || sActPos < 0) {
        if (jsonOut) printf("{\"ok\":false,\"error\":\"MOTION.AXIS%d slots missing in SHM\"}\n", axisIdx);
        else fprintf(stderr, "[BENCH-JOG] ERROR: MOTION.AXIS%d slots missing in %s\n", axisIdx, shmPath.toStringz());
        return 1;
    }

    /* Always disarm JogFwd / JogRev on exit (including Ctrl-C / SIGINT) */
    scope(exit) {
        ulong tExit = monoNs();
        shmWriteSlotBool(slotPtr(shm, sJogFwd), false, tExit);
        shmWriteSlotBool(slotPtr(shm, sJogRev), false, tExit);
    }

    /* Verify mech-ethercat cyclic master heartbeat is live and BusUp == true */
    long hb0 = shmReadSlotInt(slotPtr(shm, sHb));
    bool hbAdvancing = false;
    for (int w = 0; w < 30; ++w) {
        Thread.sleep(dur!"msecs"(4));
        if (shmReadSlotInt(slotPtr(shm, sHb)) != hb0) {
            hbAdvancing = true;
            break;
        }
    }
    bool busUp = shmReadSlotBool(slotPtr(shm, sBusUp)) != 0;
    long wkcA  = sWkcAct >= 0 ? shmReadSlotInt(slotPtr(shm, sWkcAct)) : 0;
    long wkcE  = sWkcExp >= 0 ? shmReadSlotInt(slotPtr(shm, sWkcExp)) : 0;
    if (!hbAdvancing || !busUp) {
        if (jsonOut) {
            printf("{\"ok\":false,\"error\":\"EtherCAT master not operational\",\"bus_up\":%s,\"heartbeat_live\":%s,\"wkc_actual\":%lld,\"wkc_expected\":%lld}\n",
                busUp ? "true".ptr : "false".ptr, hbAdvancing ? "true".ptr : "false".ptr, wkcA, wkcE);
        } else {
            fprintf(stderr, "[BENCH-JOG] ERROR: EtherCAT master not operational (BusUp=%d, HeartbeatLive=%d, WKC=%lld/%lld)\n",
                busUp ? 1 : 0, hbAdvancing ? 1 : 0, wkcA, wkcE);
        }
        return 1;
    }

    ulong t0 = monoNs();
    double magVel = fabs(velPulsesS);
    if (magVel < 1.0) magVel = 2000.0;

    /* Ensure non-zero profile dynamics, ManualLease=1, QuickStop=0, Mode=3 (PV), Enable=1 */
    if (sProfV >= 0 && shmReadSlotFloat(slotPtr(shm, sProfV)) <= 0.0) shmWriteSlotFloat(slotPtr(shm, sProfV), 5000.0, t0);
    if (sAccel >= 0 && shmReadSlotFloat(slotPtr(shm, sAccel)) <= 0.0) shmWriteSlotFloat(slotPtr(shm, sAccel), 25000.0, t0);
    if (sDecel >= 0 && shmReadSlotFloat(slotPtr(shm, sDecel)) <= 0.0) shmWriteSlotFloat(slotPtr(shm, sDecel), 25000.0, t0);
    if (sJogVel >= 0) shmWriteSlotFloat(slotPtr(shm, sJogVel), magVel, t0);
    if (sMode >= 0)   shmWriteSlotInt(slotPtr(shm, sMode), CIA402_MODE_PV, t0);
    if (sMoveAb >= 0) shmWriteSlotBool(slotPtr(shm, sMoveAb), false, t0);
    if (sQStop >= 0)  shmWriteSlotBool(slotPtr(shm, sQStop), false, t0);
    shmWriteSlotBool(slotPtr(shm, sJogFwd), false, t0);
    shmWriteSlotBool(slotPtr(shm, sJogRev), false, t0);
    if (sLease >= 0)  shmWriteSlotBool(slotPtr(shm, sLease), true, t0);
    shmWriteSlotBool(slotPtr(shm, sEnable), true, t0);

    uint16_t initSw = cast(uint16_t)(shmReadSlotInt(slotPtr(shm, sSw)) & 0xFFFF);
    bool reachedOpEnabled = false;
    for (int w = 0; w < 250 && !atomicLoad!(MemoryOrder.acq)(g_stop_requested); ++w) {
        uint16_t curSw = cast(uint16_t)(shmReadSlotInt(slotPtr(shm, sSw)) & 0xFFFF);
        bool enFlag = shmReadSlotBool(slotPtr(shm, sEnab)) != 0;
        if (enFlag && (curSw & CIA402_SW_MASK_STD) == CIA402_SW_OPERATION_ENABLED) {
            reachedOpEnabled = true;
            break;
        }
        Thread.sleep(dur!"msecs"(2));
    }

    uint16_t swAfterEnable = cast(uint16_t)(shmReadSlotInt(slotPtr(shm, sSw)) & 0xFFFF);
    uint16_t errAfterEn    = sErr >= 0 ? cast(uint16_t)(shmReadSlotInt(slotPtr(shm, sErr)) & 0xFFFF) : 0;
    if (!reachedOpEnabled) {
        if (jsonOut) {
            printf("{\"ok\":false,\"error\":\"Drive did not reach Operation Enabled (0x0027) within 500 ms\",\"init_statusword\":\"0x%04X\",\"statusword\":\"0x%04X\",\"error_code\":\"0x%04X\"}\n",
                initSw, swAfterEnable, errAfterEn);
        } else {
            fprintf(stderr, "[BENCH-JOG] FAIL: AXIS%d did not reach Operation Enabled within 500 ms (initSW=0x%04X -> SW=0x%04X [%s], ErrorCode=0x%04X)\n",
                axisIdx, initSw, swAfterEnable, decodeCia402StatuswordState(swAfterEnable).toStringz(), errAfterEn);
        }
        return 2;
    }

    double startPos = shmReadSlotFloat(slotPtr(shm, sActPos));
    double peakVel  = 0.0;

    if (velPulsesS != 0.0 && durationMs > 0 && !atomicLoad!(MemoryOrder.acq)(g_stop_requested)) {
        ulong tJog = monoNs();
        if (velPulsesS > 0.0) {
            shmWriteSlotBool(slotPtr(shm, sJogFwd), true, tJog);
        } else {
            shmWriteSlotBool(slotPtr(shm, sJogRev), true, tJog);
        }

        int elapsedMs = 0;
        while (elapsedMs < durationMs && !atomicLoad!(MemoryOrder.acq)(g_stop_requested)) {
            int stepMs = (durationMs - elapsedMs) < 5 ? (durationMs - elapsedMs) : 5;
            Thread.sleep(dur!"msecs"(stepMs));
            elapsedMs += stepMs;
            double vNow = sActVel >= 0 ? shmReadSlotFloat(slotPtr(shm, sActVel)) : 0.0;
            if (fabs(vNow) > fabs(peakVel)) peakVel = vNow;
            if (sFault >= 0 && shmReadSlotBool(slotPtr(shm, sFault)) != 0) break;
        }

        ulong tStop = monoNs();
        shmWriteSlotBool(slotPtr(shm, sJogFwd), false, tStop);
        shmWriteSlotBool(slotPtr(shm, sJogRev), false, tStop);
        Thread.sleep(dur!"msecs"(25));
    }

    double endPos      = shmReadSlotFloat(slotPtr(shm, sActPos));
    double deltaPos    = endPos - startPos;
    uint16_t finalSw   = cast(uint16_t)(shmReadSlotInt(slotPtr(shm, sSw)) & 0xFFFF);
    uint16_t finalErr  = sErr >= 0 ? cast(uint16_t)(shmReadSlotInt(slotPtr(shm, sErr)) & 0xFFFF) : 0;
    bool faulted       = sFault >= 0 && shmReadSlotBool(slotPtr(shm, sFault)) != 0;

    if (jsonOut) {
        JSONValue j = parseJSON("{}");
        j["ok"]              = JSONValue(!faulted);
        j["axis"]            = JSONValue(cast(long)axisIdx);
        j["vel_cmd"]         = JSONValue(velPulsesS);
        j["duration_ms"]     = JSONValue(cast(long)durationMs);
        j["init_statusword"] = JSONValue(format("0x%04X", initSw));
        j["statusword"]      = JSONValue(format("0x%04X", finalSw));
        j["ds402_state"]     = JSONValue(decodeCia402StatuswordState(finalSw));
        j["error_code"]      = JSONValue(format("0x%04X", finalErr));
        j["start_pos"]       = JSONValue(startPos);
        j["end_pos"]         = JSONValue(endPos);
        j["delta_pos"]       = JSONValue(deltaPos);
        j["peak_actual_vel"] = JSONValue(peakVel);
        printf("%s\n", j.toString().toStringz());
        fflush(stdout);
        return faulted ? 3 : 0;
    }

    printf("==============================================================================\n");
    printf(" MECH-ETHERCAT v%s — BENCH JOG RESULT (MOTION.AXIS%d)\n", MECH_ETHERCAT_VERSION.ptr, axisIdx);
    printf("==============================================================================\n");
    printf("  Command        : vel=%.0f pulses/s | duration=%d ms | ManualLease=1\n", velPulsesS, durationMs);
    printf("  Statusword     : 0x%04X -> 0x%04X (%s) | ErrorCode=0x%04X\n",
        initSw, finalSw, decodeCia402StatuswordState(finalSw).toStringz(), finalErr);
    printf("  ActualPos      : %.1f -> %.1f pulses (delta %+.1f pulses)\n", startPos, endPos, deltaPos);
    printf("  PeakActualVel  : %.1f pulses/s\n", peakVel);
    printf("==============================================================================\n");
    fflush(stdout);
    return faulted ? 3 : 0;
}

int runCliBenchMove(
    string shmPath,
    string confPath,
    int axisIdx,
    double targetPos,
    double profileVel,
    bool jsonOut
) {
    EcatConfig cfg;
    parseEcatConfigFile(confPath, cfg);
    applyEnvOverrides(cfg);
    if (shmPath.length == 0) shmPath = cfg.shmPath;
    if (axisIdx < 0) axisIdx = 0;

    int fd = open(shmPath.toStringz(), O_RDWR | LINUX_O_CLOEXEC);
    if (fd < 0) {
        string emsg = exists(shmPath)
            ? ("permission denied opening " ~ shmPath ~ " O_RDWR (run with sudo)")
            : ("SHM backplane not found at " ~ shmPath ~ " (is mech-ethercat.service running?)");
        if (jsonOut) {
            printf("{\"ok\":false,\"error\":\"%s\"}\n", emsg.toStringz());
        } else {
            fprintf(stderr, "[BENCH-MOVE] ERROR: %s\n", emsg.toStringz());
        }
        return 1;
    }
    scope(exit) close(fd);

    stat_t st;
    if (fstat(fd, &st) != 0 || st.st_size < cast(long)MECH_SHM_TOTAL_BYTES) {
        if (jsonOut) printf("{\"ok\":false,\"error\":\"SHM segment smaller than MechShmLayout v2\"}\n");
        else fprintf(stderr, "[BENCH-MOVE] ERROR: SHM segment smaller than MechShmLayout v2\n");
        return 1;
    }

    void* ptr = mmap(null, MECH_SHM_TOTAL_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ptr is null || ptr is MAP_FAILED) {
        if (jsonOut) printf("{\"ok\":false,\"error\":\"mmap PROT_READ|PROT_WRITE failed\"}\n");
        else fprintf(stderr, "[BENCH-MOVE] ERROR: mmap failed on %s\n", shmPath.toStringz());
        return 1;
    }
    scope(exit) munmap(ptr, MECH_SHM_TOTAL_BYTES);

    auto shm = cast(MechShmLayout*)ptr;
    if (shm.header.magic != MECH_SHM_MAGIC || shm.header.version_ != SHM_GVL_VERSION) {
        if (jsonOut) printf("{\"ok\":false,\"error\":\"SHM magic/version mismatch\"}\n");
        else fprintf(stderr, "[BENCH-MOVE] ERROR: SHM header magic/version mismatch\n");
        return 1;
    }

    int sHb     = shmFindSlotBySlice(shm, ECAT_TAG_HEARTBEAT, false);
    int sBusUp  = shmFindSlotBySlice(shm, ECAT_TAG_BUS_UP, false);
    int sWkcAct = shmFindSlotBySlice(shm, ECAT_TAG_WKC_ACTUAL, false);
    int sWkcExp = shmFindSlotBySlice(shm, ECAT_TAG_WKC_EXPECTED, false);

    string pfx  = format("MOTION.AXIS%d.", axisIdx);
    int sLease  = shmFindSlotBySlice(shm, pfx ~ "ManualLease", false);
    int sEnable = shmFindSlotBySlice(shm, pfx ~ "Enable", false);
    int sJogFwd = shmFindSlotBySlice(shm, pfx ~ "JogFwd", false);
    int sJogRev = shmFindSlotBySlice(shm, pfx ~ "JogRev", false);
    int sMoveAb = shmFindSlotBySlice(shm, pfx ~ "MoveAbs", false);
    int sHome   = shmFindSlotBySlice(shm, pfx ~ "Home", false);
    int sQStop  = shmFindSlotBySlice(shm, pfx ~ "QuickStop", false);
    int sTgtPos = shmFindSlotBySlice(shm, pfx ~ "TargetPos", false);
    int sProfV  = shmFindSlotBySlice(shm, pfx ~ "ProfileVel", false);
    int sAccel  = shmFindSlotBySlice(shm, pfx ~ "Accel", false);
    int sDecel  = shmFindSlotBySlice(shm, pfx ~ "Decel", false);
    int sSw     = shmFindSlotBySlice(shm, pfx ~ "Statusword", false);
    int sEnab   = shmFindSlotBySlice(shm, pfx ~ "Enabled", false);
    int sFault  = shmFindSlotBySlice(shm, pfx ~ "Fault", false);
    int sTgtRch = shmFindSlotBySlice(shm, pfx ~ "TargetReached", false);
    int sErr    = shmFindSlotBySlice(shm, pfx ~ "ErrorCode", false);
    int sActPos = shmFindSlotBySlice(shm, pfx ~ "ActualPos", false);
    int sActVel = shmFindSlotBySlice(shm, pfx ~ "ActualVel", false);

    if (sHb < 0 || sBusUp < 0 || sEnable < 0 || sMoveAb < 0 || sTgtPos < 0 || sProfV < 0 ||
        sSw < 0 || sEnab < 0 || sTgtRch < 0 || sActPos < 0) {
        if (jsonOut) printf("{\"ok\":false,\"error\":\"MOTION.AXIS%d slots missing in SHM\"}\n", axisIdx);
        else fprintf(stderr, "[BENCH-MOVE] ERROR: MOTION.AXIS%d slots missing in %s\n", axisIdx, shmPath.toStringz());
        return 1;
    }

    scope(exit) {
        ulong tExit = monoNs();
        shmWriteSlotBool(slotPtr(shm, sMoveAb), false, tExit);
    }

    long hb0 = shmReadSlotInt(slotPtr(shm, sHb));
    bool hbAdvancing = false;
    for (int w = 0; w < 30; ++w) {
        Thread.sleep(dur!"msecs"(4));
        if (shmReadSlotInt(slotPtr(shm, sHb)) != hb0) {
            hbAdvancing = true;
            break;
        }
    }
    bool busUp = shmReadSlotBool(slotPtr(shm, sBusUp)) != 0;
    long wkcA  = sWkcAct >= 0 ? shmReadSlotInt(slotPtr(shm, sWkcAct)) : 0;
    long wkcE  = sWkcExp >= 0 ? shmReadSlotInt(slotPtr(shm, sWkcExp)) : 0;
    if (!hbAdvancing || !busUp) {
        if (jsonOut) {
            printf("{\"ok\":false,\"error\":\"EtherCAT master not operational\",\"bus_up\":%s,\"heartbeat_live\":%s,\"wkc_actual\":%lld,\"wkc_expected\":%lld}\n",
                busUp ? "true".ptr : "false".ptr, hbAdvancing ? "true".ptr : "false".ptr, wkcA, wkcE);
        } else {
            fprintf(stderr, "[BENCH-MOVE] ERROR: EtherCAT master not operational (BusUp=%d, HeartbeatLive=%d, WKC=%lld/%lld)\n",
                busUp ? 1 : 0, hbAdvancing ? 1 : 0, wkcA, wkcE);
        }
        return 1;
    }

    ulong t0 = monoNs();
    double activeProfVel = profileVel > 0.0 ? fabs(profileVel) : shmReadSlotFloat(slotPtr(shm, sProfV));
    if (!(activeProfVel >= 100.0)) activeProfVel = 20_000.0;
    shmWriteSlotFloat(slotPtr(shm, sProfV), activeProfVel, t0);
    if (sAccel >= 0 && shmReadSlotFloat(slotPtr(shm, sAccel)) < 1000.0) shmWriteSlotFloat(slotPtr(shm, sAccel), 100_000.0, t0);
    if (sDecel >= 0 && shmReadSlotFloat(slotPtr(shm, sDecel)) < 1000.0) shmWriteSlotFloat(slotPtr(shm, sDecel), 100_000.0, t0);

    if (sJogFwd >= 0) shmWriteSlotBool(slotPtr(shm, sJogFwd), false, t0);
    if (sJogRev >= 0) shmWriteSlotBool(slotPtr(shm, sJogRev), false, t0);
    if (sHome >= 0)   shmWriteSlotBool(slotPtr(shm, sHome), false, t0);
    if (sQStop >= 0)  shmWriteSlotBool(slotPtr(shm, sQStop), false, t0);
    shmWriteSlotBool(slotPtr(shm, sMoveAb), false, t0);
    if (sLease >= 0)  shmWriteSlotBool(slotPtr(shm, sLease), true, t0);
    shmWriteSlotBool(slotPtr(shm, sEnable), true, t0);

    uint16_t initSw = cast(uint16_t)(shmReadSlotInt(slotPtr(shm, sSw)) & 0xFFFF);
    bool reachedOpEnabled = false;
    for (int w = 0; w < 250 && !atomicLoad!(MemoryOrder.acq)(g_stop_requested); ++w) {
        uint16_t curSw = cast(uint16_t)(shmReadSlotInt(slotPtr(shm, sSw)) & 0xFFFF);
        bool enFlag = shmReadSlotBool(slotPtr(shm, sEnab)) != 0;
        if (enFlag && (curSw & CIA402_SW_MASK_STD) == CIA402_SW_OPERATION_ENABLED) {
            reachedOpEnabled = true;
            break;
        }
        Thread.sleep(dur!"msecs"(2));
    }

    uint16_t swAfterEnable = cast(uint16_t)(shmReadSlotInt(slotPtr(shm, sSw)) & 0xFFFF);
    uint16_t errAfterEn    = sErr >= 0 ? cast(uint16_t)(shmReadSlotInt(slotPtr(shm, sErr)) & 0xFFFF) : 0;
    if (!reachedOpEnabled) {
        if (jsonOut) {
            printf("{\"ok\":false,\"error\":\"Drive did not reach Operation Enabled (0x0027) within 500 ms\",\"init_statusword\":\"0x%04X\",\"statusword\":\"0x%04X\",\"error_code\":\"0x%04X\"}\n",
                initSw, swAfterEnable, errAfterEn);
        } else {
            fprintf(stderr, "[BENCH-MOVE] FAIL: AXIS%d did not reach Operation Enabled within 500 ms (initSW=0x%04X -> SW=0x%04X [%s], ErrorCode=0x%04X)\n",
                axisIdx, initSw, swAfterEnable, decodeCia402StatuswordState(swAfterEnable).toStringz(), errAfterEn);
        }
        return 2;
    }

    /* Ensure clean MoveAbs=0 baseline for >= 4 ms, then write TargetPos and pulse MoveAbs=1 */
    Thread.sleep(dur!"msecs"(4));
    double startPos = shmReadSlotFloat(slotPtr(shm, sActPos));
    int8_t startMode = cast(int8_t)(shmReadSlotAuxU32(slotPtr(shm, sSw)) & 0xFFu);

    ulong tMove = monoNs();
    shmWriteSlotFloat(slotPtr(shm, sTgtPos), targetPos, tMove);
    shmWriteSlotBool(slotPtr(shm, sMoveAb), true, tMove);

    double dist = fabs(targetPos - startPos);
    int timeoutMs = cast(int)((dist / activeProfVel) * 2500.0 + 2500.0);
    if (timeoutMs < 3000) timeoutMs = 3000;
    if (timeoutMs > 60_000) timeoutMs = 60_000;

    bool pulseCleared = false;
    bool arrived      = false;
    double peakVel    = 0.0;

    while (!atomicLoad!(MemoryOrder.acq)(g_stop_requested)) {
        Thread.sleep(dur!"msecs"(2));
        double elMs = cast(double)(monoNs() - tMove) / 1_000_000.0;
        if (!pulseCleared && elMs >= 35.0) {
            shmWriteSlotBool(slotPtr(shm, sMoveAb), false, monoNs());
            pulseCleared = true;
        }
        double vNow = sActVel >= 0 ? shmReadSlotFloat(slotPtr(shm, sActVel)) : 0.0;
        if (fabs(vNow) > fabs(peakVel)) peakVel = vNow;
        if (sFault >= 0 && shmReadSlotBool(slotPtr(shm, sFault)) != 0) break;

        if (elMs >= 12.0) {
            int8_t md   = cast(int8_t)(shmReadSlotAuxU32(slotPtr(shm, sSw)) & 0xFFu);
            bool tr     = shmReadSlotBool(slotPtr(shm, sTgtRch)) != 0;
            double cPos = shmReadSlotFloat(slotPtr(shm, sActPos));
            if ((md == CIA402_MODE_PP || md == CIA402_MODE_CSP) && tr && fabs(cPos - targetPos) <= 2.0) {
                arrived = true;
                break;
            }
        }
        if (elMs >= cast(double)timeoutMs) break;
    }

    if (!pulseCleared) {
        shmWriteSlotBool(slotPtr(shm, sMoveAb), false, monoNs());
    }
    double elapsedMs   = cast(double)(monoNs() - tMove) / 1_000_000.0;
    double endPos      = shmReadSlotFloat(slotPtr(shm, sActPos));
    uint16_t finalSw   = cast(uint16_t)(shmReadSlotInt(slotPtr(shm, sSw)) & 0xFFFF);
    int8_t finalMode   = cast(int8_t)(shmReadSlotAuxU32(slotPtr(shm, sSw)) & 0xFFu);
    uint16_t finalErr  = sErr >= 0 ? cast(uint16_t)(shmReadSlotInt(slotPtr(shm, sErr)) & 0xFFFF) : 0;
    bool finalReached  = shmReadSlotBool(slotPtr(shm, sTgtRch)) != 0;
    bool faulted       = sFault >= 0 && shmReadSlotBool(slotPtr(shm, sFault)) != 0;
    bool ok            = arrived && !faulted;

    if (jsonOut) {
        JSONValue j = parseJSON("{}");
        j["ok"]               = JSONValue(ok);
        j["axis"]             = JSONValue(cast(long)axisIdx);
        j["target_pos"]       = JSONValue(targetPos);
        j["profile_vel"]      = JSONValue(activeProfVel);
        j["start_pos"]        = JSONValue(startPos);
        j["end_pos"]          = JSONValue(endPos);
        j["pos_error"]        = JSONValue(endPos - targetPos);
        j["peak_actual_vel"]  = JSONValue(peakVel);
        j["elapsed_ms"]       = JSONValue(elapsedMs);
        j["start_mode_disp"]  = JSONValue(cast(long)startMode);
        j["mode_display"]     = JSONValue(cast(long)finalMode);
        j["mode_label"]       = JSONValue(decodeCia402ModeStr(finalMode));
        j["target_reached"]   = JSONValue(finalReached);
        j["statusword"]       = JSONValue(format("0x%04X", finalSw));
        j["ds402_state"]      = JSONValue(decodeCia402StatuswordState(finalSw));
        j["error_code"]       = JSONValue(format("0x%04X", finalErr));
        printf("%s\n", j.toString().toStringz());
        fflush(stdout);
        return ok ? 0 : 3;
    }

    printf("==============================================================================\n");
    printf(" MECH-ETHERCAT v%s — BENCH PROFILE POSITION MOVE (MOTION.AXIS%d)\n", MECH_ETHERCAT_VERSION.ptr, axisIdx);
    printf("==============================================================================\n");
    printf("  Command        : TargetPos=%.1f pulses | ProfileVel=%.0f pulses/s | ManualLease=1\n", targetPos, activeProfVel);
    printf("  ModeDisplay    : %lld -> %s (0x6061)\n", cast(long)startMode, decodeCia402ModeStr(finalMode).toStringz());
    printf("  Statusword     : 0x%04X (%s) | TargetReached=%d | ErrorCode=0x%04X\n",
        finalSw, decodeCia402StatuswordState(finalSw).toStringz(), finalReached ? 1 : 0, finalErr);
    printf("  ActualPos      : %.1f -> %.1f pulses (error %+.1f pulses) | Elapsed=%.1f ms\n",
        startPos, endPos, endPos - targetPos, elapsedMs);
    printf("  PeakActualVel  : %.1f pulses/s | Result=%s\n", peakVel, ok ? "PASS".ptr : "FAIL/TIMEOUT".ptr);
    printf("==============================================================================\n");
    fflush(stdout);
    return ok ? 0 : 3;
}

// ============================================================================
// /dev/shm/mech_gvl Slot Binding, Auto-Registration & @nogc Cyclic Sync
// ============================================================================
struct EcatBusSlots {
    int heartbeat     = -1;
    int busUp         = -1;
    int slaveCount    = -1;
    int wkcExpected   = -1;
    int wkcActual     = -1;
    int cycleJitterUs = -1;
}

struct AxisSlots {
    /* Command inputs (PLC/HMI -> mech-ethercat) */
    int manualLease = -1;
    int enable      = -1;
    int faultReset  = -1;
    int jogFwd      = -1;
    int jogRev      = -1;
    int moveAbs     = -1;
    int home        = -1;
    int quickStop   = -1;
    int mode        = -1;
    int targetPos   = -1;
    int jogVel      = -1;
    int profileVel  = -1;
    int accel       = -1;
    int decel       = -1;
    int doutMask    = -1;
    int out1Cmd     = -1;
    int out2Cmd     = -1;

    /* Status outputs (mech-ethercat -> PLC/HMI) */
    int statusword    = -1;
    int ready         = -1;
    int enabled       = -1;
    int fault         = -1;
    int targetReached = -1;
    int errorCode     = -1;
    int actualPos     = -1;
    int actualVel     = -1;
    int dinMask       = -1;
    int in3           = -1;
    int in4           = -1;
    int in5           = -1;
    int in6           = -1;
    int out1          = -1;
    int out2          = -1;
}

enum AxisSeqState : ubyte {
    IDLE_PV = 0,
    PP_WAIT_MODE,
    PP_WAIT_ACK,
    PP_MOVING,
    HM_WAIT_MODE,
    HM_WAIT_ACK
}

struct AxisRuntimeState {
    bool         prevFaultReset           = false;
    bool         prevMoveAbs              = false;
    bool         prevHome                 = false;
    bool         hasDoutInit              = false;
    bool         prevOut1Cmd              = false;
    bool         prevOut2Cmd              = false;
    bool         hasLatchedTargetPos      = false;
    bool         pendingRetrigger         = false;
    bool         reseedTargetOnReconnect  = false;
    bool         wasStudioStale           = false;
    bool         postFaultResetZeroPending = false;
    bool         handshakeFault           = false;
    ubyte        faultResetHoldCycles     = 0;
    uint16_t     handshakeErrorCode       = 0;
    uint         prevDoutMask             = 0;
    uint         latchedDout2             = 0;
    int32_t      latchedTargetPos         = 0;
    long         prevReqMode              = CIA402_MODE_PV;
    int          switchedOnHoldCycles     = 0;
    int          seqCycles                = 0;
    int          modeWaitCycles           = 0;
    int          retriggerWaitCycles      = 0;
    AxisSeqState seq                      = AxisSeqState.IDLE_PV;
    bool         cspSynthActive           = false;
    bool         cspMoveActive            = false;
    bool         cspWasJogging            = false;
    double       cspPosAccum              = 0.0;
    double       cspVelCur                = 0.0;
}

struct TagSeedSpec {
    string shortName;
    ubyte  varType;
    string defaultStr;
    string accessScope;
    string description;
}

TagSeedSpec[] buildMotionTagSpecs(int axisCount, const(char)[] busId = "ECAT") {
    char[48] bShort = 0;
    auto mkBusShort = (string sfx) {
        size_t l = formatMotionBusShortName(bShort, busId, sfx);
        return bShort[0 .. l].idup;
    };
    TagSeedSpec[] specs = [
        TagSeedSpec(mkBusShort(BUS_SUFFIX_HEARTBEAT),       GVL_TYPE_INT,   "0",     "read_only", "EtherCAT cyclic master monotonic heartbeat"),
        TagSeedSpec(mkBusShort(BUS_SUFFIX_BUS_UP),          GVL_TYPE_BOOL,  "false", "read_only", "EtherCAT bus in OPERATIONAL state with valid WKC"),
        TagSeedSpec(mkBusShort(BUS_SUFFIX_SLAVE_COUNT),     GVL_TYPE_INT,   "0",     "read_only", "Discovered EtherCAT slave count"),
        TagSeedSpec(mkBusShort(BUS_SUFFIX_WKC_EXPECTED),    GVL_TYPE_INT,   "0",     "read_only", "Expected EtherCAT working counter"),
        TagSeedSpec(mkBusShort(BUS_SUFFIX_WKC_ACTUAL),      GVL_TYPE_INT,   "0",     "read_only", "Actual EtherCAT working counter"),
        TagSeedSpec(mkBusShort(BUS_SUFFIX_CYCLE_JITTER_US), GVL_TYPE_FLOAT, "0.0",   "read_only", "1 kHz cyclic master wake jitter (us)"),
    ];
    int nAxes = axisCount > 0 ? axisCount : 1;
    char[48] axShort = 0;
    for (int a = 0; a < nAxes; ++a) {
        size_t pl = formatBusAxisShortName(axShort, busId, cast(uint)a, "");
        string p = axShort[0 .. pl].idup;
        specs ~= [
            TagSeedSpec(p ~ "ManualLease",   GVL_TYPE_BOOL,  "false",   "read_write", "Manual bench override lease (FB_Axis yields cyclic writes while true)"),
            TagSeedSpec(p ~ "Enable",        GVL_TYPE_BOOL,  "false",   "read_write", "CiA 402 axis enable command (0x0006->0x0007->0x000F)"),
            TagSeedSpec(p ~ "FaultReset",    GVL_TYPE_BOOL,  "false",   "read_write", "Rising-edge CiA 402 fault reset (0x0080)"),
            TagSeedSpec(p ~ "JogFwd",        GVL_TYPE_BOOL,  "false",   "read_write", "Profile Velocity forward jog"),
            TagSeedSpec(p ~ "JogRev",        GVL_TYPE_BOOL,  "false",   "read_write", "Profile Velocity reverse jog"),
            TagSeedSpec(p ~ "MoveAbs",       GVL_TYPE_BOOL,  "false",   "read_write", "Rising-edge Profile Position move trigger"),
            TagSeedSpec(p ~ "Home",          GVL_TYPE_BOOL,  "false",   "read_write", "Rising-edge CiA 402 Homing trigger"),
            TagSeedSpec(p ~ "QuickStop",     GVL_TYPE_BOOL,  "false",   "read_write", "Active-high Quick Stop override (0x0002)"),
            TagSeedSpec(p ~ "Mode",          GVL_TYPE_INT,   "3",       "read_write", "CiA 402 0x6060 mode (1=PP, 3=PV, 6=HM, 8=CSP)"),
            TagSeedSpec(p ~ "TargetPos",     GVL_TYPE_FLOAT, "0",       "read_write", "Target position (pulses, 0x607A)"),
            TagSeedSpec(p ~ "JogVel",        GVL_TYPE_FLOAT, "2000",    "read_write", "Jog speed magnitude (pulses/s, 0x60FF)"),
            TagSeedSpec(p ~ "ProfileVel",    GVL_TYPE_FLOAT, "20000",   "read_write", "Profile move speed (pulses/s, 0x6081)"),
            TagSeedSpec(p ~ "Accel",         GVL_TYPE_FLOAT, "100000",  "read_write", "Profile acceleration (pulses/s^2, 0x6083)"),
            TagSeedSpec(p ~ "Decel",         GVL_TYPE_FLOAT, "100000",  "read_write", "Profile deceleration (pulses/s^2, 0x6084)"),
            TagSeedSpec(p ~ "DoutMask",      GVL_TYPE_INT,   "0",       "read_write", "Digital output bitmask (bit0=OUT1, bit1=OUT2, 0x60FE:01)"),
            TagSeedSpec(p ~ "Out1Cmd",       GVL_TYPE_BOOL,  "false",   "read_write", "Drive OUT1 command toggle"),
            TagSeedSpec(p ~ "Out2Cmd",       GVL_TYPE_BOOL,  "false",   "read_write", "Drive OUT2 command toggle"),
            TagSeedSpec(p ~ "Statusword",    GVL_TYPE_INT,   "0",       "read_only",  "CoE 0x6041 raw CiA 402 Statusword"),
            TagSeedSpec(p ~ "Ready",         GVL_TYPE_BOOL,  "false",   "read_only",  "CiA 402 Ready to Switch On"),
            TagSeedSpec(p ~ "Enabled",       GVL_TYPE_BOOL,  "false",   "read_only",  "CiA 402 Operation Enabled (0x0027)"),
            TagSeedSpec(p ~ "Fault",         GVL_TYPE_BOOL,  "false",   "read_only",  "CiA 402 Fault state active"),
            TagSeedSpec(p ~ "TargetReached", GVL_TYPE_BOOL,  "false",   "read_only",  "CiA 402 Statusword bit 10 Target Reached"),
            TagSeedSpec(p ~ "ErrorCode",     GVL_TYPE_INT,   "0",       "read_only",  "CoE 0x603F drive error code"),
            TagSeedSpec(p ~ "ActualPos",     GVL_TYPE_FLOAT, "0",       "read_only",  "CoE 0x6064 actual position (pulses)"),
            TagSeedSpec(p ~ "ActualVel",     GVL_TYPE_FLOAT, "0",       "read_only",  "CoE 0x606C actual velocity (pulses/s)"),
            TagSeedSpec(p ~ "DinMask",       GVL_TYPE_INT,   "0",       "read_only",  "CoE 0x60FD normalized IN1-IN6 bitmask"),
            TagSeedSpec(p ~ "In3",           GVL_TYPE_BOOL,  "false",   "read_only",  "ECR60 Digital Input IN3"),
            TagSeedSpec(p ~ "In4",           GVL_TYPE_BOOL,  "false",   "read_only",  "ECR60 Digital Input IN4"),
            TagSeedSpec(p ~ "In5",           GVL_TYPE_BOOL,  "false",   "read_only",  "ECR60 Digital Input IN5"),
            TagSeedSpec(p ~ "In6",           GVL_TYPE_BOOL,  "false",   "read_only",  "ECR60 Digital Input IN6"),
            TagSeedSpec(p ~ "Out1",          GVL_TYPE_BOOL,  "false",   "read_only",  "ECR60 Digital Output OUT1 state"),
            TagSeedSpec(p ~ "Out2",          GVL_TYPE_BOOL,  "false",   "read_only",  "ECR60 Digital Output OUT2 state"),
        ];
    }
    return specs;
}

void tryRegisterTagsViaStudioHttp(const TagSeedSpec[] specs) {
    string tok = "";
    foreach (p; ["/var/lib/mech/mech-studio/.local_api_token", "/opt/Mech-Studio/.local_api_token"]) {
        try {
            if (exists(p)) {
                string t = readText(p).strip();
                if (t.length >= 16) { tok = t; break; }
            }
        } catch (Exception) {}
    }
    if (tok.length == 0) return;

    try {
        JSONValue[] arr;
        foreach (sp; specs) {
            JSONValue g = parseJSON("{}");
            g["family"]        = JSONValue("MOTION");
            /* Always qualify MOTION.<shortName> so both legacy splitGlobalPath and v1.2.4 preserve AXIS0./ECAT. */
            g["name"]          = JSONValue("MOTION." ~ sp.shortName);
            g["var_type"]      = JSONValue(sp.varType == GVL_TYPE_BOOL ? "bool" : (sp.varType == GVL_TYPE_INT ? "int" : "float"));
            g["value_str"]     = JSONValue(sp.defaultStr);
            g["initial_value"] = JSONValue(sp.defaultStr);
            g["access_scope"]  = JSONValue(sp.accessScope);
            g["description"]   = JSONValue(sp.description);
            g["persistent"]    = JSONValue(0);
            arr ~= g;
        }
        JSONValue payload = parseJSON("{}");
        payload["globals"] = JSONValue(arr);
        string bodyStr = payload.toString();

        auto sock = new TcpSocket();
        sock.blocking = true;
        sock.connect(new InternetAddress("127.0.0.1", 12000));
        scope(exit) sock.close();
        string req = format(
            "POST /api/gvl/save_all HTTP/1.1\r\n" ~
            "Host: 127.0.0.1:12000\r\n" ~
            "X-Mech-Token: %s\r\n" ~
            "Content-Type: application/json\r\n" ~
            "Content-Length: %d\r\n" ~
            "Connection: close\r\n\r\n%s",
            tok, bodyStr.length, bodyStr
        );
        sock.send(req);
        char[512] rx;
        sock.receive(rx[]);
    } catch (Exception) {}
}

struct NogcSeedEntry {
    string suffixOrShort;
    ubyte  varType;
    bool   readOnly;
    double defNum;
    long   defInt;
    string defStr;
}

private static immutable NogcSeedEntry[6] ECAT_BUS_SEED_TABLE = [
    NogcSeedEntry(BUS_SUFFIX_HEARTBEAT,       GVL_TYPE_INT,   true, 0.0, 0, "0"),
    NogcSeedEntry(BUS_SUFFIX_BUS_UP,          GVL_TYPE_BOOL,  true, 0.0, 0, "false"),
    NogcSeedEntry(BUS_SUFFIX_SLAVE_COUNT,     GVL_TYPE_INT,   true, 0.0, 0, "0"),
    NogcSeedEntry(BUS_SUFFIX_WKC_EXPECTED,    GVL_TYPE_INT,   true, 0.0, 0, "0"),
    NogcSeedEntry(BUS_SUFFIX_WKC_ACTUAL,      GVL_TYPE_INT,   true, 0.0, 0, "0"),
    NogcSeedEntry(BUS_SUFFIX_CYCLE_JITTER_US, GVL_TYPE_FLOAT, true, 0.0, 0, "0.0"),
];

private static immutable NogcSeedEntry[32] ECAT_AXIS_SEED_TABLE = [
    NogcSeedEntry(AXIS_SUFFIX_MANUAL_LEASE,   GVL_TYPE_BOOL,  false, 0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_ENABLE,         GVL_TYPE_BOOL,  false, 0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_FAULT_RESET,    GVL_TYPE_BOOL,  false, 0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_JOG_FWD,        GVL_TYPE_BOOL,  false, 0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_JOG_REV,        GVL_TYPE_BOOL,  false, 0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_MOVE_ABS,       GVL_TYPE_BOOL,  false, 0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_HOME,           GVL_TYPE_BOOL,  false, 0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_QUICK_STOP,     GVL_TYPE_BOOL,  false, 0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_MODE,           GVL_TYPE_INT,   false, 3.0,      3, "3"),
    NogcSeedEntry(AXIS_SUFFIX_TARGET_POS,     GVL_TYPE_FLOAT, false, 0.0,      0, "0"),
    NogcSeedEntry(AXIS_SUFFIX_JOG_VEL,        GVL_TYPE_FLOAT, false, 2000.0,   2000, "2000"),
    NogcSeedEntry(AXIS_SUFFIX_PROFILE_VEL,    GVL_TYPE_FLOAT, false, 20000.0,  20000, "20000"),
    NogcSeedEntry(AXIS_SUFFIX_ACCEL,          GVL_TYPE_FLOAT, false, 100000.0, 100000, "100000"),
    NogcSeedEntry(AXIS_SUFFIX_DECEL,          GVL_TYPE_FLOAT, false, 100000.0, 100000, "100000"),
    NogcSeedEntry(AXIS_SUFFIX_DOUT_MASK,      GVL_TYPE_INT,   false, 0.0,      0, "0"),
    NogcSeedEntry(AXIS_SUFFIX_OUT1_CMD,       GVL_TYPE_BOOL,  false, 0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_OUT2_CMD,       GVL_TYPE_BOOL,  false, 0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_STATUSWORD,     GVL_TYPE_INT,   true,  0.0,      0, "0"),
    NogcSeedEntry(AXIS_SUFFIX_READY,          GVL_TYPE_BOOL,  true,  0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_ENABLED,        GVL_TYPE_BOOL,  true,  0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_FAULT,          GVL_TYPE_BOOL,  true,  0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_TARGET_REACHED, GVL_TYPE_BOOL,  true,  0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_ERROR_CODE,     GVL_TYPE_INT,   true,  0.0,      0, "0"),
    NogcSeedEntry(AXIS_SUFFIX_ACTUAL_POS,     GVL_TYPE_FLOAT, true,  0.0,      0, "0"),
    NogcSeedEntry(AXIS_SUFFIX_ACTUAL_VEL,     GVL_TYPE_FLOAT, true,  0.0,      0, "0"),
    NogcSeedEntry(AXIS_SUFFIX_DIN_MASK,       GVL_TYPE_INT,   true,  0.0,      0, "0"),
    NogcSeedEntry(AXIS_SUFFIX_IN3,            GVL_TYPE_BOOL,  true,  0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_IN4,            GVL_TYPE_BOOL,  true,  0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_IN5,            GVL_TYPE_BOOL,  true,  0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_IN6,            GVL_TYPE_BOOL,  true,  0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_OUT1,           GVL_TYPE_BOOL,  true,  0.0,      0, "false"),
    NogcSeedEntry(AXIS_SUFFIX_OUT2,           GVL_TYPE_BOOL,  true,  0.0,      0, "false"),
];

int ensureShmMotionSlotNogc(
    MechShmLayout* shm,
    const(char)[] shortName,
    ubyte varType,
    bool readOnly,
    double defNum,
    long defInt,
    const(char)[] defStr,
    ulong nowNs
) nothrow @nogc {
    if (shm is null || shortName.length == 0) return -1;
    char[80] fullBuf = 0;
    enum string kPrefix = "MOTION.";
    if (kPrefix.length + shortName.length >= fullBuf.length) return -1;
    memcpy(fullBuf.ptr, kPrefix.ptr, kPrefix.length);
    memcpy(fullBuf.ptr + kPrefix.length, shortName.ptr, shortName.length);
    size_t fullLen = kPrefix.length + shortName.length;

    int idx = shmFindSlotBySlice(shm, fullBuf[0 .. fullLen], false);
    if (idx >= 0) return idx;

    while (true) {
        uint cur = atomicLoad!(MemoryOrder.acq)(shm.header.num_globals);
        if (cur >= MECH_MAX_GLOBALS) return -1;
        if (cas(&shm.header.num_globals, cur, cur + 1U)) {
            idx = cast(int)cur;
            break;
        }
    }

    auto slot = &shm.globals[idx];
    shmBeginSlotWrite(slot);
    shmCopyFixedStr(slot.family, "MOTION");
    shmCopyFixedStr(slot.name, shortName);
    slot.var_type   = varType;
    slot.read_only  = readOnly ? 1 : 0;
    slot.quality    = GVL_QUALITY_GOOD;
    atomicStore!(MemoryOrder.rel)(slot.aux_u32, 0U);
    slot.updated_ns = nowNs;
    slot.num_val    = ecatIsFinite(defNum) ? defNum : 0.0;
    slot.int_val    = defInt;
    shmCopyFixedStr(slot.str_val, defStr);
    shmEndSlotWrite(slot);
    atomicOp!"+="(shm.header.schema_gen, 1U);
    return idx;
}

int ensureShmMotionSlot(MechShmLayout* shm, const ref TagSeedSpec sp, ulong nowNs) {
    bool ro = (sp.accessScope == "read_only");
    double dv = 0.0;
    long iv = 0;
    if (sp.varType == GVL_TYPE_BOOL) {
        bool bv = (sp.defaultStr == "true" || sp.defaultStr == "1");
        iv = bv ? 1 : 0;
        dv = bv ? 1.0 : 0.0;
    } else if (sp.varType == GVL_TYPE_INT) {
        try { iv = sp.defaultStr.to!long; } catch (Exception) {}
        dv = cast(double)iv;
    } else {
        try { dv = sp.defaultStr.to!double; } catch (Exception) {}
        if (!ecatIsFinite(dv)) dv = 0.0;
        iv = safeCastDoubleToLong(dv);
    }
    return ensureShmMotionSlotNogc(shm, sp.shortName, sp.varType, ro, dv, iv, sp.defaultStr, nowNs);
}

int queryMechGroupGid() nothrow {
    if (geteuid() != 0) return -1;
    auto gr = getgrnam("mech");
    return gr !is null ? cast(int)gr.gr_gid : -1;
}

/// Sidecar guest-only SHM attachment (Pillar 2.1 / P0-05):
/// NEVER creates, truncates, or zeroes `/dev/shm/mech_gvl`! Only attaches when Mech-Studio has published a valid v3 header.
MechShmLayout* attachGuestShmGvlNogc(const(char)* shmPathZ, out int fdOut, out ulong inoOut) nothrow @nogc {
    fdOut = -1;
    inoOut = 0;
    if (shmPathZ is null || shmPathZ[0] == 0) return null;
    fdOut = open(shmPathZ, O_RDWR | LINUX_O_CLOEXEC | LINUX_O_NOFOLLOW, 0);
    if (fdOut < 0) return null;
    stat_t st;
    if (fstat(fdOut, &st) != 0 || st.st_size < cast(long)MECH_SHM_TOTAL_BYTES) {
        close(fdOut);
        fdOut = -1;
        return null;
    }
    inoOut = cast(ulong)st.st_ino;
    void* ptr = mmap(null, MECH_SHM_TOTAL_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fdOut, 0);
    if (ptr is null || ptr is MAP_FAILED) {
        close(fdOut);
        fdOut = -1;
        inoOut = 0;
        return null;
    }
    auto shm = cast(MechShmLayout*)ptr;
    if (shm.header.magic != MECH_SHM_MAGIC || shm.header.version_ != SHM_GVL_VERSION) {
        munmap(ptr, MECH_SHM_TOTAL_BYTES);
        close(fdOut);
        fdOut = -1;
        inoOut = 0;
        return null;
    }
    return shm;
}

/// Isolated test-only SHM creator for `--selftest` (uses atomic `.tmp` + `rename`, never in-place `memset`).
MechShmLayout* createTestShmGvl(string shmPath, out int fdOut) {
    fdOut = -1;
    string tmpPath = format("%s.tmp.%d.%u", shmPath, cast(int)getpid(), cast(uint)(monoNs() & 0xFFFF_FFFFu));
    int tfd = open(tmpPath.toStringz(), O_CREAT | O_EXCL | O_RDWR | LINUX_O_CLOEXEC | LINUX_O_NOFOLLOW, octal!664);
    if (tfd < 0) return null;
    if (ftruncate(tfd, MECH_SHM_TOTAL_BYTES) != 0) {
        close(tfd);
        unlink(tmpPath.toStringz());
        return null;
    }
    fchmod(tfd, octal!664);
    int mgid = queryMechGroupGid();
    if (mgid >= 0) fchown(tfd, 0, cast(uint)mgid);
    void* ptr = mmap(null, MECH_SHM_TOTAL_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, tfd, 0);
    if (ptr is null || ptr is MAP_FAILED) {
        close(tfd);
        unlink(tmpPath.toStringz());
        return null;
    }
    auto shm = cast(MechShmLayout*)ptr;
    memset(shm, 0, MECH_SHM_TOTAL_BYTES);
    shm.header.version_ = SHM_GVL_VERSION;
    atomicStore!(MemoryOrder.rel)(shm.header.num_globals, 0U);
    atomicStore!(MemoryOrder.rel)(shm.header.schema_gen, 1U);
    atomicFence!(MemoryOrder.rel)();
    shm.header.magic = MECH_SHM_MAGIC;
    atomicFence!(MemoryOrder.rel)();
    if (!writeAtomicRename(tmpPath, shmPath)) {
        munmap(ptr, MECH_SHM_TOTAL_BYTES);
        close(tfd);
        unlink(tmpPath.toStringz());
        return null;
    }
    fdOut = tfd;
    return shm;
}

private bool writeAtomicRename(string src, string dst) nothrow {
    try {
        rename(src, dst);
        return true;
    } catch (Throwable) {
        return false;
    }
}

private int findBusHealthSlotNogc(const(MechShmLayout)* shm, const(char)[] busId, const(char)[] sfx) nothrow @nogc {
    char[64] tagBuf = 0;
    size_t n = formatMotionBusHealthTag(tagBuf, busId, sfx);
    return shmFindSlotBySlice(shm, tagBuf[0 .. n], false);
}

private int findAxisMotionSlotNogc(const(MechShmLayout)* shm, uint axisIdx, const(char)[] sfx) nothrow @nogc {
    char[64] tagBuf = 0;
    size_t n = formatBusAxisFullTag(tagBuf, activeEcatBusSlice(), axisIdx, sfx);
    return shmFindSlotBySlice(shm, tagBuf[0 .. n], false);
}

void bindAllMotionSlotsNogc(
    MechShmLayout* shm,
    int axisCount,
    out EcatBusSlots bus,
    ref AxisSlots[MECH_ECAT_MAX_SLAVES] axes
) nothrow @nogc {
    if (shm is null) return;
    ulong nowNs = monoNs();
    const(char)[] busSlice = activeEcatBusSlice();
    char[48] shortBuf = 0;
    foreach (ref sp; ECAT_BUS_SEED_TABLE) {
        size_t blen = formatMotionBusShortName(shortBuf, busSlice, sp.suffixOrShort);
        ensureShmMotionSlotNogc(shm, shortBuf[0 .. blen], sp.varType, sp.readOnly, sp.defNum, sp.defInt, sp.defStr, nowNs);
    }
    int nAxes = axisCount > 0 ? axisCount : 1;
    for (int a = 0; a < nAxes && a < MECH_ECAT_MAX_SLAVES; ++a) {
        foreach (ref sp; ECAT_AXIS_SEED_TABLE) {
            size_t slen = formatBusAxisShortName(shortBuf, busSlice, cast(uint)a, sp.suffixOrShort);
            ensureShmMotionSlotNogc(shm, shortBuf[0 .. slen], sp.varType, sp.readOnly, sp.defNum, sp.defInt, sp.defStr, nowNs);
        }
    }

    bus.heartbeat     = findBusHealthSlotNogc(shm, busSlice, BUS_SUFFIX_HEARTBEAT);
    bus.busUp         = findBusHealthSlotNogc(shm, busSlice, BUS_SUFFIX_BUS_UP);
    bus.slaveCount    = findBusHealthSlotNogc(shm, busSlice, BUS_SUFFIX_SLAVE_COUNT);
    bus.wkcExpected   = findBusHealthSlotNogc(shm, busSlice, BUS_SUFFIX_WKC_EXPECTED);
    bus.wkcActual     = findBusHealthSlotNogc(shm, busSlice, BUS_SUFFIX_WKC_ACTUAL);
    bus.cycleJitterUs = findBusHealthSlotNogc(shm, busSlice, BUS_SUFFIX_CYCLE_JITTER_US);

    for (int a = 0; a < nAxes && a < MECH_ECAT_MAX_SLAVES; ++a) {
        uint ua = cast(uint)a;
        axes[a].manualLease   = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_MANUAL_LEASE);
        axes[a].enable        = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_ENABLE);
        axes[a].faultReset    = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_FAULT_RESET);
        axes[a].jogFwd        = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_JOG_FWD);
        axes[a].jogRev        = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_JOG_REV);
        axes[a].moveAbs       = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_MOVE_ABS);
        axes[a].home          = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_HOME);
        axes[a].quickStop     = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_QUICK_STOP);
        axes[a].mode          = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_MODE);
        axes[a].targetPos     = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_TARGET_POS);
        axes[a].jogVel        = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_JOG_VEL);
        axes[a].profileVel    = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_PROFILE_VEL);
        axes[a].accel         = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_ACCEL);
        axes[a].decel         = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_DECEL);
        axes[a].doutMask      = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_DOUT_MASK);
        axes[a].out1Cmd       = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_OUT1_CMD);
        axes[a].out2Cmd       = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_OUT2_CMD);

        axes[a].statusword    = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_STATUSWORD);
        axes[a].ready         = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_READY);
        axes[a].enabled       = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_ENABLED);
        axes[a].fault         = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_FAULT);
        axes[a].targetReached = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_TARGET_REACHED);
        axes[a].errorCode     = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_ERROR_CODE);
        axes[a].actualPos     = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_ACTUAL_POS);
        axes[a].actualVel     = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_ACTUAL_VEL);
        axes[a].dinMask       = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_DIN_MASK);
        axes[a].in3           = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_IN3);
        axes[a].in4           = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_IN4);
        axes[a].in5           = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_IN5);
        axes[a].in6           = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_IN6);
        axes[a].out1          = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_OUT1);
        axes[a].out2          = findAxisMotionSlotNogc(shm, ua, AXIS_SUFFIX_OUT2);

        /* Enforce finite non-zero CiA 402 dynamics defaults in SHM on bind */
        double bJv = shmReadSlotFloat(slotPtr(shm, axes[a].jogVel));
        if (!ecatIsFinite(bJv) || bJv <= 0.0)     shmWriteSlotFloat(slotPtr(shm, axes[a].jogVel),     2000.0,  nowNs);
        double bPv = shmReadSlotFloat(slotPtr(shm, axes[a].profileVel));
        if (!ecatIsFinite(bPv) || bPv <= 0.0)     shmWriteSlotFloat(slotPtr(shm, axes[a].profileVel), 20000.0, nowNs);
        double bAc = shmReadSlotFloat(slotPtr(shm, axes[a].accel));
        if (!ecatIsFinite(bAc) || bAc <= 0.0)     shmWriteSlotFloat(slotPtr(shm, axes[a].accel),      50000.0, nowNs);
        double bDc = shmReadSlotFloat(slotPtr(shm, axes[a].decel));
        if (!ecatIsFinite(bDc) || bDc <= 0.0)     shmWriteSlotFloat(slotPtr(shm, axes[a].decel),      50000.0, nowNs);
        long curMode = shmReadSlotInt(slotPtr(shm, axes[a].mode));
        if (curMode != CIA402_MODE_PP && curMode != CIA402_MODE_PV && curMode != CIA402_MODE_HM && curMode != CIA402_MODE_CSP) {
            shmWriteSlotInt(slotPtr(shm, axes[a].mode), CIA402_MODE_PV, nowNs);
        }
    }
}

void bindAllMotionSlots(MechShmLayout* shm, int axisCount, out EcatBusSlots bus, ref AxisSlots[MECH_ECAT_MAX_SLAVES] axes, bool notifyStudio) {
    if (shm is null) return;
    if (notifyStudio && findBusHealthSlotNogc(shm, activeEcatBusSlice(), BUS_SUFFIX_BUS_UP) < 0) {
        auto specs = buildMotionTagSpecs(axisCount, activeEcatBusSlice());
        tryRegisterTagsViaStudioHttp(specs);
    }
    bindAllMotionSlotsNogc(shm, axisCount, bus, axes);
}

JSONValue buildDriveCatalogJson(const ref DriveCatalogEntry cat) {
    JSONValue cj = parseJSON("{}");
    cj["matched"]               = JSONValue(cat.matched);
    cj["model"]                 = JSONValue(cat.model);
    cj["vendor_name"]           = JSONValue(cat.vendorName);
    cj["drive_class"]           = JSONValue(cat.driveClass);
    cj["default_steps_per_rev"] = JSONValue(cast(long)cat.defaultStepsRev);
    cj["min_current_ma"]        = JSONValue(cast(long)cat.minCurrentMa);
    cj["max_current_ma"]        = JSONValue(cast(long)cat.maxCurrentMa);
    cj["default_current_ma"]    = JSONValue(cast(long)cat.defaultCurrentMa);
    cj["current_sdo"]           = JSONValue(cat.currentSdoIdx > 0 ? format("0x%04X:00", cat.currentSdoIdx) : "");
    cj["steps_per_rev_sdo"]     = JSONValue(cat.stepsRevSdoIdx > 0 ? format("0x%04X:00", cat.stepsRevSdoIdx) : "");

    JSONValue[] diArr;
    for (uint d = 1; d <= cat.diCount; ++d) diArr ~= JSONValue(format("In%u", d));
    cj["di_pins"] = JSONValue(diArr);

    JSONValue[] doArr;
    for (uint d = 1; d <= cat.doCount; ++d) doArr ~= JSONValue(format("Out%u", d));
    cj["do_pins"] = JSONValue(doArr);
    return cj;
}

JSONValue buildSlaveDiscoveryJson(size_t idx, const ref MechEcatSlaveInfo s) {
    string rawName = fromStringz(s.name.ptr).idup;
    auto cat = lookupDriveCatalog(s.vendor_id, s.product_code, rawName);
    uint32_t effSteps = s.steps_per_rev > 0 ? s.steps_per_rev : cat.defaultStepsRev;

    JSONValue sj = parseJSON("{}");
    sj["slot"]              = JSONValue(cast(long)s.slave_index);
    sj["slave_index"]       = JSONValue(cast(long)s.slave_index);
    sj["axis_index"]        = JSONValue(cast(long)idx);
    sj["axis_prefix"]       = JSONValue(format("MOTION.AXIS%d", idx));
    sj["name"]              = JSONValue(rawName.length ? rawName : cat.model);
    sj["vendor_id"]         = JSONValue(format("0x%08X", s.vendor_id));
    sj["product_code"]      = JSONValue(format("0x%08X", s.product_code));
    sj["revision"]          = JSONValue(format("0x%08X", s.revision));
    sj["al_state"]          = JSONValue(alStateToStr(s.al_state));
    sj["al_state_hex"]      = JSONValue(format("0x%02X", s.al_state));
    sj["rx_pdo_bytes"]      = JSONValue(cast(long)s.obytes);
    sj["tx_pdo_bytes"]      = JSONValue(cast(long)s.ibytes);
    sj["sdo_steps_per_rev"] = JSONValue(cast(long)s.steps_per_rev);
    sj["steps_per_rev"]     = JSONValue(cast(long)effSteps);
    sj["sdo_current_ma"]    = JSONValue(cast(long)s.motor_current_ma);
    sj["boot_gen"]          = JSONValue(cast(long)s.boot_gen);
    sj["homing_method"]     = JSONValue(cast(long)s.homing_method);
    sj["catalog"]           = buildDriveCatalogJson(cat);
    return sj;
}

struct CandidateProbeInfo {
    string iface;
    bool   hasCarrier;
    int    slaveCount;
}

JSONValue buildDiscoveryRootJson(
    const ref EcatConfig cfg,
    string activeIface,
    bool busOperational,
    const MechEcatSlaveInfo[] slaves,
    const CandidateProbeInfo[] candidates = null,
    const SkippedNicEntry[] skipped = null
) {
    import core.stdc.time : time;
    JSONValue root = parseJSON("{}");
    root["ok"]                       = JSONValue(true);
    root["subsystem"]                = JSONValue("ethercat_discovery");
    root["version"]                  = JSONValue(MECH_ETHERCAT_VERSION);
    root["updated_unix_s"]           = JSONValue(cast(long)time(null));
    root["configured_iface"]         = JSONValue(cfg.iface);
    root["active_iface"]             = JSONValue(activeIface);
    root["bus_operational"]          = JSONValue(busOperational);
    root["cycle_us"]                 = JSONValue(cast(long)cfg.cycleUs);
    root["configured_current_ma"]    = JSONValue(cast(long)cfg.motorCurrentMa);
    root["configured_steps_per_rev"] = JSONValue(cast(long)cfg.stepsPerRev);

    JSONValue[] candArr;
    if (candidates !is null) {
        foreach (ref c; candidates) {
            JSONValue cj = parseJSON("{}");
            cj["iface"]       = JSONValue(c.iface);
            cj["has_carrier"] = JSONValue(c.hasCarrier);
            cj["slave_count"] = JSONValue(cast(long)c.slaveCount);
            candArr ~= cj;
        }
    }
    root["candidate_ifaces"] = JSONValue(candArr);

    JSONValue[] skipArr;
    if (skipped !is null) {
        foreach (ref sk; skipped) {
            JSONValue skj = parseJSON("{}");
            skj["iface"]  = JSONValue(sk.iface);
            skj["reason"] = JSONValue(sk.reason);
            skipArr ~= skj;
        }
    }
    root["skipped_ifaces"] = JSONValue(skipArr);

    JSONValue[] slArr;
    foreach (idx, ref s; slaves) {
        slArr ~= buildSlaveDiscoveryJson(idx, s);
    }
    root["slave_count"] = JSONValue(cast(long)slArr.length);
    root["slaves"]      = JSONValue(slArr);
    return root;
}

private bool writeAtomicJsonNoFollow(string path, string payload, uint modeOctal = octal!644) nothrow {
    if (path.length == 0) return false;
    try {
        string dir = dirName(path);
        if (dir.length > 0 && !exists(dir)) {
            mkdirRecurse(dir);
        }
        if (dir.length > 0) {
            stat_t dirSt;
            if (lstat(dir.toStringz(), &dirSt) != 0 || (dirSt.st_mode & LINUX_S_IFMT) == LINUX_S_IFLNK) {
                return false;
            }
        }
        stat_t dstSt;
        if (lstat(path.toStringz(), &dstSt) == 0 && (dstSt.st_mode & LINUX_S_IFMT) == LINUX_S_IFLNK) {
            return false;
        }
        string tmp = format("%s.tmp.%d.%u", path, cast(int)getpid(), cast(uint)(monoNs() & 0xFFFF_FFFFu));
        int tfd = open(
            tmp.toStringz(),
            O_WRONLY | O_CREAT | O_EXCL | LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC,
            modeOctal
        );
        if (tfd < 0) return false;
        size_t written = 0;
        while (written < payload.length) {
            auto rc = posixWrite(tfd, payload.ptr + written, payload.length - written);
            if (rc <= 0) {
                close(tfd);
                unlink(tmp.toStringz());
                return false;
            }
            written += cast(size_t)rc;
        }
        fchmod(tfd, modeOctal);
        close(tfd);
        rename(tmp, path);
        return true;
    } catch (Throwable) {
        return false;
    }
}

void writeDiscoveryManifestJson(
    string path,
    const ref EcatConfig cfg,
    string activeIface,
    bool busOperational,
    const MechEcatSlaveInfo[] slaves,
    const CandidateProbeInfo[] candidates = null,
    const SkippedNicEntry[] skipped = null
) nothrow {
    if (path.length == 0) return;
    try {
        JSONValue root = buildDiscoveryRootJson(cfg, activeIface, busOperational, slaves, candidates, skipped);
        writeAtomicJsonNoFollow(path, root.toPrettyString() ~ "\n", octal!644);
    } catch (Throwable) {}
}

int runCliDiscoverJson(const ref EcatConfig cfg, string explicitIface = "", string outPathOverride = "") {
    string outPath = outPathOverride.length ? outPathOverride : cfg.discoveryPath;
    SkippedNicEntry[] skipped;
    string[] cands;
    if (explicitIface.length > 0 && explicitIface != "none" && explicitIface.toLower() != "auto") {
        cands = [explicitIface];
    } else {
        cands = enumerateSafeWiredCandidateIfaces("/sys/class/net", "/proc/net/route", "/proc/net/if_inet6", "/proc/net/ipv6_route", "", true, null, skipped);
    }

    string liveActiveIface;
    JSONValue liveHwJson;
    bool hasLive = checkLiveOperationalMaster(cfg.shmPath, cfg.hwManifestPath, liveActiveIface, liveHwJson);

    CandidateProbeInfo[] candInfos;
    MechEcatSlaveInfo[] matchedSlaves;
    string activeIface = hasLive ? liveActiveIface : "";

    foreach (ifn; cands) {
        if (hasLive && ifn == liveActiveIface) {
            int nLive = 0;
            try {
                if ("slaves" in liveHwJson && liveHwJson["slaves"].type == JSONType.array) {
                    nLive = cast(int)liveHwJson["slaves"].array.length;
                    foreach (idx, ref sj; liveHwJson["slaves"].array) {
                        MechEcatSlaveInfo si;
                        si.slave_index = cast(uint16_t)(idx + 1);
                        si.al_state    = MECH_EC_STATE_OPERATIONAL;
                        try { if ("vendor_id" in sj)    si.vendor_id    = sj["vendor_id"].str.strip().startsWith("0x") ? sj["vendor_id"].str[2 .. $].to!uint32_t(16) : sj["vendor_id"].str.to!uint32_t; } catch (Exception) {}
                        try { if ("product_code" in sj) si.product_code = sj["product_code"].str.strip().startsWith("0x") ? sj["product_code"].str[2 .. $].to!uint32_t(16) : sj["product_code"].str.to!uint32_t; } catch (Exception) {}
                        try { if ("steps_per_rev" in sj) si.steps_per_rev = cast(uint32_t)sj["steps_per_rev"].integer; } catch (Exception) {}
                        try { if ("motor_current_ma" in sj) si.motor_current_ma = cast(uint16_t)sj["motor_current_ma"].integer; } catch (Exception) {}
                        try { if ("boot_gen" in sj)     si.boot_gen     = cast(uint32_t)sj["boot_gen"].integer; } catch (Exception) {}
                        try {
                            if ("name" in sj && sj["name"].type == JSONType.string) {
                                string nm = sj["name"].str;
                                size_t cl = nm.length < 63 ? nm.length : 63;
                                memcpy(si.name.ptr, nm.ptr, cl);
                                si.name[cl] = 0;
                            }
                        } catch (Exception) {}
                        matchedSlaves ~= si;
                    }
                }
            } catch (Exception) {}
            candInfos ~= CandidateProbeInfo(ifn, true, nLive);
            continue;
        }

        MechEcatSlaveInfo[MECH_ECAT_MAX_SLAVES] tmpSlaves;
        int hasCarrier = 0;
        char[256] errBuf = 0;
        int n = mech_ecat_scan_iface_ex(ifn.toStringz(), tmpSlaves.ptr, MECH_ECAT_MAX_SLAVES, &hasCarrier, errBuf.ptr, cast(int)errBuf.length);
        int sc = n > 0 ? n : 0;
        candInfos ~= CandidateProbeInfo(ifn, hasCarrier != 0, sc);
        if (sc > 0 && matchedSlaves.length == 0) {
            activeIface = ifn;
            int lim = sc < MECH_ECAT_MAX_SLAVES ? sc : MECH_ECAT_MAX_SLAVES;
            matchedSlaves = tmpSlaves[0 .. lim].dup;
        }
    }

    writeDiscoveryManifestJson(outPath, cfg, activeIface, hasLive, matchedSlaves, candInfos, skipped);
    JSONValue root = buildDiscoveryRootJson(cfg, activeIface, hasLive, matchedSlaves, candInfos, skipped);
    printf("%s\n", root.toString().toStringz());
    fflush(stdout);
    return 0;
}

void writeHardwareManifestJson(string path, const ref EcatConfig cfg, const MechEcatSlaveInfo[] slaves, int expectedWkc, string activeIface = "") {
    if (path.length == 0) return;
    try {
        string effIface = activeIface.length ? activeIface : cfg.iface;
        uint32_t effSteps = cfg.stepsPerRev;
        if (effSteps == 0 && slaves.length > 0 && slaves[0].steps_per_rev > 0) {
            effSteps = slaves[0].steps_per_rev;
        }
        JSONValue root = parseJSON("{}");
        root["subsystem"]            = JSONValue("ethercat");
        root["version"]              = JSONValue(MECH_ETHERCAT_VERSION);
        root["interface"]            = JSONValue(effIface);
        root["configured_interface"] = JSONValue(cfg.iface);
        root["cycle_us"]             = JSONValue(cast(long)cfg.cycleUs);
        root["motor_current_ma"]     = JSONValue(cast(long)cfg.motorCurrentMa);
        root["steps_per_rev"]        = JSONValue(cast(long)effSteps);
        root["expected_wkc"]         = JSONValue(cast(long)expectedWkc);

        JSONValue[] arr;
        foreach (idx, ref s; slaves) {
            arr ~= buildSlaveDiscoveryJson(idx, s);
        }
        root["slaves"] = JSONValue(arr);

        writeAtomicJsonNoFollow(path, root.toPrettyString() ~ "\n", octal!644);
    } catch (Exception) {}
}

// ============================================================================
// Deterministic @nogc nothrow Cyclic Master & CiA 402 DS402 Engine
// ============================================================================
pragma(inline, true)
bool ecatIsFinite(double x) nothrow @nogc pure {
    ulong bits = *cast(const(ulong)*)&x;
    return (bits & 0x7FF0_0000_0000_0000UL) != 0x7FF0_0000_0000_0000UL;
}

pragma(inline, true)
long safeCastDoubleToLong(double v) nothrow @nogc pure {
    if (!ecatIsFinite(v)) return 0L;
    if (v >= 4.5e18) return 4_500_000_000_000_000_000L;
    if (v <= -4.5e18) return -4_500_000_000_000_000_000L;
    return cast(long)v;
}

pragma(inline, true)
int32_t clampToInt32Pulses(double v) nothrow @nogc {
    if (!ecatIsFinite(v)) return 0;
    if (v >= 2_147_483_647.0) return int32_t.max;
    if (v <= -2_147_483_648.0) return int32_t.min;
    return cast(int32_t)llround(v);
}

pragma(inline, true)
int32_t clampToPosInt32Vel(double v, int32_t fallback = 2000) nothrow @nogc {
    if (!ecatIsFinite(v)) return fallback;
    double a = fabs(v);
    if (a < 1.0) return fallback;
    if (a >= 2_147_483_647.0) return int32_t.max;
    return cast(int32_t)llround(a);
}

pragma(inline, true)
uint32_t clampToUint32Profile(double v, uint32_t fallback = 20_000u) nothrow @nogc {
    if (!ecatIsFinite(v) || v < 1.0) return fallback;
    if (v >= 4_294_967_295.0) return uint32_t.max;
    return cast(uint32_t)llround(v);
}

pragma(inline, true)
private ShmVarSlot* slotPtr(MechShmLayout* shm, int idx) nothrow @nogc {
    return (idx >= 0 && idx < cast(int)MECH_MAX_GLOBALS) ? &shm.globals[idx] : null;
}

private void shmWriteSlotBool(ShmVarSlot* slot, bool val, ulong nowNs, ubyte qual = GVL_QUALITY_GOOD) nothrow @nogc {
    if (slot is null || atomicLoad!(MemoryOrder.acq)(slot.forced) != 0) return;
    long iv = val ? 1 : 0;
    bool same = (slot.int_val == iv && slot.quality == qual && slot.str_val[0] != 0);
    shmBeginSlotWrite(slot);
    slot.quality    = qual;
    slot.updated_ns = nowNs;
    if (!same) {
        slot.dirty   = 1;
        slot.int_val = iv;
        slot.num_val = val ? 1.0 : 0.0;
        shmCopyFixedStr(slot.str_val, val ? "true" : "false");
    }
    shmEndSlotWrite(slot);
}

private void shmWriteSlotInt(ShmVarSlot* slot, long val, ulong nowNs, ubyte qual = GVL_QUALITY_GOOD) nothrow @nogc {
    if (slot is null || atomicLoad!(MemoryOrder.acq)(slot.forced) != 0) return;
    bool same = (slot.int_val == val && slot.quality == qual && slot.str_val[0] != 0);
    char[48] tmp = 0;
    int n = same ? 0 : snprintf(tmp.ptr, tmp.length, "%lld", cast(long)val);
    shmBeginSlotWrite(slot);
    slot.quality    = qual;
    slot.updated_ns = nowNs;
    if (!same) {
        slot.dirty   = 1;
        slot.int_val = val;
        slot.num_val = cast(double)val;
        if (n > 0) shmCopyFixedStr(slot.str_val, tmp[0 .. cast(size_t)n]);
    }
    shmEndSlotWrite(slot);
}

private void shmWriteSlotFloat(ShmVarSlot* slot, double val, ulong nowNs, ubyte qual = GVL_QUALITY_GOOD) nothrow @nogc {
    if (slot is null || atomicLoad!(MemoryOrder.acq)(slot.forced) != 0) return;
    double cleanVal = ecatIsFinite(val) ? val : 0.0;
    long cleanInt   = safeCastDoubleToLong(cleanVal);
    bool same       = (slot.num_val == cleanVal && slot.int_val == cleanInt && slot.quality == qual && slot.str_val[0] != 0);
    char[48] tmp = 0;
    int n = same ? 0 : snprintf(tmp.ptr, tmp.length, "%.3f", cleanVal);
    shmBeginSlotWrite(slot);
    slot.quality    = qual;
    slot.updated_ns = nowNs;
    if (!same) {
        slot.dirty   = 1;
        slot.num_val = cleanVal;
        slot.int_val = cleanInt;
        if (n > 0) shmCopyFixedStr(slot.str_val, tmp[0 .. cast(size_t)n]);
    }
    shmEndSlotWrite(slot);
}

private void shmWriteDinMaskAndRaw(ShmVarSlot* slot, uint normDin6, uint32_t rawDin, ulong nowNs, ubyte qual = GVL_QUALITY_GOOD) nothrow @nogc {
    if (slot is null || atomicLoad!(MemoryOrder.acq)(slot.forced) != 0) return;
    long iv   = cast(long)normDin6;
    uint curAux = atomicLoad!(MemoryOrder.acq)(slot.aux_u32);
    bool same = (slot.int_val == iv && curAux == rawDin && slot.quality == qual && slot.str_val[0] != 0);
    char[48] tmp = 0;
    int n = same ? 0 : snprintf(tmp.ptr, tmp.length, "%lld", iv);
    shmBeginSlotWrite(slot);
    slot.quality    = qual;
    atomicStore!(MemoryOrder.rel)(slot.aux_u32, rawDin); /* Raw 32-bit CoE 0x60FD word exposed cleanly to --status */
    slot.updated_ns = nowNs;
    if (!same) {
        slot.dirty   = 1;
        slot.int_val = iv;
        slot.num_val = cast(double)normDin6;
        if (n > 0) shmCopyFixedStr(slot.str_val, tmp[0 .. cast(size_t)n]);
    }
    shmEndSlotWrite(slot);
}

private void shmWriteStatuswordAndModeDisp(ShmVarSlot* slot, uint16_t sw, int8_t modeDisp, ulong nowNs, ubyte qual = GVL_QUALITY_GOOD) nothrow @nogc {
    if (slot is null || atomicLoad!(MemoryOrder.acq)(slot.forced) != 0) return;
    long iv   = cast(long)sw;
    uint pad  = cast(uint)(cast(ubyte)modeDisp);
    uint curAux = atomicLoad!(MemoryOrder.acq)(slot.aux_u32);
    bool same = (slot.int_val == iv && curAux == pad && slot.quality == qual && slot.str_val[0] != 0);
    char[48] tmp = 0;
    int n = same ? 0 : snprintf(tmp.ptr, tmp.length, "%lld", iv);
    shmBeginSlotWrite(slot);
    slot.quality    = qual;
    atomicStore!(MemoryOrder.rel)(slot.aux_u32, pad); /* Live CoE 0x6061 Modes of Operation Display */
    slot.updated_ns = nowNs;
    if (!same) {
        slot.dirty   = 1;
        slot.int_val = iv;
        slot.num_val = cast(double)sw;
        if (n > 0) shmCopyFixedStr(slot.str_val, tmp[0 .. cast(size_t)n]);
    }
    shmEndSlotWrite(slot);
}

private void shmWriteReadyAndBootGen(ShmVarSlot* slot, bool val, uint32_t bootGen, ulong nowNs, ubyte qual = GVL_QUALITY_GOOD) nothrow @nogc {
    if (slot is null) return;
    uint curAux = atomicLoad!(MemoryOrder.acq)(slot.aux_u32);
    if (atomicLoad!(MemoryOrder.acq)(slot.forced) != 0) {
        /* IEC 60204-1: ALWAYS propagate boot_gen even if Ready boolean is forced in SHM */
        if (curAux != bootGen) {
            shmBeginSlotWrite(slot);
            atomicStore!(MemoryOrder.rel)(slot.aux_u32, bootGen);
            slot.updated_ns = nowNs;
            shmEndSlotWrite(slot);
        }
        return;
    }
    long iv   = val ? 1 : 0;
    bool same = (slot.int_val == iv && curAux == bootGen && slot.quality == qual && slot.str_val[0] != 0);
    shmBeginSlotWrite(slot);
    slot.quality    = qual;
    atomicStore!(MemoryOrder.rel)(slot.aux_u32, bootGen); /* Monotonic per-slave reboot generation for AxisSupervisor homing invalidation */
    slot.updated_ns = nowNs;
    if (!same) {
        slot.dirty   = 1;
        slot.int_val = iv;
        slot.num_val = val ? 1.0 : 0.0;
        shmCopyFixedStr(slot.str_val, val ? "true" : "false");
    }
    shmEndSlotWrite(slot);
}

private void shmWriteSlaveCountAndBusGen(ShmVarSlot* slot, int slaveCount, uint32_t disarmGen, ulong nowNs, ubyte qual = GVL_QUALITY_GOOD) nothrow @nogc {
    if (slot is null) return;
    uint curAux = atomicLoad!(MemoryOrder.acq)(slot.aux_u32);
    if (atomicLoad!(MemoryOrder.acq)(slot.forced) != 0) {
        if (curAux != disarmGen) {
            shmBeginSlotWrite(slot);
            atomicStore!(MemoryOrder.rel)(slot.aux_u32, disarmGen);
            slot.updated_ns = nowNs;
            shmEndSlotWrite(slot);
        }
        return;
    }
    long iv   = cast(long)slaveCount;
    bool same = (slot.int_val == iv && curAux == disarmGen && slot.quality == qual && slot.str_val[0] != 0);
    char[48] tmp = 0;
    int n = same ? 0 : snprintf(tmp.ptr, tmp.length, "%lld", iv);
    shmBeginSlotWrite(slot);
    slot.quality    = qual;
    atomicStore!(MemoryOrder.rel)(slot.aux_u32, disarmGen); /* Monotonic bus disarm/recovery generation for AxisSupervisor */
    slot.updated_ns = nowNs;
    if (!same) {
        slot.dirty   = 1;
        slot.int_val = iv;
        slot.num_val = cast(double)slaveCount;
        if (n > 0) shmCopyFixedStr(slot.str_val, tmp[0 .. cast(size_t)n]);
    }
    shmEndSlotWrite(slot);
}

private void shmMarkSlotStalePreserveVal(ShmVarSlot* slot, ulong nowNs) nothrow @nogc {
    if (slot is null || atomicLoad!(MemoryOrder.acq)(slot.forced) != 0) return;
    if (slot.quality == GVL_QUALITY_STALE) return;
    shmBeginSlotWrite(slot);
    slot.quality    = GVL_QUALITY_STALE;
    slot.dirty      = 1;
    slot.updated_ns = nowNs;
    shmEndSlotWrite(slot);
}

private void disarmAxisCmdSlots(MechShmLayout* shm, const(AxisSlots)* S, ulong nowNs) nothrow @nogc {
    if (shm is null || S is null) return;
    if (shmReadSlotBool(slotPtr(shm, S.enable)) != 0)   shmWriteSlotBool(slotPtr(shm, S.enable),   false, nowNs);
    if (shmReadSlotBool(slotPtr(shm, S.moveAbs)) != 0)  shmWriteSlotBool(slotPtr(shm, S.moveAbs),  false, nowNs);
    if (shmReadSlotBool(slotPtr(shm, S.jogFwd)) != 0)   shmWriteSlotBool(slotPtr(shm, S.jogFwd),   false, nowNs);
    if (shmReadSlotBool(slotPtr(shm, S.jogRev)) != 0)   shmWriteSlotBool(slotPtr(shm, S.jogRev),   false, nowNs);
    if (shmReadSlotBool(slotPtr(shm, S.home)) != 0)     shmWriteSlotBool(slotPtr(shm, S.home),     false, nowNs);
    if (shmReadSlotBool(slotPtr(shm, S.out1Cmd)) != 0)  shmWriteSlotBool(slotPtr(shm, S.out1Cmd),  false, nowNs);
    if (shmReadSlotBool(slotPtr(shm, S.out2Cmd)) != 0)  shmWriteSlotBool(slotPtr(shm, S.out2Cmd),  false, nowNs);
    if (shmReadSlotInt(slotPtr(shm, S.doutMask)) != 0)  shmWriteSlotInt(slotPtr(shm, S.doutMask),  0,     nowNs);
}

private bool shmSlotHasExactKey(const(ShmVarSlot)* slot, const(char)[] fam, const(char)[] shortName) nothrow @nogc {
    if (slot is null) return false;
    return shmAsciiEqualsCI(shmFixedCStrSlice(slot.family), fam) &&
           shmAsciiEqualsCI(shmFixedCStrSlice(slot.name), shortName);
}

private bool okMotionSlotIdx(const(MechShmLayout)* shm, uint count, int idx, const(char)[] shortNm) nothrow @nogc {
    if (idx < 0 || cast(uint)idx >= count) return false;
    return shmSlotHasExactKey(&shm.globals[idx], "MOTION", shortNm);
}

bool areMotionSlotsAligned(
    const(MechShmLayout)* shm,
    const ref EcatBusSlots busSlots,
    const ref AxisSlots[MECH_ECAT_MAX_SLAVES] axisSlots,
    int nAxes
) nothrow @nogc {
    if (shm is null) return false;
    if (shm.header.magic != MECH_SHM_MAGIC || shm.header.version_ != SHM_GVL_VERSION) return false;
    uint count = atomicLoad!(MemoryOrder.acq)(*cast(const shared(uint)*)&shm.header.num_globals);
    if (count == 0 || count > MECH_MAX_GLOBALS) return false;

    const(char)[] busSlice = activeEcatBusSlice();
    char[48] sBuf = 0;
    size_t lHb = formatMotionBusShortName(sBuf, busSlice, BUS_SUFFIX_HEARTBEAT);
    if (!okMotionSlotIdx(shm, count, busSlots.heartbeat, sBuf[0 .. lHb])) return false;
    size_t lBu = formatMotionBusShortName(sBuf, busSlice, BUS_SUFFIX_BUS_UP);
    if (!okMotionSlotIdx(shm, count, busSlots.busUp, sBuf[0 .. lBu])) return false;
    size_t lSc = formatMotionBusShortName(sBuf, busSlice, BUS_SUFFIX_SLAVE_COUNT);
    if (!okMotionSlotIdx(shm, count, busSlots.slaveCount, sBuf[0 .. lSc])) return false;
    size_t lWa = formatMotionBusShortName(sBuf, busSlice, BUS_SUFFIX_WKC_ACTUAL);
    if (!okMotionSlotIdx(shm, count, busSlots.wkcActual, sBuf[0 .. lWa])) return false;
    size_t lCj = formatMotionBusShortName(sBuf, busSlice, BUS_SUFFIX_CYCLE_JITTER_US);
    if (!okMotionSlotIdx(shm, count, busSlots.cycleJitterUs, sBuf[0 .. lCj])) return false;

    int checkAxes = nAxes > 0 ? nAxes : 1;
    for (int a = 0; a < checkAxes && a < MECH_ECAT_MAX_SLAVES; ++a) {
        size_t lEn  = formatBusAxisShortName(sBuf, busSlice, cast(uint)a, AXIS_SUFFIX_ENABLE);
        if (!okMotionSlotIdx(shm, count, axisSlots[a].enable, sBuf[0 .. lEn])) return false;
        size_t lTp  = formatBusAxisShortName(sBuf, busSlice, cast(uint)a, AXIS_SUFFIX_TARGET_POS);
        if (!okMotionSlotIdx(shm, count, axisSlots[a].targetPos, sBuf[0 .. lTp])) return false;
        size_t lSw  = formatBusAxisShortName(sBuf, busSlice, cast(uint)a, AXIS_SUFFIX_STATUSWORD);
        if (!okMotionSlotIdx(shm, count, axisSlots[a].statusword, sBuf[0 .. lSw])) return false;
        size_t lIn6 = formatBusAxisShortName(sBuf, busSlice, cast(uint)a, AXIS_SUFFIX_IN6);
        if (!okMotionSlotIdx(shm, count, axisSlots[a].in6, sBuf[0 .. lIn6])) return false;
        size_t lO1  = formatBusAxisShortName(sBuf, busSlice, cast(uint)a, AXIS_SUFFIX_OUT1);
        if (!okMotionSlotIdx(shm, count, axisSlots[a].out1, sBuf[0 .. lO1])) return false;
        size_t lO2  = formatBusAxisShortName(sBuf, busSlice, cast(uint)a, AXIS_SUFFIX_OUT2);
        if (!okMotionSlotIdx(shm, count, axisSlots[a].out2, sBuf[0 .. lO2])) return false;
    }
    return true;
}

/* Non-blocking @nogc 1 kHz SHM update used while fieldbus is offline or under supervisor recovery */
void stepOfflineEthercatCycle(
    MechShmLayout* shm,
    const ref EcatBusSlots busSlots,
    const ref AxisSlots[MECH_ECAT_MAX_SLAVES] axisSlots,
    int boundAxes,
    int activeSlaveCount,
    int expectedWkc,
    double jitterUs,
    ref long cycleSeq,
    out bool needRebindOut
) nothrow @nogc {
    needRebindOut = false;
    ulong nowNs = monoNs();
    cycleSeq++;

    int nAxes = boundAxes > 0 ? (boundAxes < MECH_ECAT_MAX_SLAVES ? boundAxes : MECH_ECAT_MAX_SLAVES) : 1;
    if (!areMotionSlotsAligned(shm, busSlots, axisSlots, nAxes)) {
        needRebindOut = true;
        return;
    }

    if (atomicLoad!(MemoryOrder.acq)(shm.header.sim_mode) != 0) {
        /* SIM_DRY_RUN active: yield virtual MOTION.* backplane to Mech-Studio stepSimBackplane */
        shmWriteSlotFloat(slotPtr(shm, busSlots.cycleJitterUs), jitterUs, nowNs, GVL_QUALITY_GOOD);
        return;
    }

    shmWriteSlotInt(slotPtr(shm, busSlots.heartbeat),          cycleSeq,                         nowNs, GVL_QUALITY_GOOD);
    shmWriteSlotBool(slotPtr(shm, busSlots.busUp),             false,                            nowNs, GVL_QUALITY_GOOD);
    shmWriteSlaveCountAndBusGen(slotPtr(shm, busSlots.slaveCount), activeSlaveCount, mech_ecat_get_bus_disarm_gen(), nowNs);
    shmWriteSlotInt(slotPtr(shm, busSlots.wkcExpected),        expectedWkc,                      nowNs, GVL_QUALITY_GOOD);
    shmWriteSlotInt(slotPtr(shm, busSlots.wkcActual),          0,                                nowNs, GVL_QUALITY_GOOD);
    shmWriteSlotFloat(slotPtr(shm, busSlots.cycleJitterUs),    jitterUs,                         nowNs, GVL_QUALITY_GOOD);

    for (int a = 0; a < nAxes; ++a) {
        const(AxisSlots)* S = &axisSlots[a];
        /* IEC 60204-1: never allow armed Enable, energized DOs, or queued triggers while bus is down */
        disarmAxisCmdSlots(shm, S, nowNs);

        shmWriteReadyAndBootGen(slotPtr(shm, S.ready), false, mech_ecat_get_slave_boot_gen(a), nowNs, GVL_QUALITY_STALE);
        shmWriteSlotBool(slotPtr(shm, S.enabled),       false, nowNs, GVL_QUALITY_STALE);
        shmWriteSlotBool(slotPtr(shm, S.fault),         true,  nowNs, GVL_QUALITY_GOOD);
        shmWriteSlotBool(slotPtr(shm, S.targetReached), false, nowNs, GVL_QUALITY_STALE);

        shmMarkSlotStalePreserveVal(slotPtr(shm, S.statusword), nowNs);
        shmMarkSlotStalePreserveVal(slotPtr(shm, S.errorCode),  nowNs);
        shmMarkSlotStalePreserveVal(slotPtr(shm, S.actualPos),  nowNs);
        shmMarkSlotStalePreserveVal(slotPtr(shm, S.actualVel),  nowNs);
        shmMarkSlotStalePreserveVal(slotPtr(shm, S.dinMask),    nowNs);
        shmMarkSlotStalePreserveVal(slotPtr(shm, S.in3),        nowNs);
        shmMarkSlotStalePreserveVal(slotPtr(shm, S.in4),        nowNs);
        shmMarkSlotStalePreserveVal(slotPtr(shm, S.in5),        nowNs);
        shmMarkSlotStalePreserveVal(slotPtr(shm, S.in6),        nowNs);
        shmWriteSlotBool(slotPtr(shm, S.out1),          false, nowNs, GVL_QUALITY_STALE);
        shmWriteSlotBool(slotPtr(shm, S.out2),          false, nowNs, GVL_QUALITY_STALE);
    }
}

/* Explicit safe shutdown helper invoked on SIGINT/SIGTERM/exit before mech_ecat_master_close() */
void quiesceAndMarkShmOfflineOnExit(
    MechShmLayout* shm,
    const ref EcatBusSlots busSlots,
    const ref AxisSlots[MECH_ECAT_MAX_SLAVES] axisSlots,
    ref MechCia402OutPdo[MECH_ECAT_MAX_SLAVES] outPdos,
    ref MechCia402InPdo[MECH_ECAT_MAX_SLAVES] inPdos,
    int boundAxes,
    int activeSlaveCount,
    bool sendSafeZeroPdo
) nothrow @nogc {
    int nSlaves = activeSlaveCount < MECH_ECAT_MAX_SLAVES ? activeSlaveCount : MECH_ECAT_MAX_SLAVES;
    if (sendSafeZeroPdo && nSlaves > 0) {
        for (int a = 0; a < nSlaves; ++a) {
            outPdos[a]             = MechCia402OutPdo.init;
            outPdos[a].controlword = CIA402_CW_DISABLE_VOLTAGE; /* 0x0000 */
            outPdos[a].mode_op     = CIA402_MODE_PV;
            outPdos[a].digital_out = 0;                         /* Safe DO de-energize */
        }
        mech_ecat_cycle_exchange(outPdos.ptr, inPdos.ptr, nSlaves);
    }
    mech_ecat_bump_bus_disarm_gen();

    if (shm is null) return;
    int nAxes = boundAxes > 0 ? (boundAxes < MECH_ECAT_MAX_SLAVES ? boundAxes : MECH_ECAT_MAX_SLAVES) : 1;
    if (!areMotionSlotsAligned(shm, busSlots, axisSlots, nAxes)) return;

    ulong nowNs = monoNs();
    shmWriteSlotBool(slotPtr(shm, busSlots.busUp),          false, nowNs, GVL_QUALITY_STALE);
    shmWriteSlaveCountAndBusGen(slotPtr(shm, busSlots.slaveCount), 0, mech_ecat_get_bus_disarm_gen(), nowNs, GVL_QUALITY_STALE);
    shmWriteSlotInt(slotPtr(shm, busSlots.wkcActual),       0,     nowNs, GVL_QUALITY_STALE);
    shmMarkSlotStalePreserveVal(slotPtr(shm, busSlots.heartbeat),     nowNs);
    shmMarkSlotStalePreserveVal(slotPtr(shm, busSlots.wkcExpected),   nowNs);
    shmMarkSlotStalePreserveVal(slotPtr(shm, busSlots.cycleJitterUs), nowNs);

    for (int a = 0; a < nAxes; ++a) {
        const(AxisSlots)* S = &axisSlots[a];
        disarmAxisCmdSlots(shm, S, nowNs);

        shmWriteReadyAndBootGen(slotPtr(shm, S.ready), false, mech_ecat_get_slave_boot_gen(a), nowNs, GVL_QUALITY_STALE);
        shmWriteSlotBool(slotPtr(shm, S.enabled),       false, nowNs, GVL_QUALITY_STALE);
        shmWriteSlotBool(slotPtr(shm, S.targetReached), false, nowNs, GVL_QUALITY_STALE);
        shmWriteSlotBool(slotPtr(shm, S.out1),          false, nowNs, GVL_QUALITY_STALE);
        shmWriteSlotBool(slotPtr(shm, S.out2),          false, nowNs, GVL_QUALITY_STALE);

        shmMarkSlotStalePreserveVal(slotPtr(shm, S.fault),      nowNs);
        shmMarkSlotStalePreserveVal(slotPtr(shm, S.statusword), nowNs);
        shmMarkSlotStalePreserveVal(slotPtr(shm, S.errorCode),  nowNs);
        shmMarkSlotStalePreserveVal(slotPtr(shm, S.actualPos),  nowNs);
        shmMarkSlotStalePreserveVal(slotPtr(shm, S.actualVel),  nowNs);
        shmMarkSlotStalePreserveVal(slotPtr(shm, S.dinMask),    nowNs);
        shmMarkSlotStalePreserveVal(slotPtr(shm, S.in3),        nowNs);
        shmMarkSlotStalePreserveVal(slotPtr(shm, S.in4),        nowNs);
        shmMarkSlotStalePreserveVal(slotPtr(shm, S.in5),        nowNs);
        shmMarkSlotStalePreserveVal(slotPtr(shm, S.in6),        nowNs);
    }
}

void stepEthercatMasterCycle(
    MechShmLayout* shm,
    const ref EcatBusSlots busSlots,
    const ref AxisSlots[MECH_ECAT_MAX_SLAVES] axisSlots,
    ref AxisRuntimeState[MECH_ECAT_MAX_SLAVES] rtState,
    ref MechCia402OutPdo[MECH_ECAT_MAX_SLAVES] outPdos,
    ref MechCia402InPdo[MECH_ECAT_MAX_SLAVES] inPdos,
    int slaveCount,
    int expectedWkc,
    ulong leaseTimeoutNs,
    double jitterUs,
    ref long cycleSeq,
    ref int wkcMissStreak,
    out bool needRebindOut,
    uint homingTimeoutCycles = 30_000u
) nothrow @nogc {
    needRebindOut = false;
    ulong nowNs = monoNs();
    cycleSeq++;

    int nAxes = slaveCount < MECH_ECAT_MAX_SLAVES ? slaveCount : MECH_ECAT_MAX_SLAVES;

    /* Guard against Mech-Studio restart / cartridge hydration shifting slot indices mid-run:
     * NEVER read or write misaligned SHM slots (prevents Out1->In6 cross-talk!). */
    if (!areMotionSlotsAligned(shm, busSlots, axisSlots, nAxes)) {
        needRebindOut = true;
        for (int a = 0; a < nAxes; ++a) {
            outPdos[a].mode_op     = CIA402_MODE_PV;
            outPdos[a].target_vel  = 0;
            outPdos[a].profile_vel = 20000u;
            outPdos[a].profile_acc = 50000u;
            outPdos[a].profile_dec = 50000u;
            outPdos[a].digital_out = 0;
            if (outPdos[a].controlword == 0) outPdos[a].controlword = CIA402_CW_SHUTDOWN;
        }
        int rawWkc = mech_ecat_cycle_exchange(outPdos.ptr, inPdos.ptr, nAxes);
        if (expectedWkc > 0 && rawWkc >= expectedWkc) {
            if (wkcMissStreak > 0 && wkcMissStreak < 3) {
                atomicOp!"+="(g_wkc_glitches, 1UL);
            }
            wkcMissStreak = 0;
        } else {
            wkcMissStreak++;
        }
        return;
    }

    /* Pre-Flight Virtual Backplane (SIM_MODE == 1):
     * Hold all physical CiA 402 drives strictly disarmed (controlword = 0x0000, digital_out = 0)
     * regardless of SHM Enable/Out1Cmd/MoveAbs, keep physical EtherCAT PDO exchange alive, and
     * arm bumpless reseed so returning to LIVE_HW never lunges physical servos. */
    if (atomicLoad!(MemoryOrder.acq)(shm.header.sim_mode) != 0) {
        for (int a = 0; a < nAxes; ++a) {
            outPdos[a]             = MechCia402OutPdo.init;
            outPdos[a].mode_op     = CIA402_MODE_PV;
            outPdos[a].controlword = CIA402_CW_DISABLE_VOLTAGE; /* 0x0000 */
            outPdos[a].target_vel  = 0;
            outPdos[a].target_pos  = inPdos[a].actual_pos;
            outPdos[a].profile_vel = 20_000u;
            outPdos[a].profile_acc = 50_000u;
            outPdos[a].profile_dec = 50_000u;
            outPdos[a].digital_out = 0;                         /* 0x60FE:01 = 0 */

            rtState[a].seq                       = AxisSeqState.IDLE_PV;
            rtState[a].seqCycles                 = 0;
            rtState[a].modeWaitCycles            = 0;
            rtState[a].retriggerWaitCycles       = 0;
            rtState[a].hasLatchedTargetPos       = false;
            rtState[a].pendingRetrigger          = false;
            rtState[a].switchedOnHoldCycles      = 0;
            rtState[a].faultResetHoldCycles      = 0;
            rtState[a].postFaultResetZeroPending = false;
            rtState[a].reseedTargetOnReconnect   = true;
            rtState[a].cspSynthActive            = false;
            rtState[a].cspMoveActive             = false;
            rtState[a].cspWasJogging             = false;
            rtState[a].cspVelCur                 = 0.0;
        }
        int simWkc = mech_ecat_cycle_exchange(outPdos.ptr, inPdos.ptr, nAxes);
        if (expectedWkc > 0 && simWkc >= expectedWkc) {
            if (wkcMissStreak > 0 && wkcMissStreak < 3) {
                atomicOp!"+="(g_wkc_glitches, 1UL);
            }
            wkcMissStreak = 0;
        } else {
            wkcMissStreak++;
        }
        shmWriteSlotFloat(slotPtr(shm, busSlots.cycleJitterUs), jitterUs, nowNs, GVL_QUALITY_GOOD);
        return;
    }

    /* Check Mech-Studio core SHM heartbeat lease if Mech-Studio has stamped engine_heartbeat_ns */
    ulong studioHbNs = atomicLoad!(MemoryOrder.acq)(*cast(const shared(ulong)*)&shm.header.engine_heartbeat_ns);
    bool studioStale = (studioHbNs > 0 && leaseTimeoutNs > 0 && nowNs > studioHbNs && (nowNs - studioHbNs) > leaseTimeoutNs);
    if (nAxes > 0 && studioStale && !rtState[0].wasStudioStale) {
        mech_ecat_bump_bus_disarm_gen();
    }

    for (int a = 0; a < nAxes; ++a) {
        const(AxisSlots)* S      = &axisSlots[a];
        AxisRuntimeState* R      = &rtState[a];
        MechCia402OutPdo* O      = &outPdos[a];
        const(MechCia402InPdo)* I = &inPdos[a];
        R.wasStudioStale         = studioStale;

        /* IEC 60204-1 Anti-Lunge Bumpless Reseed after bus recovery or SHM lease restore:
         * Force Enable = false and TargetPos = ActualPos before accepting new motion commands. */
        if (R.reseedTargetOnReconnect && !studioStale) {
            disarmAxisCmdSlots(shm, S, nowNs);
            double syncPos = cast(double)I.actual_pos;
            shmWriteSlotFloat(slotPtr(shm, S.targetPos), syncPos, nowNs);
            R.latchedTargetPos         = I.actual_pos;
            R.hasLatchedTargetPos      = false;
            R.pendingRetrigger         = false;
            R.seq                      = AxisSeqState.IDLE_PV;
            R.seqCycles                = 0;
            R.modeWaitCycles           = 0;
            R.retriggerWaitCycles      = 0;
            R.switchedOnHoldCycles     = 0;
            R.prevMoveAbs              = false;
            R.prevHome                 = false;
            R.reseedTargetOnReconnect  = false;
            R.cspSynthActive           = false;
            R.cspMoveActive            = false;
            R.cspWasJogging            = false;
            R.cspPosAccum              = syncPos;
            R.cspVelCur                = 0.0;
        }

        if (studioStale) {
            disarmAxisCmdSlots(shm, S, nowNs);
            R.latchedDout2            = 0;
            R.prevOut1Cmd             = false;
            R.prevOut2Cmd             = false;
            R.prevDoutMask            = 0;
            R.reseedTargetOnReconnect = true;
        }

        bool cmdEnable     = shmReadSlotBool(slotPtr(shm, S.enable)) != 0;
        bool cmdFaultReset = shmReadSlotBool(slotPtr(shm, S.faultReset)) != 0;
        bool cmdJogFwd     = shmReadSlotBool(slotPtr(shm, S.jogFwd)) != 0;
        bool cmdJogRev     = shmReadSlotBool(slotPtr(shm, S.jogRev)) != 0;
        bool cmdMoveAbs    = shmReadSlotBool(slotPtr(shm, S.moveAbs)) != 0;
        bool cmdHome       = shmReadSlotBool(slotPtr(shm, S.home)) != 0;
        bool cmdQuickStop  = shmReadSlotBool(slotPtr(shm, S.quickStop)) != 0;
        long reqMode       = shmReadSlotInt(slotPtr(shm, S.mode));
        double targetPosF  = shmReadSlotFloat(slotPtr(shm, S.targetPos));
        double jogVelF     = shmReadSlotFloat(slotPtr(shm, S.jogVel));
        double profVelF    = shmReadSlotFloat(slotPtr(shm, S.profileVel));
        double accelF      = shmReadSlotFloat(slotPtr(shm, S.accel));
        double decelF      = shmReadSlotFloat(slotPtr(shm, S.decel));

        /* Finite & non-zero dynamics guard: reject NaN/+-Inf and <=0 dynamics in both SHM and RxPDO */
        if (!ecatIsFinite(jogVelF) || jogVelF <= 0.0) {
            jogVelF = 2000.0;
            shmWriteSlotFloat(slotPtr(shm, S.jogVel), jogVelF, nowNs);
        }
        if (!ecatIsFinite(profVelF) || profVelF <= 0.0) {
            profVelF = 20000.0;
            shmWriteSlotFloat(slotPtr(shm, S.profileVel), profVelF, nowNs);
        }
        if (!ecatIsFinite(accelF) || accelF <= 0.0) {
            accelF = 50000.0;
            shmWriteSlotFloat(slotPtr(shm, S.accel), accelF, nowNs);
        }
        if (!ecatIsFinite(decelF) || decelF <= 0.0) {
            decelF = 50000.0;
            shmWriteSlotFloat(slotPtr(shm, S.decel), decelF, nowNs);
        }
        if (reqMode != CIA402_MODE_PP && reqMode != CIA402_MODE_PV && reqMode != CIA402_MODE_HM && reqMode != CIA402_MODE_CSP) {
            reqMode = CIA402_MODE_PV;
            shmWriteSlotInt(slotPtr(shm, S.mode), reqMode, nowNs);
        }

        /* Reject NaN / +-Inf targetPosF without driving axis to int32 limits; clamp finite targets to [int.min, int.max] */
        bool targetPosFinite = ecatIsFinite(targetPosF);
        int32_t curTargetPosI32;
        if (!targetPosFinite) {
            curTargetPosI32 = R.hasLatchedTargetPos ? R.latchedTargetPos : I.actual_pos;
            shmWriteSlotFloat(slotPtr(shm, S.targetPos), cast(double)curTargetPosI32, nowNs);
        } else {
            curTargetPosI32 = clampToInt32Pulses(targetPosF);
        }

        /* Bidirectional sync between Out1Cmd/Out2Cmd booleans and DoutMask integer */
        bool curO1   = shmReadSlotBool(slotPtr(shm, S.out1Cmd)) != 0;
        bool curO2   = shmReadSlotBool(slotPtr(shm, S.out2Cmd)) != 0;
        uint curMask = cast(uint)shmReadSlotInt(slotPtr(shm, S.doutMask));
        uint lowMask = ((curMask >> 16) & 0x03u) | (curMask & 0x03u);
        if (!R.hasDoutInit) {
            uint initD = lowMask | (curO1 ? 0x01u : 0u) | (curO2 ? 0x02u : 0u);
            R.latchedDout2 = initD & 0x03u;
            R.prevOut1Cmd  = (R.latchedDout2 & 0x01u) != 0;
            R.prevOut2Cmd  = (R.latchedDout2 & 0x02u) != 0;
            R.prevDoutMask = curMask;
            R.hasDoutInit  = true;
        } else if (curO1 != R.prevOut1Cmd || curO2 != R.prevOut2Cmd) {
            R.latchedDout2 = (curO1 ? 0x01u : 0u) | (curO2 ? 0x02u : 0u);
            R.prevOut1Cmd  = curO1;
            R.prevOut2Cmd  = curO2;
            R.prevDoutMask = R.latchedDout2;
            shmWriteSlotInt(slotPtr(shm, S.doutMask), cast(long)R.latchedDout2, nowNs);
        } else if (curMask != R.prevDoutMask) {
            R.latchedDout2 = lowMask;
            R.prevDoutMask = curMask;
            R.prevOut1Cmd  = (R.latchedDout2 & 0x01u) != 0;
            R.prevOut2Cmd  = (R.latchedDout2 & 0x02u) != 0;
            shmWriteSlotBool(slotPtr(shm, S.out1Cmd), R.prevOut1Cmd, nowNs);
            shmWriteSlotBool(slotPtr(shm, S.out2Cmd), R.prevOut2Cmd, nowNs);
        }

        uint16_t sw            = I.statusword;
        uint16_t swStd         = sw & CIA402_SW_MASK_STD;
        bool swFaultReaction   = (sw & CIA402_SW_MASK_NOT_READY) == CIA402_SW_FAULT_REACTION_ACTIVE;
        bool swFaultLatched    = (sw & CIA402_SW_MASK_NOT_READY) == CIA402_SW_FAULT_LATCHED;
        bool swQuickStopActive = swStd == CIA402_SW_QUICK_STOP_ACTIVE;

        /* Do NOT consume FaultReset rising edge while drive is still ramping down in 0x000F (Fault Reaction Active) */
        bool frRising = !swFaultReaction && cmdFaultReset && !R.prevFaultReset;
        if (!swFaultReaction) {
            R.prevFaultReset = cmdFaultReset;
        }
        if (frRising) {
            R.handshakeFault     = false;
            R.handshakeErrorCode = 0;
            if (swFaultLatched) {
                R.faultResetHoldCycles     = 10;
                R.postFaultResetZeroPending = true;
            }
        }

        bool moveRising = targetPosFinite && cmdMoveAbs && !R.prevMoveAbs;
        bool homeRising = cmdHome && !R.prevHome;
        R.prevMoveAbs   = cmdMoveAbs;
        R.prevHome      = cmdHome;

        bool jogActive = (cmdJogFwd && !cmdJogRev) || (cmdJogRev && !cmdJogFwd);
        bool explicitPvSwitch = (R.prevReqMode == CIA402_MODE_PP && reqMode == CIA402_MODE_PV && !moveRising);
        R.prevReqMode = reqMode;

        if (jogActive || cmdQuickStop || explicitPvSwitch) {
            R.seq                 = AxisSeqState.IDLE_PV;
            R.seqCycles           = 0;
            R.modeWaitCycles      = 0;
            R.retriggerWaitCycles = 0;
            R.hasLatchedTargetPos = false;
            R.pendingRetrigger    = false;
            R.cspMoveActive       = false;
        } else if (!R.handshakeFault && homeRising) {
            R.seq                 = AxisSeqState.HM_WAIT_MODE;
            R.seqCycles           = 0;
            R.modeWaitCycles      = 0;
            R.retriggerWaitCycles = 0;
            R.hasLatchedTargetPos = false;
            R.pendingRetrigger    = false;
            R.cspMoveActive       = false;
        } else if (!R.handshakeFault && (R.cspSynthActive || reqMode == CIA402_MODE_CSP) && swStd == CIA402_SW_OPERATION_ENABLED) {
            /* CSP drive (0x6061 == 8 or Mode == 8): trigger deterministic 1 kHz trapezoidal CSP ramp */
            if (!R.cspSynthActive) {
                R.cspSynthActive      = true;
                R.cspPosAccum         = cast(double)I.actual_pos;
                R.cspVelCur           = 0.0;
                R.latchedTargetPos    = I.actual_pos;
                R.hasLatchedTargetPos = true;
            }
            if (moveRising || (targetPosFinite && (reqMode == CIA402_MODE_PP || reqMode == CIA402_MODE_CSP) && (!R.hasLatchedTargetPos || curTargetPosI32 != R.latchedTargetPos))) {
                R.latchedTargetPos    = curTargetPosI32;
                R.hasLatchedTargetPos = true;
                R.cspMoveActive       = true;
                R.seq                 = AxisSeqState.IDLE_PV;
            }
        } else if (!R.handshakeFault && moveRising && reqMode != CIA402_MODE_CSP) {
            if (R.seq == AxisSeqState.PP_MOVING || R.seq == AxisSeqState.PP_WAIT_ACK) {
                /* Already in PP: request immediate Bit-4 + Bit-5 retrigger once prior Bit-12 ack clears */
                R.pendingRetrigger = true;
            } else {
                R.latchedTargetPos    = curTargetPosI32;
                R.hasLatchedTargetPos = false;
                R.pendingRetrigger    = true;
                R.seq                 = AxisSeqState.PP_WAIT_MODE;
                R.seqCycles           = 0;
                R.modeWaitCycles      = 0;
                R.retriggerWaitCycles = 0;
            }
        } else if (!R.handshakeFault && targetPosFinite && reqMode == CIA402_MODE_PP && R.seq == AxisSeqState.IDLE_PV) {
            /* Declarative Setpoint-Chasing (AxisSupervisor Mode == PositionChase): enter PP without MoveAbs boilerplate */
            R.latchedTargetPos    = curTargetPosI32;
            R.hasLatchedTargetPos = false;
            R.pendingRetrigger    = true;
            R.seq                 = AxisSeqState.PP_WAIT_MODE;
            R.seqCycles           = 0;
            R.modeWaitCycles      = 0;
            R.retriggerWaitCycles = 0;
        }

        /* Pack physical digital outputs (both bit0..1 and ECR60 manufacturer bits 16..17) */
        O.digital_out = ((R.latchedDout2 & 0x03u) | ((R.latchedDout2 & 0x03u) << 16));

        O.target_pos = (R.seq == AxisSeqState.PP_WAIT_MODE ||
                        R.seq == AxisSeqState.PP_WAIT_ACK  ||
                        R.seq == AxisSeqState.PP_MOVING)
            ? R.latchedTargetPos
            : curTargetPosI32;
        O.profile_vel = clampToUint32Profile(profVelF, 20_000u);
        O.profile_acc = clampToUint32Profile(accelF,   50_000u);
        O.profile_dec = clampToUint32Profile(decelF,   50_000u);

        /* Always drive a valid non-zero CoE 0x6060 mode on EVERY cycle (ECR60 rejects enable when 0x6060 == 0!) */
        if (jogActive) {
            O.mode_op = CIA402_MODE_PV;
        } else if (R.seq == AxisSeqState.HM_WAIT_MODE || R.seq == AxisSeqState.HM_WAIT_ACK) {
            O.mode_op = CIA402_MODE_HM;
        } else if (R.seq == AxisSeqState.PP_WAIT_MODE || R.seq == AxisSeqState.PP_WAIT_ACK || R.seq == AxisSeqState.PP_MOVING) {
            O.mode_op = CIA402_MODE_PP;
        } else if (reqMode == CIA402_MODE_CSP) {
            O.mode_op = CIA402_MODE_CSP;
        } else {
            O.mode_op = CIA402_MODE_PV;
        }

        if (!swFaultLatched && R.faultResetHoldCycles > 0) {
            /* Drive exited 0x0008 early -> stop holding 0x0080 immediately */
            R.faultResetHoldCycles = 0;
        }

        if (studioStale || wkcMissStreak >= 3) {
            /* Dead-man disarm on SHM heartbeat expiry or persistent EtherCAT WKC loss:
             * de-energize BOTH motor torque (0x0000) AND physical DOs (0x60FE:01 = 0)! */
            O.mode_op                   = CIA402_MODE_PV;
            O.controlword               = CIA402_CW_DISABLE_VOLTAGE;
            O.target_vel                = 0;
            O.digital_out               = 0;
            R.seq                       = AxisSeqState.IDLE_PV;
            R.seqCycles                 = 0;
            R.modeWaitCycles            = 0;
            R.retriggerWaitCycles       = 0;
            R.hasLatchedTargetPos       = false;
            R.pendingRetrigger          = false;
            R.switchedOnHoldCycles      = 0;
            R.faultResetHoldCycles      = 0;
            R.postFaultResetZeroPending = false;
            R.cspSynthActive            = false;
            R.cspMoveActive             = false;
            R.cspWasJogging             = false;
            R.cspVelCur                 = 0.0;
        } else if (swFaultReaction) {
            /* CiA 402 Fault Reaction Active (0x000F): NEVER send 0x0000 (Disable Voltage) or 0x0080!
             * Keep Voltage Enabled + Quick Stop high (0x0006) while drive completes 0x605E decel ramp to 0x0008. */
            O.mode_op                   = (I.mode_disp != 0) ? I.mode_disp : CIA402_MODE_PV;
            O.controlword               = CIA402_CW_SHUTDOWN;
            O.target_vel                = 0;
            R.seq                       = AxisSeqState.IDLE_PV;
            R.seqCycles                 = 0;
            R.modeWaitCycles            = 0;
            R.retriggerWaitCycles       = 0;
            R.hasLatchedTargetPos       = false;
            R.pendingRetrigger          = false;
            R.switchedOnHoldCycles      = 0;
            R.faultResetHoldCycles      = 0;
            R.postFaultResetZeroPending = false;
            R.cspSynthActive            = false;
            R.cspMoveActive             = false;
            R.cspWasJogging             = false;
            R.cspVelCur                 = 0.0;
        } else if (swFaultLatched) {
            O.mode_op              = CIA402_MODE_PV;
            O.target_vel           = 0;
            R.seq                  = AxisSeqState.IDLE_PV;
            R.seqCycles            = 0;
            R.modeWaitCycles       = 0;
            R.retriggerWaitCycles  = 0;
            R.hasLatchedTargetPos  = false;
            R.pendingRetrigger     = false;
            R.switchedOnHoldCycles = 0;
            R.cspSynthActive       = false;
            R.cspMoveActive        = false;
            R.cspWasJogging        = false;
            R.cspVelCur            = 0.0;
            if (R.faultResetHoldCycles > 0) {
                O.controlword = CIA402_CW_FAULT_RESET;
                R.faultResetHoldCycles--;
            } else {
                O.controlword = CIA402_CW_DISABLE_VOLTAGE;
            }
        } else if (R.postFaultResetZeroPending) {
            /* Explicit 1-cycle 0x0000 after 0x0080 clears Fault before stepping into 0x0006 Shutdown */
            R.postFaultResetZeroPending = false;
            O.mode_op                   = CIA402_MODE_PV;
            O.controlword               = CIA402_CW_DISABLE_VOLTAGE;
            O.target_vel                = 0;
            R.switchedOnHoldCycles      = 0;
            R.cspSynthActive            = false;
            R.cspMoveActive             = false;
            R.cspWasJogging             = false;
            R.cspVelCur                 = 0.0;
        } else if (R.handshakeFault || !cmdEnable) {
            O.mode_op              = CIA402_MODE_PV;
            O.controlword          = CIA402_CW_SHUTDOWN; /* 0x0006 -> Ready to Switch On (0x1231) */
            O.target_vel           = 0;
            R.seq                  = AxisSeqState.IDLE_PV;
            R.seqCycles            = 0;
            R.modeWaitCycles       = 0;
            R.retriggerWaitCycles  = 0;
            R.hasLatchedTargetPos  = false;
            R.pendingRetrigger     = false;
            R.switchedOnHoldCycles = 0;
            R.cspSynthActive       = false;
            R.cspMoveActive        = false;
            R.cspWasJogging        = false;
            R.cspVelCur            = 0.0;
        } else if (swQuickStopActive) {
            /* CiA 402 Quick Stop Active (0x0007): hold 0x0002 until QuickStop command clears and axis stops */
            O.mode_op              = (I.mode_disp != 0) ? I.mode_disp : CIA402_MODE_PV;
            O.target_vel           = 0;
            R.hasLatchedTargetPos  = false;
            R.pendingRetrigger     = false;
            R.switchedOnHoldCycles = 0;
            R.cspSynthActive       = false;
            R.cspMoveActive        = false;
            R.cspWasJogging        = false;
            R.cspVelCur            = 0.0;
            if (cmdQuickStop || I.actual_vel != 0) {
                O.controlword = CIA402_CW_QUICK_STOP;
            } else {
                O.controlword = CIA402_CW_SHUTDOWN;
            }
        } else if (cmdQuickStop && swStd != CIA402_SW_OPERATION_ENABLED) {
            O.mode_op              = CIA402_MODE_PV;
            O.controlword          = CIA402_CW_SHUTDOWN;
            O.target_vel           = 0;
            R.hasLatchedTargetPos  = false;
            R.pendingRetrigger     = false;
            R.switchedOnHoldCycles = 0;
            R.cspSynthActive       = false;
            R.cspMoveActive        = false;
            R.cspWasJogging        = false;
            R.cspVelCur            = 0.0;
        } else {
            /* Staged DS402 enable sequence:
             *   0x0006 -> wait (sw & 0x006F)==0x0021 -> 0x0007 -> hold >=2 cycles in 0x0023 & mode_disp==mode_op -> 0x000F */
            if ((sw & CIA402_SW_MASK_NOT_READY) == CIA402_SW_SWITCH_ON_DISABLED) {
                O.controlword          = CIA402_CW_SHUTDOWN;
                O.target_vel           = 0;
                R.switchedOnHoldCycles = 0;
            } else if (swStd == CIA402_SW_READY_TO_SWITCH_ON) {
                O.controlword          = CIA402_CW_SWITCH_ON;
                O.target_vel           = 0;
                R.switchedOnHoldCycles = 0;
            } else if (swStd == CIA402_SW_SWITCHED_ON) {
                R.switchedOnHoldCycles++;
                O.target_vel = 0;
                bool modeMatched = (I.mode_disp == 0) || (I.mode_disp == O.mode_op);
                if (!modeMatched && R.switchedOnHoldCycles > 6 && I.mode_disp == CIA402_MODE_CSP) {
                    /* CSP-locked drive (e.g. Rtelligent ECR60 rev 0x0202 where 0x6061 stays 8):
                     * engage deterministic 1 kHz host CSP trajectory synthesis with bumpless TargetPos = ActualPos! */
                    R.cspSynthActive      = true;
                    R.cspMoveActive       = false;
                    R.cspWasJogging       = false;
                    R.cspPosAccum         = cast(double)I.actual_pos;
                    R.cspVelCur           = 0.0;
                    R.latchedTargetPos    = I.actual_pos;
                    R.hasLatchedTargetPos = true;
                    O.mode_op             = CIA402_MODE_CSP;
                    O.target_pos          = I.actual_pos;
                    O.controlword         = CIA402_CW_ENABLE_OPERATION;
                } else if (R.switchedOnHoldCycles <= 2 || !modeMatched) {
                    /* Hold 0x0007 in Switched On (0x0023) for >= 2 PDO cycles and until 0x6061 matches 0x6060 */
                    O.controlword = CIA402_CW_SWITCH_ON;
                } else {
                    if (O.mode_op == CIA402_MODE_CSP || I.mode_disp == CIA402_MODE_CSP) {
                        R.cspSynthActive      = true;
                        R.cspMoveActive       = false;
                        R.cspWasJogging       = false;
                        R.cspPosAccum         = cast(double)I.actual_pos;
                        R.cspVelCur           = 0.0;
                        R.latchedTargetPos    = I.actual_pos;
                        R.hasLatchedTargetPos = true;
                        O.target_pos          = I.actual_pos;
                    }
                    O.controlword = CIA402_CW_ENABLE_OPERATION;
                }
            } else if (swStd == CIA402_SW_OPERATION_ENABLED) {
                int32_t jv = clampToPosInt32Vel(jogVelF, 2000);

                if (cmdQuickStop) {
                    /* CiA 402 Quick Stop (0x0002): command immediate drive Quick Stop ramp -> 0x0007 */
                    O.mode_op              = (I.mode_disp != 0) ? I.mode_disp : CIA402_MODE_PV;
                    O.target_vel           = 0;
                    O.controlword          = CIA402_CW_QUICK_STOP;
                    R.switchedOnHoldCycles = 0;
                } else if ((R.cspSynthActive || reqMode == CIA402_MODE_CSP) &&
                           R.seq != AxisSeqState.HM_WAIT_MODE && R.seq != AxisSeqState.HM_WAIT_ACK) {
                    /* Deterministic 1 kHz (@nogc nothrow) host-side CSP trajectory generator */
                    if (!R.cspSynthActive) {
                        R.cspSynthActive      = true;
                        R.cspPosAccum         = cast(double)I.actual_pos;
                        R.cspVelCur           = 0.0;
                        R.latchedTargetPos    = I.actual_pos;
                        R.hasLatchedTargetPos = true;
                    }
                    O.mode_op     = CIA402_MODE_CSP;
                    O.target_vel  = 0;
                    O.controlword = CIA402_CW_ENABLE_OPERATION;
                    enum double kDt = 0.001;
                    if (jogActive) {
                        R.cspMoveActive = false;
                        R.cspWasJogging = true;
                        double vTarget  = cmdJogFwd ? cast(double)jv : -cast(double)jv;
                        double rate     = (fabs(vTarget) > fabs(R.cspVelCur) ? accelF : decelF) * kDt;
                        if (vTarget > R.cspVelCur + rate) R.cspVelCur += rate;
                        else if (vTarget < R.cspVelCur - rate) R.cspVelCur -= rate;
                        else R.cspVelCur = vTarget;
                        R.cspPosAccum += R.cspVelCur * kDt;
                    } else if (R.cspMoveActive) {
                        R.cspWasJogging = false;
                        double rem      = cast(double)R.latchedTargetPos - R.cspPosAccum;
                        double absRem   = fabs(rem);
                        double dvDecel  = decelF * kDt;
                        if (absRem <= 0.5 && fabs(R.cspVelCur) <= (dvDecel + 500.0)) {
                            R.cspPosAccum   = cast(double)R.latchedTargetPos;
                            R.cspVelCur     = 0.0;
                            R.cspMoveActive = false;
                        } else {
                            double vBrake  = sqrt(2.0 * decelF * absRem);
                            double vFloor  = dvDecel < 200.0 ? 200.0 : dvDecel;
                            if (vBrake < vFloor) vBrake = vFloor;
                            double vCap    = profVelF < vBrake ? profVelF : vBrake;
                            double vTarget = rem >= 0.0 ? vCap : -vCap;
                            double rate    = (fabs(vTarget) > fabs(R.cspVelCur) ? accelF : decelF) * kDt;
                            if (vTarget > R.cspVelCur + rate) R.cspVelCur += rate;
                            else if (vTarget < R.cspVelCur - rate) R.cspVelCur -= rate;
                            else R.cspVelCur = vTarget;
                            double stepP = R.cspVelCur * kDt;
                            if ((rem >= 0.0 && stepP >= rem) || (rem < 0.0 && stepP <= rem)) {
                                R.cspPosAccum   = cast(double)R.latchedTargetPos;
                                R.cspVelCur     = 0.0;
                                R.cspMoveActive = false;
                            } else {
                                R.cspPosAccum += stepP;
                            }
                        }
                    } else {
                        double rate = decelF * kDt;
                        if (R.cspVelCur > rate) {
                            R.cspVelCur -= rate;
                            R.cspPosAccum += R.cspVelCur * kDt;
                        } else if (R.cspVelCur < -rate) {
                            R.cspVelCur += rate;
                            R.cspPosAccum += R.cspVelCur * kDt;
                        } else {
                            R.cspVelCur = 0.0;
                            if (R.cspWasJogging) {
                                R.cspWasJogging    = false;
                                int32_t settledPos = clampToInt32Pulses(R.cspPosAccum);
                                R.latchedTargetPos = settledPos;
                                shmWriteSlotFloat(slotPtr(shm, S.targetPos), cast(double)settledPos, nowNs);
                            }
                        }
                    }
                    O.target_pos = clampToInt32Pulses(R.cspPosAccum);
                } else if (jogActive) {
                    /* Jog in PV (3): wait until 0x6061 == 3 before driving ±JogVel */
                    O.mode_op     = CIA402_MODE_PV;
                    O.target_vel  = (I.mode_disp == CIA402_MODE_PV) ? (cmdJogFwd ? jv : -jv) : 0;
                    O.controlword = CIA402_CW_ENABLE_OPERATION;
                } else if (R.seq == AxisSeqState.HM_WAIT_MODE) {
                    /* Homing (Mode 6): wait until 0x6061 == 6 for >= 2 cycles with Bit 4 = 0 */
                    O.mode_op     = CIA402_MODE_HM;
                    O.target_vel  = 0;
                    O.controlword = CIA402_CW_ENABLE_OPERATION;
                    R.modeWaitCycles++;
                    if (I.mode_disp == CIA402_MODE_HM && (sw & CIA402_SW_BIT_HOMING_ERROR) != 0) {
                        R.seq                = AxisSeqState.IDLE_PV;
                        R.seqCycles          = 0;
                        R.modeWaitCycles     = 0;
                        R.handshakeFault     = true;
                        R.handshakeErrorCode = MECH_ECAT_ERR_HM_HANDSHAKE;
                        O.mode_op            = CIA402_MODE_PV;
                        O.controlword        = CIA402_CW_SHUTDOWN;
                    } else {
                        if (I.mode_disp == CIA402_MODE_HM) {
                            R.seqCycles++;
                        } else {
                            R.seqCycles = 0;
                        }
                        if (R.seqCycles >= 2) {
                            R.seq         = AxisSeqState.HM_WAIT_ACK;
                            R.seqCycles   = 0;
                            O.controlword = cast(uint16_t)(CIA402_CW_ENABLE_OPERATION | CIA402_CW_BIT_NEW_SETPOINT); /* 0x001F */
                        } else if (R.modeWaitCycles >= 50) {
                            R.seq                = AxisSeqState.IDLE_PV;
                            R.seqCycles          = 0;
                            R.modeWaitCycles     = 0;
                            R.handshakeFault     = true;
                            R.handshakeErrorCode = MECH_ECAT_ERR_HM_HANDSHAKE;
                            O.mode_op            = CIA402_MODE_PV;
                            O.controlword        = CIA402_CW_SHUTDOWN;
                        }
                    }
                } else if (R.seq == AxisSeqState.HM_WAIT_ACK) {
                    O.mode_op    = CIA402_MODE_HM;
                    O.target_vel = 0;
                    /* CiA 402 Homing completion requires Bit 12 (0x1000 Homing Attained) AND Bit 10 (0x0400 Target Reached)
                     * while Bit 13 (0x2000 Homing Error) is clear. */
                    enum uint16_t HM_SETTLED_MASK = cast(uint16_t)(CIA402_SW_BIT_SETPOINT_ACK | CIA402_SW_BIT_TARGET_REACHED);
                    bool hmErr = (I.mode_disp == CIA402_MODE_HM) && ((sw & CIA402_SW_BIT_HOMING_ERROR) != 0);
                    bool hmAck = (I.mode_disp == CIA402_MODE_HM) && !hmErr && ((sw & HM_SETTLED_MASK) == HM_SETTLED_MASK);
                    uint hmCap = homingTimeoutCycles > 0 ? homingTimeoutCycles : 30_000u;
                    if (hmErr || cast(uint)R.seqCycles >= hmCap) {
                        R.seq                 = AxisSeqState.IDLE_PV;
                        R.seqCycles           = 0;
                        R.modeWaitCycles      = 0;
                        R.hasLatchedTargetPos = false;
                        R.pendingRetrigger    = false;
                        R.handshakeFault      = true;
                        R.handshakeErrorCode  = MECH_ECAT_ERR_HM_HANDSHAKE;
                        O.mode_op             = CIA402_MODE_PV;
                        O.controlword         = CIA402_CW_SHUTDOWN;
                    } else if (hmAck) {
                        /* Homing Attained: sync TargetPos = ActualPos bumplessly in SHM & PDO */
                        shmWriteSlotFloat(slotPtr(shm, S.targetPos), cast(double)I.actual_pos, nowNs);
                        R.seq                 = AxisSeqState.IDLE_PV;
                        R.seqCycles           = 0;
                        R.modeWaitCycles      = 0;
                        R.latchedTargetPos    = I.actual_pos;
                        R.hasLatchedTargetPos = false;
                        R.pendingRetrigger    = false;
                        R.cspPosAccum         = cast(double)I.actual_pos;
                        R.cspVelCur           = 0.0;
                        R.cspMoveActive       = false;
                        O.target_pos          = I.actual_pos;
                        O.mode_op             = R.cspSynthActive ? CIA402_MODE_CSP : CIA402_MODE_PV;
                        O.controlword         = CIA402_CW_ENABLE_OPERATION; /* 0x000F */
                    } else {
                        R.seqCycles++;
                        O.controlword = cast(uint16_t)(CIA402_CW_ENABLE_OPERATION | CIA402_CW_BIT_NEW_SETPOINT); /* 0x001F */
                    }
                } else if (R.seq == AxisSeqState.PP_WAIT_MODE) {
                    /* Profile Position Stage 1: hold 0x6060=1 and 0x6040=0x000F (Bit 4=0) until 0x6061==1 for >= 2 cycles
                     * and Statusword Bit 12 (0x1000) is clear before asserting Bit 4 + Bit 5 (0x003F). */
                    O.mode_op     = CIA402_MODE_PP;
                    O.target_vel  = 0;
                    O.target_pos  = curTargetPosI32;
                    O.controlword = CIA402_CW_ENABLE_OPERATION; /* 0x000F */
                    R.modeWaitCycles++;
                    if (I.mode_disp == CIA402_MODE_PP && (sw & CIA402_SW_BIT_SETPOINT_ACK) == 0) {
                        R.seqCycles++;
                    } else {
                        R.seqCycles = 0;
                    }
                    if (R.seqCycles >= 2) {
                        R.latchedTargetPos    = curTargetPosI32;
                        R.hasLatchedTargetPos = true;
                        R.pendingRetrigger    = false;
                        O.target_pos          = R.latchedTargetPos;
                        R.seq                 = AxisSeqState.PP_WAIT_ACK;
                        R.seqCycles           = 0;
                        R.retriggerWaitCycles = 0;
                        /* Stage 2: assert Bit 4 (New set-point) + Bit 5 (Change set immediately) = 0x003F */
                        O.controlword = cast(uint16_t)(CIA402_CW_ENABLE_OPERATION | CIA402_CW_BIT_NEW_SETPOINT | CIA402_CW_BIT_CHANGE_IMMED);
                    } else if (R.modeWaitCycles >= 50) {
                        /* Timeout waiting for 0x6061==1 or Bit 12 clear: clear Bit 4 and fault instead of faking PP_MOVING */
                        R.seq                 = AxisSeqState.IDLE_PV;
                        R.seqCycles           = 0;
                        R.modeWaitCycles      = 0;
                        R.hasLatchedTargetPos = false;
                        R.pendingRetrigger    = false;
                        R.handshakeFault      = true;
                        R.handshakeErrorCode  = MECH_ECAT_ERR_PP_HANDSHAKE;
                        O.mode_op             = CIA402_MODE_PV;
                        O.controlword         = CIA402_CW_SHUTDOWN;
                    }
                } else if (R.seq == AxisSeqState.PP_WAIT_ACK) {
                    /* Profile Position Stage 3: hold 0x003F until Bit 12 (Set-point ack, 0x1000); fault if unacknowledged after 15 cycles */
                    O.mode_op    = CIA402_MODE_PP;
                    O.target_vel = 0;
                    bool spAck = (I.mode_disp == CIA402_MODE_PP) && ((sw & CIA402_SW_BIT_SETPOINT_ACK) != 0);
                    if (spAck) {
                        R.seq                 = AxisSeqState.PP_MOVING;
                        R.seqCycles           = 0;
                        R.modeWaitCycles      = 0;
                        R.retriggerWaitCycles = 0;
                        O.controlword         = CIA402_CW_ENABLE_OPERATION; /* Clear Bit 4 back to 0x000F while staying in PP (1)! */
                    } else if (R.seqCycles >= 15) {
                        R.seq                 = AxisSeqState.IDLE_PV;
                        R.seqCycles           = 0;
                        R.modeWaitCycles      = 0;
                        R.hasLatchedTargetPos = false;
                        R.pendingRetrigger    = false;
                        R.handshakeFault      = true;
                        R.handshakeErrorCode  = MECH_ECAT_ERR_PP_HANDSHAKE;
                        O.mode_op             = CIA402_MODE_PV;
                        O.controlword         = CIA402_CW_SHUTDOWN;
                    } else {
                        R.seqCycles++;
                        O.controlword = cast(uint16_t)(CIA402_CW_ENABLE_OPERATION | CIA402_CW_BIT_NEW_SETPOINT | CIA402_CW_BIT_CHANGE_IMMED);
                    }
                } else if (R.seq == AxisSeqState.PP_MOVING) {
                    /* Seamless Mid-Flight Setpoint-Chasing:
                     * If TargetPos changes (or MoveAbs re-triggers) while in PP — even mid-move — wait until
                     * prior Statusword Bit 12 (Set-Point Acknowledge) has cleared after >=1 cycle of 0x000F,
                     * then pulse 0x003F (New Set-Point | Change Set Immediately) to redirect the ramp in flight! */
                    O.mode_op    = CIA402_MODE_PP;
                    O.target_vel = 0;
                    if (I.mode_disp != CIA402_MODE_PP) {
                        R.seq                 = AxisSeqState.PP_WAIT_MODE;
                        R.seqCycles           = 0;
                        R.modeWaitCycles      = 0;
                        R.retriggerWaitCycles = 0;
                        O.controlword         = CIA402_CW_ENABLE_OPERATION;
                    } else {
                        /* Cap seqCycles so 24.85-day continuous idle uptime never wraps int32 negative */
                        if (R.seqCycles < 1000) R.seqCycles++;
                        bool needNewSp = R.pendingRetrigger || !R.hasLatchedTargetPos || (curTargetPosI32 != R.latchedTargetPos);
                        bool ackCleared = ((sw & CIA402_SW_BIT_SETPOINT_ACK) == 0);
                        if (needNewSp) {
                            if (R.seqCycles >= 1 && ackCleared) {
                                R.latchedTargetPos    = curTargetPosI32;
                                R.hasLatchedTargetPos = true;
                                R.pendingRetrigger    = false;
                                O.target_pos          = R.latchedTargetPos;
                                R.seq                 = AxisSeqState.PP_WAIT_ACK;
                                R.seqCycles           = 0;
                                R.retriggerWaitCycles = 0;
                                O.controlword         = cast(uint16_t)(CIA402_CW_ENABLE_OPERATION | CIA402_CW_BIT_NEW_SETPOINT | CIA402_CW_BIT_CHANGE_IMMED);
                            } else {
                                R.retriggerWaitCycles++;
                                if (R.retriggerWaitCycles >= 15) {
                                    R.seq                 = AxisSeqState.IDLE_PV;
                                    R.seqCycles           = 0;
                                    R.modeWaitCycles      = 0;
                                    R.retriggerWaitCycles = 0;
                                    R.hasLatchedTargetPos = false;
                                    R.pendingRetrigger    = false;
                                    R.handshakeFault      = true;
                                    R.handshakeErrorCode  = MECH_ECAT_ERR_PP_HANDSHAKE;
                                    O.mode_op             = CIA402_MODE_PV;
                                    O.controlword         = CIA402_CW_SHUTDOWN;
                                } else {
                                    O.controlword = CIA402_CW_ENABLE_OPERATION;
                                }
                            }
                        } else {
                            R.retriggerWaitCycles = 0;
                            O.controlword         = CIA402_CW_ENABLE_OPERATION;
                        }
                    }
                } else if (reqMode == CIA402_MODE_CSP) {
                    O.mode_op     = CIA402_MODE_CSP;
                    O.target_vel  = 0;
                    O.controlword = CIA402_CW_ENABLE_OPERATION;
                } else {
                    /* Idle in PV (3) with TargetVel=0 so post-jog deceleration finishes smoothly */
                    O.mode_op     = CIA402_MODE_PV;
                    O.target_vel  = 0;
                    O.controlword = CIA402_CW_ENABLE_OPERATION;
                }
            } else {
                /* Unknown state -> step via Shutdown (0x0006) */
                O.controlword          = CIA402_CW_SHUTDOWN;
                O.target_vel           = 0;
                R.switchedOnHoldCycles = 0;
            }
        }

        /* CiA 402 CSP (mode 8) anti-lunge & following-error guard:
         * Strictly hold 0x607A (TargetPos) == 0x6064 (ActualPos) on every cycle prior to 0x0F Operation Enabled. */
        if (swStd != CIA402_SW_OPERATION_ENABLED &&
            (I.mode_disp == CIA402_MODE_CSP || O.mode_op == CIA402_MODE_CSP || R.cspSynthActive)) {
            O.target_pos          = I.actual_pos;
            R.cspPosAccum         = cast(double)I.actual_pos;
            R.cspVelCur           = 0.0;
            R.latchedTargetPos    = I.actual_pos;
            R.hasLatchedTargetPos = true;
            R.cspMoveActive       = false;
        }
    }

    int wkc = mech_ecat_cycle_exchange(outPdos.ptr, inPdos.ptr, nAxes);
    bool wkcFrameOk = (expectedWkc > 0 && wkc >= expectedWkc);
    if (wkcFrameOk) {
        if (wkcMissStreak > 0 && wkcMissStreak < 3) {
            atomicOp!"+="(g_wkc_glitches, 1UL);
        }
        wkcMissStreak = 0;
    } else {
        wkcMissStreak++;
        if (wkcMissStreak >= 3) {
            if (wkcMissStreak == 3) {
                mech_ecat_bump_bus_disarm_gen();
            }
            /* IEC 60204-1: disarm SHM commands, de-energize DOs & arm bumpless reseed on >=3 consecutive WKC misses
             * (1..2 transient frame glitches hold last good TxPDOs without disarming or churning the bus). */
            for (int a = 0; a < nAxes; ++a) {
                disarmAxisCmdSlots(shm, &axisSlots[a], nowNs);
                outPdos[a].controlword                  = CIA402_CW_DISABLE_VOLTAGE;
                outPdos[a].target_vel                   = 0;
                outPdos[a].digital_out                  = 0;
                rtState[a].latchedDout2                 = 0;
                rtState[a].prevOut1Cmd                  = false;
                rtState[a].prevOut2Cmd                  = false;
                rtState[a].prevDoutMask                 = 0;
                rtState[a].reseedTargetOnReconnect      = true;
                rtState[a].seq                          = AxisSeqState.IDLE_PV;
                rtState[a].seqCycles                    = 0;
                rtState[a].modeWaitCycles               = 0;
                rtState[a].retriggerWaitCycles          = 0;
                rtState[a].hasLatchedTargetPos          = false;
                rtState[a].pendingRetrigger             = false;
                rtState[a].switchedOnHoldCycles         = 0;
                rtState[a].faultResetHoldCycles         = 0;
                rtState[a].postFaultResetZeroPending    = false;
                rtState[a].cspSynthActive               = false;
                rtState[a].cspMoveActive                = false;
                rtState[a].cspWasJogging                = false;
                rtState[a].cspVelCur                    = 0.0;
            }
        }
    }

    /* Physical fieldbus health (ECAT.BusUp) tolerates 1..2 transient frame glitches (< 3 consecutive misses),
     * while studioStale disarms torque & arms bumpless reseed without faking a BusLoss fault. */
    bool busHealthy      = (expectedWkc > 0) && (wkcMissStreak < 3);
    bool allowDriveReady = busHealthy && !studioStale;
    ubyte qual           = busHealthy ? GVL_QUALITY_GOOD : GVL_QUALITY_STALE;
    int effWkcReport     = wkcFrameOk ? wkc : (busHealthy ? expectedWkc : (wkc < 0 ? 0 : wkc));

    shmWriteSlotInt(slotPtr(shm, busSlots.heartbeat),          cycleSeq,                               nowNs, GVL_QUALITY_GOOD);
    shmWriteSlotBool(slotPtr(shm, busSlots.busUp),             busHealthy,                             nowNs, GVL_QUALITY_GOOD);
    shmWriteSlaveCountAndBusGen(slotPtr(shm, busSlots.slaveCount), slaveCount, mech_ecat_get_bus_disarm_gen(), nowNs);
    shmWriteSlotInt(slotPtr(shm, busSlots.wkcExpected),        expectedWkc,                            nowNs, GVL_QUALITY_GOOD);
    shmWriteSlotInt(slotPtr(shm, busSlots.wkcActual),          effWkcReport,                           nowNs, GVL_QUALITY_GOOD);
    shmWriteSlotFloat(slotPtr(shm, busSlots.cycleJitterUs),    jitterUs,                               nowNs, GVL_QUALITY_GOOD);

    for (int a = 0; a < nAxes; ++a) {
        const(AxisSlots)* S       = &axisSlots[a];
        const(AxisRuntimeState)* R = &rtState[a];
        const(MechCia402InPdo)* I  = &inPdos[a];
        const(MechCia402OutPdo)* O = &outPdos[a];

        uint16_t sw      = I.statusword;
        uint16_t swStd   = sw & CIA402_SW_MASK_STD;
        bool isFaultRxn  = (sw & CIA402_SW_MASK_NOT_READY) == CIA402_SW_FAULT_REACTION_ACTIVE;
        bool isReady     = allowDriveReady && !R.handshakeFault && (swStd == CIA402_SW_READY_TO_SWITCH_ON || swStd == CIA402_SW_SWITCHED_ON || swStd == CIA402_SW_OPERATION_ENABLED);
        bool isEnabled   = allowDriveReady && !R.handshakeFault && !isFaultRxn && (swStd == CIA402_SW_OPERATION_ENABLED);
        bool isFault     = !busHealthy || ((sw & CIA402_SW_BIT_FAULT) != 0) || R.handshakeFault;
        bool isReached   = R.cspSynthActive
            ? (allowDriveReady && !R.handshakeFault && !R.cspMoveActive && !R.cspWasJogging && fabs(R.cspVelCur) < 1.0 &&
               fabs(cast(double)I.actual_pos - R.cspPosAccum) <= 4.0)
            : (allowDriveReady && !R.handshakeFault && ((sw & CIA402_SW_BIT_TARGET_REACHED) != 0));
        long effErrCode  = (I.error_code != 0) ? cast(long)I.error_code : (R.handshakeFault ? cast(long)R.handshakeErrorCode : 0L);

        uint32_t rawDin = I.digital_in;
        uint normDin6   = ((rawDin >> 16) & 0x3Fu) | (rawDin & 0x3Fu);
        uint outLow2    = ((O.digital_out >> 16) & 0x03u) | (O.digital_out & 0x03u);

        shmWriteStatuswordAndModeDisp(slotPtr(shm, S.statusword), sw, I.mode_disp,              nowNs, qual);
        shmWriteReadyAndBootGen(slotPtr(shm, S.ready), isReady, mech_ecat_get_slave_boot_gen(a), nowNs, qual);
        shmWriteSlotBool(slotPtr(shm, S.enabled),       isEnabled,                               nowNs, qual);
        shmWriteSlotBool(slotPtr(shm, S.fault),         isFault,                                 nowNs, GVL_QUALITY_GOOD);
        shmWriteSlotBool(slotPtr(shm, S.targetReached), isReached,                               nowNs, qual);
        shmWriteSlotInt(slotPtr(shm, S.errorCode),      effErrCode,                              nowNs, qual);
        shmWriteSlotFloat(slotPtr(shm, S.actualPos),    cast(double)I.actual_pos,                nowNs, qual);
        shmWriteSlotFloat(slotPtr(shm, S.actualVel),    cast(double)I.actual_vel,                nowNs, qual);
        shmWriteDinMaskAndRaw(slotPtr(shm, S.dinMask),  normDin6, rawDin,                        nowNs, qual);

        shmWriteSlotBool(slotPtr(shm, S.in3),  (normDin6 & (1u << 2)) != 0, nowNs, qual);
        shmWriteSlotBool(slotPtr(shm, S.in4),  (normDin6 & (1u << 3)) != 0, nowNs, qual);
        shmWriteSlotBool(slotPtr(shm, S.in5),  (normDin6 & (1u << 4)) != 0, nowNs, qual);
        shmWriteSlotBool(slotPtr(shm, S.in6),  (normDin6 & (1u << 5)) != 0, nowNs, qual);
        shmWriteSlotBool(slotPtr(shm, S.out1), (outLow2 & 0x01u) != 0,      nowNs, qual);
        shmWriteSlotBool(slotPtr(shm, S.out2), (outLow2 & 0x02u) != 0,      nowNs, qual);
    }
}

// ============================================================================
// Non-RT Fieldbus Recovery Supervisor (Cold-Boot, Tier-1 Watchdog, Tier-2 Re-Init)
// ============================================================================
enum uint BUS_GATE_SUPERVISOR  = 0; /* Non-RT supervisor owns SOEM state & socket */
enum uint BUS_GATE_CYCLIC_OP   = 1; /* 1 kHz SCHED_FIFO RT thread owns cyclic PDO exchange */
enum uint BUS_GATE_QUIESCE_REQ = 2; /* Shutdown request: RT thread yields back to supervisor */

struct RtDiagAtomics {
    shared(uint)  busGate          = BUS_GATE_SUPERVISOR;
    shared(int)   slaveCount       = 0;
    shared(int)   expectedWkc      = 0;
    shared(bool)  studioStale      = false;
    shared(uint)  faultMask        = 0;
    shared(uint)  axis0Sw          = 0;
    shared(uint)  axis0Err         = 0;
    shared(ulong) latestDiskShmIno = 0;
}

struct FieldbusSupervisor {
    bool     busOpen                = false;
    bool     loggedWaitingLink      = false;
    bool     wasOperational         = false;
    bool     prevStudioStaleLog     = false;
    uint     prevFaultMaskLog       = 0;
    ulong    tier1StartNs           = 0;
    ulong    lastTier1AttemptNs     = 0;
    ulong    lastTier2AttemptNs     = 0;
    ulong    lastErrLogNs           = 0;
    ulong    tier1IntervalNs        = 40_000_000UL;    /* 40 ms Tier-1 ecatcheck cadence */
    ulong    tier1BudgetNs          = 2_000_000_000UL; /* 2.0 s before escalating to Tier-2 */
    ulong    tier2RetryNs           = 2_000_000_000UL; /* 2.0 s cold-boot / Tier-2 probe cadence */
    ulong    errRepeatLogNs         = 30_000_000_000UL;/* 30 s rate limit for identical errors */
    string   lastErrMsg             = "";
    string   resolvedIface          = "";
    string   confPath               = DEFAULT_ECAT_CONF_PATH;
    string[] autoCandidatesOverride = null;            /* Used in --selftest to inject mock NIC candidates */
}

private void logRateLimitedSupervisorErr(ref FieldbusSupervisor sup, ulong nowNs, string msg, bool quiet) {
    if (quiet || msg.length == 0) return;
    if (msg != sup.lastErrMsg || sup.lastErrLogNs == 0 || (nowNs >= sup.lastErrLogNs && (nowNs - sup.lastErrLogNs) >= sup.errRepeatLogNs)) {
        fprintf(stderr, "[MECH-ETHERCAT] WARN: %.*s\n", cast(int)msg.length, msg.ptr);
        fflush(stderr);
        sup.lastErrMsg   = msg;
        sup.lastErrLogNs = nowNs;
    }
}

void observeCyclicDiagnosticsNonRt(ref FieldbusSupervisor sup, ref RtDiagAtomics diag, uint shmLeaseMs, bool quiet) {
    bool curStale = atomicLoad!(MemoryOrder.acq)(diag.studioStale);
    if (curStale != sup.prevStudioStaleLog) {
        sup.prevStudioStaleLog = curStale;
        if (!quiet) {
            if (curStale) {
                fprintf(stderr, "[MECH-ETHERCAT] WARN: Mech-Studio SHM heartbeat lease expired (> %u ms); drives disarmed until heartbeat resumes.\n", shmLeaseMs);
                fflush(stderr);
            } else {
                printf("[MECH-ETHERCAT] INFO: Mech-Studio SHM heartbeat lease restored; target position synced bumplessly.\n");
                fflush(stdout);
            }
        }
    }

    uint curFaultMask = atomicLoad!(MemoryOrder.acq)(diag.faultMask);
    if (curFaultMask != sup.prevFaultMaskLog) {
        uint prev = sup.prevFaultMaskLog;
        sup.prevFaultMaskLog = curFaultMask;
        if (!quiet) {
            if ((curFaultMask & 1u) != 0 && (prev & 1u) == 0) {
                uint sw  = atomicLoad!(MemoryOrder.acq)(diag.axis0Sw);
                uint err = atomicLoad!(MemoryOrder.acq)(diag.axis0Err);
                fprintf(stderr, "[MECH-ETHERCAT] WARN: Axis 0 CiA 402 drive fault latched (Statusword=0x%04X, ErrorCode=0x%04X).\n", sw, err);
                fflush(stderr);
            } else if ((curFaultMask & 1u) == 0 && (prev & 1u) != 0) {
                uint sw = atomicLoad!(MemoryOrder.acq)(diag.axis0Sw);
                printf("[MECH-ETHERCAT] INFO: Axis 0 CiA 402 drive fault cleared (Statusword=0x%04X).\n", sw);
                fflush(stdout);
            }
        }
    }
}

private void prepareAxesForCyclicHandoff(
    MechShmLayout* shm,
    int nSlaves,
    ref AxisRuntimeState[MECH_ECAT_MAX_SLAVES] rtState,
    ref MechCia402OutPdo[MECH_ECAT_MAX_SLAVES] outPdos,
    ref MechCia402InPdo[MECH_ECAT_MAX_SLAVES] inPdos,
    ref int wkcMissStreak,
    bool notifyStudio
) {
    int nAxes = nSlaves < MECH_ECAT_MAX_SLAVES ? nSlaves : MECH_ECAT_MAX_SLAVES;
    /* Ensure SHM has slots for all discovered axes without mutating RT thread's local AxisSlots struct */
    if (shm !is null) {
        auto specs = buildMotionTagSpecs(nAxes);
        if (notifyStudio) {
            tryRegisterTagsViaStudioHttp(specs);
        }
        ulong nowNs = monoNs();
        foreach (ref sp; specs) {
            ensureShmMotionSlot(shm, sp, nowNs);
        }
    }

    mech_ecat_read_cached_inputs(inPdos.ptr, nAxes);
    for (int a = 0; a < nAxes; ++a) {
        rtState[a]                         = AxisRuntimeState.init;
        rtState[a].reseedTargetOnReconnect = true;
        outPdos[a]                         = MechCia402OutPdo.init;
        outPdos[a].controlword             = CIA402_CW_SHUTDOWN; /* Safe disarmed 0x0006 */
        outPdos[a].mode_op                 = CIA402_MODE_PV;
        outPdos[a].target_pos              = inPdos[a].actual_pos;
        outPdos[a].target_vel              = 0;
        outPdos[a].profile_vel             = 20000u;
        outPdos[a].profile_acc             = 50000u;
        outPdos[a].profile_dec             = 50000u;
    }
    wkcMissStreak = 0;
}

/* Single non-blocking tick of the non-RT Fieldbus Supervisor.
 * Exclusive SOEM access is guaranteed whenever diag.busGate == BUS_GATE_SUPERVISOR. */
void stepFieldbusSupervisor(
    ref FieldbusSupervisor sup,
    ref RtDiagAtomics diag,
    const ref EcatConfig cfg,
    MechShmLayout* shm,
    ref AxisRuntimeState[MECH_ECAT_MAX_SLAVES] rtState,
    ref MechCia402OutPdo[MECH_ECAT_MAX_SLAVES] outPdos,
    ref MechCia402InPdo[MECH_ECAT_MAX_SLAVES] inPdos,
    ref int wkcMissStreak,
    ulong nowNs,
    bool notifyStudio,
    bool quiet = false
) {
    uint gate = atomicLoad!(MemoryOrder.acq)(diag.busGate);
    if (gate == BUS_GATE_CYCLIC_OP) {
        observeCyclicDiagnosticsNonRt(sup, diag, cfg.shmLeaseMs, quiet);
        return;
    }
    if (gate != BUS_GATE_SUPERVISOR) {
        return;
    }

    bool isAutoMode = (cfg.iface.toLower() == "auto");
    if (!isAutoMode) {
        sup.resolvedIface = cfg.iface;
    }
    string curIface = sup.resolvedIface.length ? sup.resolvedIface : cfg.iface;

    if (sup.wasOperational) {
        if (!quiet) {
            fprintf(stderr, "[MECH-ETHERCAT] WARN: Fieldbus WKC loss on %s; torque disarmed, starting automatic recovery.\n",
                curIface.toStringz());
            fflush(stderr);
        }
        sup.wasOperational     = false;
        sup.prevFaultMaskLog   = 0;
        sup.tier1StartNs       = nowNs;
        sup.lastTier1AttemptNs = 0;
    }

    /* Zero-Config MECH_ECAT_IFACE=auto Sweep (before topology is pinned to a specific port) */
    if (isAutoMode && (sup.resolvedIface.length == 0 || !mech_ecat_is_topology_pinned())) {
        if (sup.lastTier2AttemptNs != 0 && nowNs >= sup.lastTier2AttemptNs && (nowNs - sup.lastTier2AttemptNs) < sup.tier2RetryNs) {
            return;
        }
        sup.lastTier2AttemptNs = nowNs;

        SkippedNicEntry[] skipped;
        string[] cands = sup.autoCandidatesOverride !is null
            ? sup.autoCandidatesOverride
            : enumerateSafeWiredCandidateIfaces("/sys/class/net", "/proc/net/route", "/proc/net/if_inet6", "/proc/net/ipv6_route", "", true, null, skipped);

        CandidateProbeInfo[] candInfos;
        string claimedNic = "";
        foreach (cand; cands) {
            int cUp = mech_ecat_probe_nic_carrier(cand.toStringz(), 1);
            if (cUp != 1) {
                candInfos ~= CandidateProbeInfo(cand, false, 0);
                continue;
            }
            MechEcatSlaveInfo[MECH_ECAT_MAX_SLAVES] discSlaves;
            int hasCar = 0;
            char[256] sErr = 0;
            int found = mech_ecat_scan_iface_ex(cand.toStringz(), discSlaves.ptr, MECH_ECAT_MAX_SLAVES, &hasCar, sErr.ptr, cast(int)sErr.length);
            int sc = found > 0 ? found : 0;
            candInfos ~= CandidateProbeInfo(cand, hasCar != 0, sc);
            if (sc > 0 && claimedNic.length == 0) {
                claimedNic = cand;
            }
        }

        if (claimedNic.length == 0) {
            MechEcatSlaveInfo[] emptySlaves;
            writeDiscoveryManifestJson(cfg.discoveryPath, cfg, "", false, emptySlaves, candInfos, skipped);
            if (!sup.loggedWaitingLink) {
                if (!quiet) {
                    printf("[MECH-ETHERCAT] Waiting for link/slaves on auto-sweep (%d safe wired candidate port(s))...\n",
                        cast(int)cands.length);
                    fflush(stdout);
                }
                sup.loggedWaitingLink = true;
            }
            return;
        }

        /* Claimed safe carrier-UP port with >= 1 responding EtherCAT slave! */
        sup.resolvedIface = claimedNic;
        curIface          = claimedNic;
        runTuneEthercatNicHelper(sup.confPath, claimedNic);
        if (!quiet) {
            printf("[MECH-ETHERCAT] Auto-discovery claimed EtherCAT port %s; transitioning bus to OPERATIONAL...\n",
                claimedNic.toStringz());
            fflush(stdout);
        }
        /* Reset timer so Tier-2 master_open runs immediately below on claimedNic */
        sup.lastTier2AttemptNs = 0;
    }

    int carrier = mech_ecat_probe_nic_carrier(curIface.toStringz(), 1);
    if (carrier != 1) {
        if (sup.busOpen) {
            mech_ecat_master_close();
            sup.busOpen = false;
            atomicStore!(MemoryOrder.rel)(diag.slaveCount, 0);
        }
        if (!sup.loggedWaitingLink) {
            if (!quiet) {
                printf("[MECH-ETHERCAT] Waiting for link/slaves on %s...\n", curIface.toStringz());
                fflush(stdout);
            }
            sup.loggedWaitingLink = true;
        }
        return;
    }

    /* Tier 1 — Non-RT SOEM Slave State Watchdog (SAFE_OP+ERR ACK, ec_reconfig_slave, ec_recover_slave) */
    if (sup.busOpen) {
        ulong t1Elapsed = (sup.tier1StartNs > 0 && nowNs >= sup.tier1StartNs) ? (nowNs - sup.tier1StartNs) : 0;
        if (t1Elapsed < sup.tier1BudgetNs) {
            if (sup.lastTier1AttemptNs == 0 || (nowNs >= sup.lastTier1AttemptNs && (nowNs - sup.lastTier1AttemptNs) >= sup.tier1IntervalNs)) {
                sup.lastTier1AttemptNs = nowNs;
                int curSlaves = atomicLoad!(MemoryOrder.acq)(diag.slaveCount);
                if (curSlaves <= 0) curSlaves = 1;
                uint32_t rebootMask = 0;
                char[256] evBuf = 0;
                int rc = mech_ecat_tier1_check(inPdos.ptr, curSlaves, &rebootMask, evBuf.ptr, cast(int)evBuf.length);
                string evMsg = fromStringz(evBuf.ptr).idup;

                if (rc == 1) {
                    prepareAxesForCyclicHandoff(shm, curSlaves, rtState, outPdos, inPdos, wkcMissStreak, false);
                    sup.wasOperational    = true;
                    sup.loggedWaitingLink = false;
                    sup.lastErrMsg        = "";
                    if (!quiet) {
                        printf("[MECH-ETHERCAT] Tier-1 RECOVERED -> OPERATIONAL on %s (%d slave(s), rebootMask=0x%X, detail=\"%s\")\n",
                            curIface.toStringz(), curSlaves, rebootMask, evBuf.ptr);
                        fflush(stdout);
                    }
                    atomicStore!(MemoryOrder.rel)(diag.busGate, BUS_GATE_CYCLIC_OP);
                    return;
                } else if (rc == MECH_ECAT_ERR_TOPOLOGY_MISMATCH) {
                    logRateLimitedSupervisorErr(sup, nowNs, evMsg.length ? evMsg : "EtherCAT topology mismatch during Tier-1 recovery", quiet);
                    mech_ecat_master_close();
                    sup.busOpen            = false;
                    sup.lastTier2AttemptNs = nowNs;
                    atomicStore!(MemoryOrder.rel)(diag.slaveCount, 0);
                    return;
                } else if (evMsg.length > 0) {
                    logRateLimitedSupervisorErr(sup, nowNs, evMsg, quiet);
                }
            }
            return;
        }

        /* Escalate from Tier-1 to Tier-2 full master re-init */
        if (!quiet) {
            fprintf(stderr, "[MECH-ETHERCAT] WARN: Tier-1 recovery window elapsed on %s; escalating to Tier-2 full bus re-init.\n",
                curIface.toStringz());
            fflush(stderr);
        }
        mech_ecat_master_close();
        sup.busOpen = false;
        atomicStore!(MemoryOrder.rel)(diag.slaveCount, 0);
    }

    /* Tier 2 — Full SOEM Socket & CoE Startup Re-Initialization (cold-boot, link restore, or Tier-1 escalation) */
    if (sup.lastTier2AttemptNs != 0 && nowNs >= sup.lastTier2AttemptNs && (nowNs - sup.lastTier2AttemptNs) < sup.tier2RetryNs) {
        return;
    }
    sup.lastTier2AttemptNs = nowNs;

    MechEcatSlaveInfo[MECH_ECAT_MAX_SLAVES] slaves;
    int expWkc = 0;
    char[256] errBuf = 0;
    int nSlaves = mech_ecat_master_open(
        curIface.toStringz(),
        cfg.motorCurrentMa,
        cfg.stepsPerRev,
        slaves.ptr,
        MECH_ECAT_MAX_SLAVES,
        &expWkc,
        errBuf.ptr,
        cast(int)errBuf.length
    );

    if (nSlaves > 0) {
        sup.busOpen           = true;
        sup.wasOperational    = true;
        sup.loggedWaitingLink = false;
        sup.lastErrMsg        = "";
        writeHardwareManifestJson(cfg.hwManifestPath, cfg, slaves[0 .. nSlaves], expWkc, curIface);
        CandidateProbeInfo[1] activeCand = [CandidateProbeInfo(curIface, true, nSlaves)];
        writeDiscoveryManifestJson(cfg.discoveryPath, cfg, curIface, true, slaves[0 .. nSlaves], activeCand[]);
        prepareAxesForCyclicHandoff(shm, nSlaves, rtState, outPdos, inPdos, wkcMissStreak, notifyStudio);
        atomicStore!(MemoryOrder.rel)(diag.slaveCount,  nSlaves);
        atomicStore!(MemoryOrder.rel)(diag.expectedWkc, expWkc);
        if (!quiet) {
            printf("[MECH-ETHERCAT] OPERATIONAL on %s: %d slave(s), expectedWKC=%d, cycle=%u us, current=%u mA, busBootGen=%u\n",
                curIface.toStringz(), nSlaves, expWkc, cfg.cycleUs, cfg.motorCurrentMa, mech_ecat_get_bus_boot_gen());
            fflush(stdout);
        }
        atomicStore!(MemoryOrder.rel)(diag.busGate, BUS_GATE_CYCLIC_OP);
    } else if (nSlaves == 0 && !mech_ecat_is_topology_pinned()) {
        /* Cold-boot with 0 powered slaves behind NIC/switch: log once without spamming journald */
        if (!sup.loggedWaitingLink) {
            if (!quiet) {
                printf("[MECH-ETHERCAT] Waiting for link/slaves on %s...\n", curIface.toStringz());
                fflush(stdout);
            }
            sup.loggedWaitingLink = true;
        }
    } else {
        string errMsg = fromStringz(errBuf.ptr).idup;
        logRateLimitedSupervisorErr(sup, nowNs, errMsg.length ? errMsg : "Failed to initialize EtherCAT master", quiet);
    }
}

// ============================================================================
// Deterministic End-to-End CiA 402 ECR60 Self-Test Harness (--selftest)
// ============================================================================
private void cleanupEcatSelfTest(string workDir) nothrow {
    mech_ecat_mock_enable(0);
    try { if (exists(workDir)) rmdirRecurse(workDir); } catch (Throwable) {}
}

int runSelfTest() {
    string workDir = format("/tmp/mech_ecat_selftest_%d", cast(int)getpid());
    mkdirRecurse(workDir);
    scope(exit) cleanupEcatSelfTest(workDir);

    /* 1. Verify ethercat.conf parser & gateway/wireless NIC skip guard */
    string confPath = buildPath(workDir, "ethercat.conf");
    write(confPath,
        "MECH_ECAT_IFACE=enp3s0\n" ~
        "MECH_ECAT_CYCLE_US=1000\n" ~
        "MECH_ECAT_MOTOR_CURRENT_MA=1500\n" ~
        "MECH_ECAT_STEPS_PER_REV=10000\n"
    );
    EcatConfig cfg;
    if (!parseEcatConfigFile(confPath, cfg) || cfg.iface != "enp3s0" || cfg.motorCurrentMa != 1500 || cfg.stepsPerRev != 10000) {
        fprintf(stderr, "[FAIL] ethercat.conf parser failed\n");
        return 1;
    }
    string skipReason;
    if (!shouldSkipEcatCandidateIface("lo", ["enp6s0"], "", skipReason) ||
        !shouldSkipEcatCandidateIface("wlp2s0", ["enp6s0"], "", skipReason) ||
        !shouldSkipEcatCandidateIface("wlo1", ["enp6s0"], "", skipReason) ||
        !shouldSkipEcatCandidateIface("enp6s0", ["enp6s0"], "", skipReason) ||
        shouldSkipEcatCandidateIface("enp7s0", ["enp6s0"], "", skipReason) ||
        shouldSkipEcatCandidateIface("enp8s0", ["enp6s0"], "", skipReason)) {
        fprintf(stderr, "[FAIL] Safe NIC skip filter failed for Karbon 300 topology\n");
        return 1;
    }

    /* 1b. Verify malformed /proc/net/route & non-mock preflight error guards never trap */
    string mockRoute = buildPath(workDir, "route_mock");
    write(mockRoute, "Iface\tDestination\tGateway\nsingle_col_line\n\nenp6s0\t00000000\t010200C0\t0003\n");
    auto gwIfs = detectProtectedGatewayIfaces(mockRoute, "192.0.2.50 54321 127.0.0.1 22");
    if (!gwIfs.canFind("enp6s0")) {
        fprintf(stderr, "[FAIL] detectProtectedGatewayIfaces failed on mock /proc/net/route\n");
        return 1;
    }
    {
        int dummyCarrier = 1;
        char[128] scanErr = 0;
        mech_ecat_mock_enable(0);
        if (mech_ecat_scan_iface_ex("", null, 0, &dummyCarrier, scanErr.ptr, scanErr.length) != -1 ||
            mech_ecat_scan_iface_ex("enp_overlong_interface_name_99999", null, 0, &dummyCarrier, scanErr.ptr, scanErr.length) != -1 ||
            mech_ecat_scan_iface_ex("nonexistent_ecat9", null, 0, &dummyCarrier, scanErr.ptr, scanErr.length) != -1) {
            fprintf(stderr, "[FAIL] Expected clean -1 on invalid/overlong/missing NIC preflight\n");
            return 1;
        }
    }

    /* 2. Enable Mock Rtelligent ECR60 slave & verify Pre-Op -> Op + 0x2000 current SDO */
    mech_ecat_reset_pinned_topology();
    mech_ecat_mock_enable(1);
    scope(exit) {
        mech_ecat_master_close();
        mech_ecat_reset_pinned_topology();
    }

    MechEcatSlaveInfo[MECH_ECAT_MAX_SLAVES] slaves;
    int expWkc = 0;
    char[256] errBuf = 0;
    int nSlaves = mech_ecat_master_open("mock0", cfg.motorCurrentMa, cfg.stepsPerRev,
                                        slaves.ptr, MECH_ECAT_MAX_SLAVES, &expWkc, errBuf.ptr, errBuf.length);
    if (nSlaves != 1 || expWkc != 3 ||
        mech_ecat_mock_get_al_state() != MECH_EC_STATE_OPERATIONAL ||
        mech_ecat_mock_get_run_led() != 1 ||
        mech_ecat_mock_get_err_led() != 0 ||
        mech_ecat_mock_get_sm2_sync_mode() != 0 ||
        mech_ecat_mock_get_sm3_sync_mode() != 0 ||
        mech_ecat_mock_get_sdo_current_ma() != 1500 ||
        mech_ecat_mock_get_sdo_steps_per_rev() != 10000 ||
        mech_ecat_mock_get_sdo_homing_method() != 35 ||
        slaves[0].steps_per_rev != 10000 ||
        slaves[0].homing_method != 35 ||
        mech_ecat_mock_get_sdo_dout_mask() != 0xFFFFFFFFu) {
        fprintf(stderr, "[FAIL] Mock ECR60 Pre-Op -> Op, Free-Run SM2/SM3, 0x2000/0x2001/0x6098 SDO, or 0x60FE:02 mask failed\n");
        return 1;
    }

    string hwJsonPath = buildPath(workDir, "ethercat.json");
    cfg.hwManifestPath = hwJsonPath;
    writeHardwareManifestJson(hwJsonPath, cfg, slaves[0 .. nSlaves], expWkc);
    if (!exists(hwJsonPath) || readText(hwJsonPath).indexOf("ECR60") < 0 || readText(hwJsonPath).indexOf("\"steps_per_rev\": 10000") < 0) {
        fprintf(stderr, "[FAIL] Hardware manifest ethercat.json missing ECR60 or steps_per_rev=10000\n");
        return 1;
    }

    /* 3. Map isolated /dev/shm/mech_gvl v3 image & bind MOTION.* slots */
    string shmPath = buildPath(workDir, "mech_gvl_test");
    int shmFd = -1;
    MechShmLayout* shm = createTestShmGvl(shmPath, shmFd);
    if (shm is null) {
        fprintf(stderr, "[FAIL] createTestShmGvl failed\n");
        return 1;
    }
    scope(exit) {
        munmap(shm, MECH_SHM_TOTAL_BYTES);
        if (shmFd >= 0) close(shmFd);
    }
    {
        stat_t shmSt;
        if (stat(shmPath.toStringz(), &shmSt) != 0 || (shmSt.st_mode & octal!664) != octal!664) {
            fprintf(stderr, "[FAIL] Expected 0664 read permissions on %s so non-root --status works\n", shmPath.toStringz());
            return 1;
        }
    }

    EcatBusSlots bus;
    AxisSlots[MECH_ECAT_MAX_SLAVES] axes;
    AxisRuntimeState[MECH_ECAT_MAX_SLAVES] rt;
    MechCia402OutPdo[MECH_ECAT_MAX_SLAVES] outPdos;
    MechCia402InPdo[MECH_ECAT_MAX_SLAVES] inPdos;
    bindAllMotionSlots(shm, nSlaves, bus, axes, false);

    long cycleSeq = 0;
    int wkcMiss   = 0;
    bool needRebind = false;
    auto runCycles = (int count) {
        for (int i = 0; i < count; ++i) {
            shm.header.engine_heartbeat_ns = monoNs();
            stepEthercatMasterCycle(shm, bus, axes, rt, outPdos, inPdos, nSlaves, expWkc, 1_000_000_000UL, 4.2, cycleSeq, wkcMiss, needRebind);
            if (needRebind) {
                bindAllMotionSlots(shm, nSlaves, bus, axes, false);
                needRebind = false;
            }
        }
    };

    /* 4. Verify CiA 402 DS402 staged enable: 0x1231 -> 0x1233 (>=2 cycles) -> 0x1237 */
    runCycles(2);
    if (shmReadSlotBool(slotPtr(shm, axes[0].ready)) != 1 ||
        shmReadSlotBool(slotPtr(shm, axes[0].enabled)) != 0 ||
        shmReadSlotInt(slotPtr(shm, axes[0].statusword)) != 0x1231) {
        fprintf(stderr, "[FAIL] Expected Ready=1, Enabled=0, Statusword=0x1231 after Shutdown (0x0006)\n");
        return 1;
    }

    /* 4b. Verify Non-Zero Dynamics Guard clamps <=0 SHM slots to safe defaults */
    shmWriteSlotFloat(slotPtr(shm, axes[0].jogVel),     0.0, monoNs());
    shmWriteSlotFloat(slotPtr(shm, axes[0].profileVel), 0.0, monoNs());
    shmWriteSlotFloat(slotPtr(shm, axes[0].accel),      0.0, monoNs());
    shmWriteSlotFloat(slotPtr(shm, axes[0].decel),      0.0, monoNs());
    shmWriteSlotInt(slotPtr(shm, axes[0].mode),         0,   monoNs());
    runCycles(1);
    if (shmReadSlotFloat(slotPtr(shm, axes[0].jogVel)) != 2000.0 ||
        shmReadSlotFloat(slotPtr(shm, axes[0].profileVel)) != 20000.0 ||
        shmReadSlotFloat(slotPtr(shm, axes[0].accel)) != 50000.0 ||
        shmReadSlotFloat(slotPtr(shm, axes[0].decel)) != 50000.0 ||
        shmReadSlotInt(slotPtr(shm, axes[0].mode)) != 3) {
        fprintf(stderr, "[FAIL] Non-zero dynamics guard failed to clamp zeroed SHM slots\n");
        return 1;
    }

    shmWriteSlotBool(slotPtr(shm, axes[0].enable), true, monoNs());
    runCycles(6);
    if (shmReadSlotBool(slotPtr(shm, axes[0].enabled)) != 1 ||
        shmReadSlotBool(slotPtr(shm, bus.busUp)) != 1 ||
        (shmReadSlotInt(slotPtr(shm, axes[0].statusword)) & CIA402_SW_MASK_STD) != CIA402_SW_OPERATION_ENABLED) {
        fprintf(stderr, "[FAIL] Axis 0 failed staged enable to Operation Enabled (0x0027)\n");
        return 1;
    }
    if (runCliStatus(shmPath, hwJsonPath, confPath, true) != 0 ||
        runCliStatus(shmPath, hwJsonPath, confPath, false) != 0) {
        fprintf(stderr, "[FAIL] runCliStatus (--status / --status --json) failed\n");
        return 1;
    }

    /* 5. Verify Forward & Reverse PV Jogging */
    shmWriteSlotFloat(slotPtr(shm, axes[0].jogVel), 10_000.0, monoNs());
    shmWriteSlotBool(slotPtr(shm, axes[0].jogFwd), true, monoNs());
    runCycles(50); /* 50 ms @ +10,000 pulses/s -> ~+500 pulses */
    double posAfterFwd = shmReadSlotFloat(slotPtr(shm, axes[0].actualPos));
    double velFwd      = shmReadSlotFloat(slotPtr(shm, axes[0].actualVel));
    shmWriteSlotBool(slotPtr(shm, axes[0].jogFwd), false, monoNs());

    shmWriteSlotBool(slotPtr(shm, axes[0].jogRev), true, monoNs());
    runCycles(20); /* 20 ms @ -10,000 pulses/s -> ~+300 pulses */
    double posAfterRev = shmReadSlotFloat(slotPtr(shm, axes[0].actualPos));
    double velRev      = shmReadSlotFloat(slotPtr(shm, axes[0].actualVel));
    shmWriteSlotBool(slotPtr(shm, axes[0].jogRev), false, monoNs());
    runCycles(2);

    if (velFwd <= 0 || posAfterFwd < 400.0 || velRev >= 0 || posAfterRev >= posAfterFwd) {
        fprintf(stderr, "[FAIL] PV fwd/rev jog failed (posFwd=%.1f velFwd=%.1f posRev=%.1f velRev=%.1f)\n",
            posAfterFwd, velFwd, posAfterRev, velRev);
        return 1;
    }

    /* 6. Verify Live mech-bench Scenario: Jog in PV (3) to -78,732 -> Pulse MoveAbs (TargetPos=0) ->
     *    2-cycle 0x6061 (3->1) latency + staged Bit-4->Bit-12 handshake -> Full move to 0 + TargetReached=1! */
    shmWriteSlotFloat(slotPtr(shm, axes[0].jogVel), 200_000.0, monoNs());
    shmWriteSlotBool(slotPtr(shm, axes[0].jogRev), true, monoNs());
    runCycles(395); /* Jog into negative territory (~-78,700 pulses) in PV (3) */
    shmWriteSlotBool(slotPtr(shm, axes[0].jogRev), false, monoNs());
    runCycles(3);
    double negStartPos = shmReadSlotFloat(slotPtr(shm, axes[0].actualPos));
    int8_t modeBeforePp = cast(int8_t)(shmReadSlotAuxU32(slotPtr(shm, axes[0].statusword)) & 0xFFu);
    if (negStartPos > -70_000.0 || modeBeforePp != CIA402_MODE_PV) {
        fprintf(stderr, "[FAIL] Expected negative PV position before MoveAbs, got pos=%.1f mode=%d\n", negStartPos, cast(int)modeBeforePp);
        return 1;
    }

    shmWriteSlotFloat(slotPtr(shm, axes[0].targetPos), 0.0, monoNs());
    shmWriteSlotFloat(slotPtr(shm, axes[0].profileVel), 200_000.0, monoNs());
    /* Brief 2-cycle MoveAbs pulse (proves PP_SEQ latches and stays in PP even after MoveAbs returns to 0!) */
    shmWriteSlotBool(slotPtr(shm, axes[0].moveAbs), true, monoNs());
    runCycles(2);
    shmWriteSlotBool(slotPtr(shm, axes[0].moveAbs), false, monoNs());
    runCycles(450);
    double finalPos   = shmReadSlotFloat(slotPtr(shm, axes[0].actualPos));
    bool reached      = shmReadSlotBool(slotPtr(shm, axes[0].targetReached)) != 0;
    int8_t modeInPp   = cast(int8_t)(shmReadSlotAuxU32(slotPtr(shm, axes[0].statusword)) & 0xFFu);
    if (fabs(finalPos - 0.0) > 1e-3 || !reached || modeInPp != CIA402_MODE_PP) {
        fprintf(stderr, "[FAIL] PV->PP MoveAbs(0) from %.1f failed (finalPos=%.1f targetReached=%d modeDisp=%d)\n",
            negStartPos, finalPos, reached ? 1 : 0, cast(int)modeInPp);
        return 1;
    }

    /* 6b. Verify Re-Triggering MoveAbs + CiA 402 QuickStop (0x0002 -> 0x0007 Quick Stop Active) + ZeroPos (Mode 6 Method 35) */
    shmWriteSlotFloat(slotPtr(shm, axes[0].targetPos), 50_000.0, monoNs());
    shmWriteSlotFloat(slotPtr(shm, axes[0].profileVel), 100_000.0, monoNs());
    shmWriteSlotBool(slotPtr(shm, axes[0].moveAbs), true, monoNs());
    runCycles(2);
    shmWriteSlotBool(slotPtr(shm, axes[0].moveAbs), false, monoNs());
    runCycles(120); /* Mid-move (~+11,500 pulses) -> assert QuickStop (0x0002) */
    shmWriteSlotBool(slotPtr(shm, axes[0].quickStop), true, monoNs());
    runCycles(5);
    double haltedPos = shmReadSlotFloat(slotPtr(shm, axes[0].actualPos));
    uint16_t qsSw    = cast(uint16_t)shmReadSlotInt(slotPtr(shm, axes[0].statusword));
    bool inQuickStopActive = ((qsSw & CIA402_SW_MASK_STD) == CIA402_SW_QUICK_STOP_ACTIVE) && (outPdos[0].controlword == CIA402_CW_QUICK_STOP);
    shmWriteSlotBool(slotPtr(shm, axes[0].quickStop), false, monoNs());
    runCycles(10);
    double posAfterHaltRelease = shmReadSlotFloat(slotPtr(shm, axes[0].actualPos));
    bool reEnabledAfterQs      = shmReadSlotBool(slotPtr(shm, axes[0].enabled)) != 0;
    if (!inQuickStopActive || !reEnabledAfterQs || haltedPos < 5_000.0 || haltedPos > 40_000.0 || fabs(posAfterHaltRelease - haltedPos) > 1e-3) {
        fprintf(stderr, "[FAIL] QuickStop (0x0002 -> 0x0007) failed (inQs=%d reEn=%d sw=0x%04X haltedPos=%.1f afterRelease=%.1f)\n",
            inQuickStopActive ? 1 : 0, reEnabledAfterQs ? 1 : 0, qsSw, haltedPos, posAfterHaltRelease);
        return 1;
    }

    /* Trigger Home / ZeroPos (CiA 402 Homing Method 35) at haltedPos -> ActualPos must zero to 0.0! */
    shmWriteSlotBool(slotPtr(shm, axes[0].home), true, monoNs());
    runCycles(2);
    shmWriteSlotBool(slotPtr(shm, axes[0].home), false, monoNs());
    runCycles(15);
    double zeroedPos = shmReadSlotFloat(slotPtr(shm, axes[0].actualPos));
    int8_t modeAfterHome = cast(int8_t)(shmReadSlotAuxU32(slotPtr(shm, axes[0].statusword)) & 0xFFu);
    if (fabs(zeroedPos) > 1e-3 || shmReadSlotBool(slotPtr(shm, axes[0].enabled)) != 1 || modeAfterHome != CIA402_MODE_PV) {
        fprintf(stderr, "[FAIL] Homing Method 35 ZeroPos failed (zeroedPos=%.1f modeAfterHome=%d)\n", zeroedPos, cast(int)modeAfterHome);
        return 1;
    }

    /* 6c. Verify Declarative PP Setpoint-Chasing & Seamless Mid-Flight Retriggering (ZERO MoveAbs edges!) */
    shmWriteSlotInt(slotPtr(shm, axes[0].mode), CIA402_MODE_PP, monoNs());
    shmWriteSlotFloat(slotPtr(shm, axes[0].profileVel), 100_000.0, monoNs());
    shmWriteSlotFloat(slotPtr(shm, axes[0].targetPos), 20_000.0, monoNs());
    runCycles(90); /* Mid-flight (~+8,500 pulses): verify moving forward without MoveAbs pulse */
    double midPos1 = shmReadSlotFloat(slotPtr(shm, axes[0].actualPos));
    double midVel1 = shmReadSlotFloat(slotPtr(shm, axes[0].actualVel));
    bool midTr1    = shmReadSlotBool(slotPtr(shm, axes[0].targetReached)) != 0;
    if (midPos1 < 5_000.0 || midPos1 > 18_000.0 || midVel1 <= 0.0 || midTr1) {
        fprintf(stderr, "[FAIL] Declarative PP chase start failed (midPos1=%.1f midVel1=%.1f tr=%d)\n", midPos1, midVel1, midTr1 ? 1 : 0);
        return 1;
    }
    /* Extend target mid-flight from 20,000 -> 35,000 WITHOUT stopping (velocity stays > 0 on every cycle!) */
    shmWriteSlotFloat(slotPtr(shm, axes[0].targetPos), 35_000.0, monoNs());
    bool anyStopDuringExtend = false;
    for (int c = 0; c < 130; ++c) {
        runCycles(1);
        if (shmReadSlotFloat(slotPtr(shm, axes[0].actualVel)) <= 0.0) anyStopDuringExtend = true;
    }
    double midPos2 = shmReadSlotFloat(slotPtr(shm, axes[0].actualPos));
    if (anyStopDuringExtend || midPos2 <= 20_500.0) {
        fprintf(stderr, "[FAIL] Mid-flight PP extend stalled or failed to pass old 20k target (stopped=%d midPos2=%.1f)\n",
            anyStopDuringExtend ? 1 : 0, midPos2);
        return 1;
    }
    /* Reverse target mid-flight from 35,000 -> 5,000 and verify smooth arrival at 5,000! */
    shmWriteSlotFloat(slotPtr(shm, axes[0].targetPos), 5_000.0, monoNs());
    runCycles(220);
    double chasedPos = shmReadSlotFloat(slotPtr(shm, axes[0].actualPos));
    bool chasedTr    = shmReadSlotBool(slotPtr(shm, axes[0].targetReached)) != 0;
    if (fabs(chasedPos - 5_000.0) > 1e-3 || !chasedTr) {
        fprintf(stderr, "[FAIL] Mid-flight PP reverse chase to 5000 failed (pos=%.1f tr=%d)\n", chasedPos, chasedTr ? 1 : 0);
        return 1;
    }
    /* Return cleanly to PV mode (3) */
    shmWriteSlotInt(slotPtr(shm, axes[0].mode), CIA402_MODE_PV, monoNs());
    runCycles(4);

    /* 7. Verify IN3-IN6 (0x60FD) & OUT1-OUT2 (0x60FE:01) Bit Mapping */
    mech_ecat_mock_set_din_in1_to_6(cast(uint8_t)((1u << 2) | (1u << 4))); /* IN3=1, IN5=1 */
    shmWriteSlotBool(slotPtr(shm, axes[0].out1Cmd), true, monoNs());
    shmWriteSlotBool(slotPtr(shm, axes[0].out2Cmd), true, monoNs());
    runCycles(2);
    if (shmReadSlotBool(slotPtr(shm, axes[0].in3)) != 1 ||
        shmReadSlotBool(slotPtr(shm, axes[0].in4)) != 0 ||
        shmReadSlotBool(slotPtr(shm, axes[0].in5)) != 1 ||
        shmReadSlotBool(slotPtr(shm, axes[0].in6)) != 0 ||
        shmReadSlotBool(slotPtr(shm, axes[0].out1)) != 1 ||
        shmReadSlotBool(slotPtr(shm, axes[0].out2)) != 1 ||
        (mech_ecat_mock_get_raw_dout() & 0x00030000u) != 0x00030000u) {
        fprintf(stderr, "[FAIL] IN3-IN6 / OUT1-OUT2 bit mapping verification failed\n");
        return 1;
    }

    /* 8. Verify 0x0080 Fault Recovery (inject 0x7305 fault -> FaultReset edge -> re-enable) */
    mech_ecat_mock_inject_fault(0x7305);
    runCycles(2);
    if (shmReadSlotBool(slotPtr(shm, axes[0].fault)) != 1 ||
        shmReadSlotInt(slotPtr(shm, axes[0].errorCode)) != 0x7305 ||
        shmReadSlotBool(slotPtr(shm, axes[0].enabled)) != 0) {
        fprintf(stderr, "[FAIL] Injected fault 0x7305 not reflected in SHM\n");
        return 1;
    }
    shmWriteSlotBool(slotPtr(shm, axes[0].faultReset), true, monoNs());
    runCycles(2);
    shmWriteSlotBool(slotPtr(shm, axes[0].faultReset), false, monoNs());
    runCycles(8);
    if (shmReadSlotBool(slotPtr(shm, axes[0].fault)) != 0 ||
        shmReadSlotInt(slotPtr(shm, axes[0].errorCode)) != 0 ||
        shmReadSlotBool(slotPtr(shm, axes[0].enabled)) != 1) {
        fprintf(stderr, "[FAIL] FaultReset (0x0080) did not recover Axis 0 to Operation Enabled\n");
        return 1;
    }

    /* 8b. Verify SHM Slot-Shift Rebind Immunity (prevents Out1 -> In6 cross-talk on Studio restart!) */
    {
        mech_ecat_mock_set_din_in1_to_6(0);
        memset(shm, 0, MECH_SHM_TOTAL_BYTES);
        shm.header.magic    = MECH_SHM_MAGIC;
        shm.header.version_ = SHM_GVL_VERSION;
        atomicStore!(MemoryOrder.rel)(shm.header.num_globals, 1U);
        atomicStore!(MemoryOrder.rel)(shm.header.schema_gen, 7U);
        shmBeginSlotWrite(&shm.globals[0]);
        shmCopyFixedStr(shm.globals[0].family, "SYSTEM");
        shmCopyFixedStr(shm.globals[0].name, "plc_ready");
        shm.globals[0].var_type = GVL_TYPE_BOOL;
        shm.globals[0].int_val  = 1;
        shm.globals[0].num_val  = 1.0;
        shmCopyFixedStr(shm.globals[0].str_val, "true");
        shmEndSlotWrite(&shm.globals[0]);

        auto shiftedSpecs = buildMotionTagSpecs(nSlaves);
        ulong tShift = monoNs();
        foreach (ref sp; shiftedSpecs) {
            ensureShmMotionSlot(shm, sp, tShift);
        }
        /* Cached axes[0].out1 (36) now points at MOTION.AXIS0.In6 (36)!
         * First cycle MUST detect misalignment without writing Out1 into In6, then rebind cleanly. */
        rt[0] = AxisRuntimeState.init;
        runCycles(2);
        if (axes[0].in6 != 36 || axes[0].out1 != 37 || axes[0].out2 != 38) {
            fprintf(stderr, "[FAIL] Expected rebound slot indices in6=36 out1=37 out2=38, got in6=%d out1=%d out2=%d\n",
                axes[0].in6, axes[0].out1, axes[0].out2);
            return 1;
        }
        shmWriteSlotBool(slotPtr(shm, axes[0].out1Cmd), true, monoNs());
        shmWriteSlotBool(slotPtr(shm, axes[0].out2Cmd), false, monoNs());
        runCycles(2);
        if (shmReadSlotBool(slotPtr(shm, axes[0].out1)) != 1 ||
            shmReadSlotBool(slotPtr(shm, axes[0].in6)) != 0 ||
            shmReadSlotBool(&shm.globals[0]) != 1) {
            fprintf(stderr, "[FAIL] Slot-shift rebind failed: Out1=%d In6=%d plc_ready=%d\n",
                shmReadSlotBool(slotPtr(shm, axes[0].out1)),
                shmReadSlotBool(slotPtr(shm, axes[0].in6)),
                shmReadSlotBool(&shm.globals[0]));
            return 1;
        }
    }

    /* 8c. Verify CLI --bench-jog and --bench-move against a live 1 ms cyclic master worker */
    {
        shmWriteSlotBool(slotPtr(shm, axes[0].enable), false, monoNs());
        runCycles(3);
        double preJogPos = shmReadSlotFloat(slotPtr(shm, axes[0].actualPos));
        shared(bool) stopBg = false;
        auto bg = new Thread({
            while (!atomicLoad!(MemoryOrder.acq)(stopBg)) {
                shm.header.engine_heartbeat_ns = monoNs();
                bool reb = false;
                stepEthercatMasterCycle(shm, bus, axes, rt, outPdos, inPdos, nSlaves, expWkc, 1_000_000_000UL, 3.5, cycleSeq, wkcMiss, reb);
                if (reb) bindAllMotionSlots(shm, nSlaves, bus, axes, false);
                Thread.sleep(dur!"msecs"(1));
            }
        });
        bg.start();
        int jogRc   = runCliBenchJog(shmPath, confPath, 0, 5000.0, 50, true);
        double postJogPos = shmReadSlotFloat(slotPtr(shm, axes[0].actualPos));
        int moveRc1 = runCliBenchMove(shmPath, confPath, 0, -12000.0, 150000.0, true);
        double afterMove1 = shmReadSlotFloat(slotPtr(shm, axes[0].actualPos));
        int moveRc2 = runCliBenchMove(shmPath, confPath, 0, 0.0, 150000.0, true);
        double afterMove2 = shmReadSlotFloat(slotPtr(shm, axes[0].actualPos));
        atomicStore!(MemoryOrder.rel)(stopBg, true);
        bg.join();
        if (jogRc != 0 || postJogPos <= preJogPos + 50.0 ||
            shmReadSlotBool(slotPtr(shm, axes[0].jogFwd)) != 0 ||
            moveRc1 != 0 || fabs(afterMove1 - (-12000.0)) > 2.0 ||
            moveRc2 != 0 || fabs(afterMove2 - 0.0) > 2.0) {
            fprintf(stderr, "[FAIL] --bench-jog / --bench-move test failed (jogRc=%d moveRc1=%d [%.1f] moveRc2=%d [%.1f])\n",
                jogRc, moveRc1, afterMove1, moveRc2, afterMove2);
            return 1;
        }
    }

    /* 9. Verify WKC Loss Safe Disarm */
    mech_ecat_mock_force_wkc_drop(1);
    runCycles(3);
    if (shmReadSlotBool(slotPtr(shm, bus.busUp)) != 0 ||
        shmReadSlotBool(slotPtr(shm, axes[0].enable)) != 0 ||
        shmReadSlotBool(slotPtr(shm, axes[0].enabled)) != 0 ||
        outPdos[0].controlword != CIA402_CW_DISABLE_VOLTAGE) {
        fprintf(stderr, "[FAIL] WKC drop did not disarm Axis 0\n");
        return 1;
    }
    mech_ecat_mock_force_wkc_drop(0);

    /* 10. Verify Cold-Boot Tolerance (0 slaves / no carrier -> automatic OPERATIONAL + bumpless sync) */
    {
        mech_ecat_master_close();
        mech_ecat_reset_pinned_topology();
        mech_ecat_mock_enable(1);
        mech_ecat_mock_set_carrier(0);
        mech_ecat_mock_set_present_slaves(0);

        EcatConfig supCfg = cfg;
        supCfg.iface = "mock0";
        FieldbusSupervisor sup;
        sup.tier1IntervalNs = 1_000UL;
        sup.tier1BudgetNs   = 50_000_000UL;
        sup.tier2RetryNs    = 1_000UL;
        RtDiagAtomics diag;
        wkcMiss = 0;

        ulong simNs = 1_000_000_000UL;
        stepFieldbusSupervisor(sup, diag, supCfg, null, rt, outPdos, inPdos, wkcMiss, simNs, false, true);
        bool offReb = false;
        stepOfflineEthercatCycle(shm, bus, axes, 1, 0, 0, 2.5, cycleSeq, offReb);
        if (atomicLoad!(MemoryOrder.acq)(diag.busGate) != BUS_GATE_SUPERVISOR ||
            shmReadSlotBool(slotPtr(shm, bus.busUp)) != 0 ||
            slotPtr(shm, axes[0].ready).quality != GVL_QUALITY_STALE ||
            !sup.loggedWaitingLink) {
            fprintf(stderr, "[FAIL] Cold-boot no-carrier state failed\n");
            return 1;
        }

        /* Carrier comes up (e.g. switch powered), 0 slaves powered yet -> still waiting cleanly */
        mech_ecat_mock_set_carrier(1);
        simNs += 10_000_000UL;
        stepFieldbusSupervisor(sup, diag, supCfg, null, rt, outPdos, inPdos, wkcMiss, simNs, false, true);
        if (atomicLoad!(MemoryOrder.acq)(diag.busGate) != BUS_GATE_SUPERVISOR ||
            mech_ecat_is_topology_pinned() != 0) {
            fprintf(stderr, "[FAIL] Cold-boot 0-slave carrier-up state failed\n");
            return 1;
        }

        /* Pre-seed dangerous stale Enable=true & TargetPos=99999 in SHM, then power up ECR60 at pos=4321 */
        shmWriteSlotBool(slotPtr(shm, axes[0].enable), true, monoNs());
        shmWriteSlotFloat(slotPtr(shm, axes[0].targetPos), 99_999.0, monoNs());
        mech_ecat_mock_set_actual_pos(4321);
        mech_ecat_mock_set_present_slaves(1);
        simNs += 10_000_000UL;
        stepFieldbusSupervisor(sup, diag, supCfg, null, rt, outPdos, inPdos, wkcMiss, simNs, false, true);
        uint32_t baseGen = mech_ecat_get_slave_boot_gen(0);
        if (atomicLoad!(MemoryOrder.acq)(diag.busGate) != BUS_GATE_CYCLIC_OP ||
            mech_ecat_is_topology_pinned() != 1 ||
            baseGen <= 1u) {
            fprintf(stderr, "[FAIL] Cold-boot transition to OPERATIONAL or non-repeating boot_gen seed failed (bootGen=%u)\n", baseGen);
            return 1;
        }
        nSlaves = atomicLoad!(MemoryOrder.acq)(diag.slaveCount);
        expWkc  = atomicLoad!(MemoryOrder.acq)(diag.expectedWkc);
        runCycles(2);
        if (shmReadSlotBool(slotPtr(shm, bus.busUp)) != 1 ||
            shmReadSlotBool(slotPtr(shm, axes[0].enable)) != 0 ||
            shmReadSlotBool(slotPtr(shm, axes[0].enabled)) != 0 ||
            fabs(shmReadSlotFloat(slotPtr(shm, axes[0].targetPos)) - 4321.0) > 1e-3 ||
            slotPtr(shm, axes[0].actualPos).quality != GVL_QUALITY_GOOD ||
            shmReadSlotAuxU32(slotPtr(shm, axes[0].ready)) != baseGen) {
            fprintf(stderr, "[FAIL] Cold-boot bumpless sync / STALE clear failed (en=%d tpos=%.1f bootGen=%u)\n",
                shmReadSlotBool(slotPtr(shm, axes[0].enable)),
                shmReadSlotFloat(slotPtr(shm, axes[0].targetPos)),
                shmReadSlotAuxU32(slotPtr(shm, axes[0].ready)));
            return 1;
        }

        /* 11. Verify Tier-1 Watchdog ACK of 0x14 (SAFE_OP+ERROR) WITHOUT Homing Invalidation (boot_gen unchanged) */
        shmWriteSlotBool(slotPtr(shm, axes[0].enable), true, monoNs());
        runCycles(6);
        if (shmReadSlotBool(slotPtr(shm, axes[0].enabled)) != 1) {
            fprintf(stderr, "[FAIL] Axis 0 failed to arm before Tier-1 0x14 test\n");
            return 1;
        }
        shmWriteSlotFloat(slotPtr(shm, axes[0].targetPos), 80_000.0, monoNs());
        mech_ecat_mock_set_actual_pos(5100);
        mech_ecat_mock_force_al_state(cast(uint16_t)(MECH_EC_STATE_SAFE_OP | MECH_EC_STATE_ERROR), 0x001B, 0);
        runCycles(3);
        if (wkcMiss < 3 || shmReadSlotBool(slotPtr(shm, bus.busUp)) != 0 || shmReadSlotBool(slotPtr(shm, axes[0].enable)) != 0) {
            fprintf(stderr, "[FAIL] Expected WKC drop & Enable=false on SAFE_OP+ERROR\n");
            return 1;
        }
        atomicStore!(MemoryOrder.rel)(diag.busGate, BUS_GATE_SUPERVISOR);
        simNs += 5_000_000UL;
        stepFieldbusSupervisor(sup, diag, supCfg, null, rt, outPdos, inPdos, wkcMiss, simNs, false, true);
        if (atomicLoad!(MemoryOrder.acq)(diag.busGate) != BUS_GATE_CYCLIC_OP) {
            fprintf(stderr, "[FAIL] Tier-1 failed to ACK 0x14 SAFE_OP+ERROR back to OPERATIONAL\n");
            return 1;
        }
        runCycles(2);
        if (shmReadSlotBool(slotPtr(shm, bus.busUp)) != 1 ||
            shmReadSlotBool(slotPtr(shm, axes[0].enable)) != 0 ||
            shmReadSlotBool(slotPtr(shm, axes[0].enabled)) != 0 ||
            fabs(shmReadSlotFloat(slotPtr(shm, axes[0].targetPos)) - 5100.0) > 1e-3 ||
            shmReadSlotAuxU32(slotPtr(shm, axes[0].ready)) != baseGen) {
            fprintf(stderr, "[FAIL] Tier-1 0x14 post-recovery invariant failed (tpos=%.1f bootGen=%u)\n",
                shmReadSlotFloat(slotPtr(shm, axes[0].targetPos)),
                shmReadSlotAuxU32(slotPtr(shm, axes[0].ready)));
            return 1;
        }

        /* 12. Verify Tier-1 Watchdog Slave Reboot (INIT 0x01) Re-Applies CoE SDOs & Increments boot_gen (baseGen -> baseGen+1) */
        shmWriteSlotBool(slotPtr(shm, axes[0].enable), true, monoNs());
        runCycles(6);
        mech_ecat_mock_force_al_state(MECH_EC_STATE_INIT, 0, 1); /* Power cycle: wipes actual_pos=0 & SDOs */
        runCycles(3);
        atomicStore!(MemoryOrder.rel)(diag.busGate, BUS_GATE_SUPERVISOR);
        simNs += 5_000_000UL;
        stepFieldbusSupervisor(sup, diag, supCfg, null, rt, outPdos, inPdos, wkcMiss, simNs, false, true);
        uint32_t genAfterReboot = mech_ecat_get_slave_boot_gen(0);
        if (atomicLoad!(MemoryOrder.acq)(diag.busGate) != BUS_GATE_CYCLIC_OP ||
            mech_ecat_mock_get_sdo_current_ma() != 1500 ||
            mech_ecat_mock_get_sdo_steps_per_rev() != 10000) {
            fprintf(stderr, "[FAIL] Tier-1 slave reboot failed to re-apply CoE 0x2000/0x2001 SDOs\n");
            return 1;
        }
        runCycles(2);
        if (shmReadSlotBool(slotPtr(shm, bus.busUp)) != 1 ||
            shmReadSlotBool(slotPtr(shm, axes[0].enable)) != 0 ||
            fabs(shmReadSlotFloat(slotPtr(shm, axes[0].targetPos)) - 0.0) > 1e-3 ||
            genAfterReboot == baseGen ||
            shmReadSlotAuxU32(slotPtr(shm, axes[0].ready)) != genAfterReboot) {
            fprintf(stderr, "[FAIL] Tier-1 slave reboot failed to increment boot_gen (base=%u got=%u)\n",
                baseGen, shmReadSlotAuxU32(slotPtr(shm, axes[0].ready)));
            return 1;
        }

        /* 13. Verify Tier-2 Full Re-Init Across RJ45 Cable Unplug (carrier 1 -> 0 -> 1) */
        shmWriteSlotBool(slotPtr(shm, axes[0].enable), true, monoNs());
        runCycles(6);
        mech_ecat_mock_set_carrier(0);
        runCycles(3);
        atomicStore!(MemoryOrder.rel)(diag.busGate, BUS_GATE_SUPERVISOR);
        simNs += 5_000_000UL;
        stepFieldbusSupervisor(sup, diag, supCfg, null, rt, outPdos, inPdos, wkcMiss, simNs, false, true);
        stepOfflineEthercatCycle(shm, bus, axes, 1, 0, expWkc, 2.5, cycleSeq, offReb);
        if (sup.busOpen || shmReadSlotBool(slotPtr(shm, bus.busUp)) != 0 || slotPtr(shm, axes[0].actualPos).quality != GVL_QUALITY_STALE) {
            fprintf(stderr, "[FAIL] Carrier loss did not close bus & mark telemetry STALE\n");
            return 1;
        }
        mech_ecat_mock_set_actual_pos(-2750);
        mech_ecat_mock_set_carrier(1);
        simNs += 10_000_000UL;
        stepFieldbusSupervisor(sup, diag, supCfg, null, rt, outPdos, inPdos, wkcMiss, simNs, false, true);
        if (atomicLoad!(MemoryOrder.acq)(diag.busGate) != BUS_GATE_CYCLIC_OP) {
            fprintf(stderr, "[FAIL] Tier-2 failed to recover after RJ45 cable reconnect\n");
            return 1;
        }
        uint32_t genAfterTier2 = mech_ecat_get_slave_boot_gen(0);
        runCycles(2);
        if (shmReadSlotBool(slotPtr(shm, bus.busUp)) != 1 ||
            shmReadSlotBool(slotPtr(shm, axes[0].enable)) != 0 ||
            fabs(shmReadSlotFloat(slotPtr(shm, axes[0].actualPos)) - (-2750.0)) > 1e-3 ||
            fabs(shmReadSlotFloat(slotPtr(shm, axes[0].targetPos)) - (-2750.0)) > 1e-3 ||
            slotPtr(shm, axes[0].actualPos).quality != GVL_QUALITY_GOOD ||
            genAfterTier2 == genAfterReboot ||
            shmReadSlotAuxU32(slotPtr(shm, axes[0].ready)) != genAfterTier2) {
            fprintf(stderr, "[FAIL] Tier-2 reconnect post-check failed (apos=%.1f tpos=%.1f bootGen=%u)\n",
                shmReadSlotFloat(slotPtr(shm, axes[0].actualPos)),
                shmReadSlotFloat(slotPtr(shm, axes[0].targetPos)),
                shmReadSlotAuxU32(slotPtr(shm, axes[0].ready)));
            return 1;
        }

        /* 14. Verify Topology & Identity Pinning Refuses Mismatched Slave VendorID/ProductCode */
        mech_ecat_mock_set_carrier(0);
        runCycles(3);
        atomicStore!(MemoryOrder.rel)(diag.busGate, BUS_GATE_SUPERVISOR);
        simNs += 5_000_000UL;
        stepFieldbusSupervisor(sup, diag, supCfg, null, rt, outPdos, inPdos, wkcMiss, simNs, false, true);
        mech_ecat_mock_set_slave_identity(0xDEADBEEFu, 0xBAD0C0DEu);
        mech_ecat_mock_set_carrier(1);
        simNs += 10_000_000UL;
        stepFieldbusSupervisor(sup, diag, supCfg, null, rt, outPdos, inPdos, wkcMiss, simNs, false, true);
        stepOfflineEthercatCycle(shm, bus, axes, 1, 0, expWkc, 2.5, cycleSeq, offReb);
        if (atomicLoad!(MemoryOrder.acq)(diag.busGate) != BUS_GATE_SUPERVISOR ||
            shmReadSlotBool(slotPtr(shm, bus.busUp)) != 0) {
            fprintf(stderr, "[FAIL] Topology pinning failed to block wrong VendorID/ProductCode slave from OPERATIONAL\n");
            return 1;
        }
        /* Restore expected ECR60 identity -> verify automatic recovery */
        mech_ecat_mock_set_slave_identity(0x00000A88u, 0x0A880001u);
        simNs += 10_000_000UL;
        stepFieldbusSupervisor(sup, diag, supCfg, null, rt, outPdos, inPdos, wkcMiss, simNs, false, true);
        runCycles(2);
        if (atomicLoad!(MemoryOrder.acq)(diag.busGate) != BUS_GATE_CYCLIC_OP ||
            shmReadSlotBool(slotPtr(shm, bus.busUp)) != 1) {
            fprintf(stderr, "[FAIL] Failed to recover once genuine ECR60 identity was restored\n");
            return 1;
        }

        /* 15. Verify SHM Heartbeat Lease Expiry Disarms Torque While Keeping BusUp=true & Bumplessly Recovers */
        shmWriteSlotBool(slotPtr(shm, axes[0].enable), true, monoNs());
        runCycles(6);
        if (shmReadSlotBool(slotPtr(shm, axes[0].enabled)) != 1) {
            fprintf(stderr, "[FAIL] Failed to arm Axis 0 before SHM lease test\n");
            return 1;
        }
        shmWriteSlotFloat(slotPtr(shm, axes[0].targetPos), 77_777.0, monoNs());
        mech_ecat_mock_set_actual_pos(1234);
        shm.header.engine_heartbeat_ns = monoNs() - 2_500_000_000UL; /* Simulate Mech-Studio restart (>1s lease) */
        stepEthercatMasterCycle(shm, bus, axes, rt, outPdos, inPdos, nSlaves, expWkc, 1_000_000_000UL, 3.0, cycleSeq, wkcMiss, needRebind);
        if (outPdos[0].controlword != CIA402_CW_DISABLE_VOLTAGE ||
            shmReadSlotBool(slotPtr(shm, axes[0].enable)) != 0 ||
            shmReadSlotBool(slotPtr(shm, axes[0].enabled)) != 0 ||
            shmReadSlotBool(slotPtr(shm, bus.busUp)) != 1) {
            fprintf(stderr, "[FAIL] SHM lease expiry failed (cw=0x%04X en=%d enabled=%d busUp=%d)\n",
                outPdos[0].controlword,
                shmReadSlotBool(slotPtr(shm, axes[0].enable)),
                shmReadSlotBool(slotPtr(shm, axes[0].enabled)),
                shmReadSlotBool(slotPtr(shm, bus.busUp)));
            return 1;
        }
        /* Restore Mech-Studio heartbeat -> verify fault-free disarmed standby with TargetPos == ActualPos */
        runCycles(2);
        if (shmReadSlotBool(slotPtr(shm, axes[0].ready)) != 1 ||
            shmReadSlotBool(slotPtr(shm, axes[0].fault)) != 0 ||
            shmReadSlotBool(slotPtr(shm, axes[0].enable)) != 0 ||
            fabs(shmReadSlotFloat(slotPtr(shm, axes[0].targetPos)) - 1234.0) > 1e-3) {
            fprintf(stderr, "[FAIL] SHM lease recovery failed (ready=%d fault=%d en=%d tpos=%.1f)\n",
                shmReadSlotBool(slotPtr(shm, axes[0].ready)),
                shmReadSlotBool(slotPtr(shm, axes[0].fault)),
                shmReadSlotBool(slotPtr(shm, axes[0].enable)),
                shmReadSlotFloat(slotPtr(shm, axes[0].targetPos)));
            return 1;
        }
    }

    /* 16. Suite 16 — Safe NIC Auto-Discovery Filter, CoE Drive Recipe Catalog & ethercat_discovery.json */
    {
        string sysNetMock = buildPath(workDir, "sys_class_net");
        mkdirRecurse(buildPath(sysNetMock, "lo"));
        write(buildPath(sysNetMock, "lo", "type"), "772\n");

        mkdirRecurse(buildPath(sysNetMock, "wlp2s0", "device"));
        mkdirRecurse(buildPath(sysNetMock, "wlp2s0", "wireless"));
        write(buildPath(sysNetMock, "wlp2s0", "type"), "1\n");

        mkdirRecurse(buildPath(sysNetMock, "tailscale0"));
        write(buildPath(sysNetMock, "tailscale0", "type"), "65534\n");

        mkdirRecurse(buildPath(sysNetMock, "br0", "bridge"));
        write(buildPath(sysNetMock, "br0", "type"), "1\n");

        /* Virtual veth without hardware device/ symlink */
        mkdirRecurse(buildPath(sysNetMock, "eth_virt0"));
        write(buildPath(sysNetMock, "eth_virt0", "type"), "1\n");

        /* enp6s0: physical Ethernet holding default IPv4 route -> MUST SKIP */
        mkdirRecurse(buildPath(sysNetMock, "enp6s0", "device"));
        write(buildPath(sysNetMock, "enp6s0", "type"), "1\n");

        /* enp7s0: physical Ethernet holding active IPv4 subnet address -> MUST SKIP */
        mkdirRecurse(buildPath(sysNetMock, "enp7s0", "device"));
        write(buildPath(sysNetMock, "enp7s0", "type"), "1\n");

        /* enp9s0: physical Ethernet holding global IPv6 subnet address (scope 00) -> MUST SKIP */
        mkdirRecurse(buildPath(sysNetMock, "enp9s0", "device"));
        write(buildPath(sysNetMock, "enp9s0", "type"), "1\n");

        /* enp8s0: dedicated dark physical EtherCAT port (type=1, device/, only fe80:: scope 20) -> MUST ALLOW */
        mkdirRecurse(buildPath(sysNetMock, "enp8s0", "device"));
        write(buildPath(sysNetMock, "enp8s0", "type"), "1\n");

        string routeMock = buildPath(workDir, "route_s16");
        write(routeMock, "Iface\tDestination\tGateway\nenp6s0\t00000000\t0101A8C0\n");

        string inet6Mock = buildPath(workDir, "if_inet6_s16");
        write(inet6Mock,
            "fe80000000000000021122fffe334455 08 40 20 80 enp8s0\n" ~
            "20010db8000000010000000000000010 09 40 00 80 enp9s0\n"
        );

        SkippedNicEntry[] skipped16;
        auto safeCands = enumerateSafeWiredCandidateIfaces(
            sysNetMock, routeMock, inet6Mock, "", "", false, ["enp7s0"], skipped16
        );
        if (safeCands.length != 1 || safeCands[0] != "enp8s0") {
            fprintf(stderr, "[FAIL] Suite 16: Safe NIC enumerator expected ['enp8s0'], got %d candidates\n",
                cast(int)safeCands.length);
            return 1;
        }

        /* Verify embedded CoE Drive Catalog matching */
        auto catEcr = lookupDriveCatalog(0x00000A88u, 0x0A880001u, "ECR60");
        auto catGen = lookupDriveCatalog(0x00000002u, 0x12345678u, "EL7211");
        if (!catEcr.matched || catEcr.model != "ECR60" || catEcr.defaultStepsRev != 10000u ||
            catEcr.minCurrentMa != 500u || catEcr.maxCurrentMa != 6000u || catEcr.diCount != 6 ||
            catGen.matched || catGen.driveClass != "cia402_servo") {
            fprintf(stderr, "[FAIL] Suite 16: CoE Drive Recipe Catalog matching failed\n");
            return 1;
        }

        /* Verify MECH_ECAT_IFACE=auto sweep claims mock0, reaches OPERATIONAL & writes ethercat_discovery.json */
        mech_ecat_master_close();
        mech_ecat_reset_pinned_topology();
        mech_ecat_mock_enable(1);
        mech_ecat_mock_set_carrier(1);
        mech_ecat_mock_set_present_slaves(1);

        EcatConfig autoCfg = cfg;
        autoCfg.iface          = "auto";
        autoCfg.motorCurrentMa = 2800;
        autoCfg.stepsPerRev    = 10000;
        autoCfg.discoveryPath  = buildPath(workDir, "ethercat_discovery.json");
        autoCfg.hwManifestPath = buildPath(workDir, "ethercat_auto_hw.json");

        FieldbusSupervisor autoSup;
        autoSup.tier2RetryNs           = 1_000UL;
        autoSup.autoCandidatesOverride = ["mock0"];
        RtDiagAtomics autoDiag;
        int autoWkcMiss = 0;

        stepFieldbusSupervisor(autoSup, autoDiag, autoCfg, null, rt, outPdos, inPdos, autoWkcMiss, 5_000_000_000UL, false, true);
        if (atomicLoad!(MemoryOrder.acq)(autoDiag.busGate) != BUS_GATE_CYCLIC_OP ||
            autoSup.resolvedIface != "mock0" ||
            !exists(autoCfg.discoveryPath)) {
            fprintf(stderr, "[FAIL] Suite 16: MECH_ECAT_IFACE=auto sweep failed to claim mock0 & write discovery JSON\n");
            return 1;
        }
        auto discJson = parseJSON(readText(autoCfg.discoveryPath));
        if (!discJson["ok"].boolean ||
            discJson["configured_iface"].str != "auto" ||
            discJson["active_iface"].str != "mock0" ||
            !discJson["bus_operational"].boolean ||
            discJson["slaves"].array.length != 1 ||
            discJson["slaves"][0]["sdo_current_ma"].integer != 2800 ||
            discJson["slaves"][0]["sdo_steps_per_rev"].integer != 10000 ||
            discJson["slaves"][0]["catalog"]["model"].str != "ECR60") {
            fprintf(stderr, "[FAIL] Suite 16: ethercat_discovery.json payload mismatch: %s\n",
                discJson.toString().toStringz());
            return 1;
        }
    }

    /* 17. Suite 17 — Wave 1 Hardening: 32-Bit Clamps, CiA 402 Fault Reaction/Multi-Cycle Reset/PP Timeout,
     *     Vendor-Gated SDOs, Coupler Skip, Selective boot_gen, Bridge/VLAN/IPv6 NIC Skip & --discover-json Exclusivity */
    {
        mech_ecat_master_close();
        mech_ecat_reset_pinned_topology();
        mech_ecat_mock_enable(1);
        mech_ecat_mock_set_carrier(1);
        mech_ecat_mock_set_present_slaves(1);

        MechEcatSlaveInfo[MECH_ECAT_MAX_SLAVES] s17Slaves;
        int s17Wkc = 0;
        char[256] s17Err = 0;
        int s17N = mech_ecat_master_open("mock0", 1500, 10000, s17Slaves.ptr, MECH_ECAT_MAX_SLAVES, &s17Wkc, s17Err.ptr, s17Err.length);
        if (s17N != 1 || s17Wkc != 3) {
            fprintf(stderr, "[FAIL] Suite 17: failed to open mock0\n");
            return 1;
        }
        bindAllMotionSlots(shm, s17N, bus, axes, false);
        rt[0] = AxisRuntimeState.init;
        outPdos[0] = MechCia402OutPdo.init;
        inPdos[0]  = MechCia402InPdo.init;
        wkcMiss    = 0;

        auto step17 = (int count, uint hmTimeoutCycles = 30_000u) {
            for (int i = 0; i < count; ++i) {
                shm.header.engine_heartbeat_ns = monoNs();
                stepEthercatMasterCycle(shm, bus, axes, rt, outPdos, inPdos, s17N, s17Wkc, 250_000_000UL, 2.0, cycleSeq, wkcMiss, needRebind, hmTimeoutCycles);
                if (needRebind) {
                    bindAllMotionSlots(shm, s17N, bus, axes, false);
                    needRebind = false;
                }
            }
        };

        /* 17a. 32-bit targetPosF clamp (+3.0e9 / -3.0e9 without sign-wrap reversal) & +double.infinity rejection */
        shmWriteSlotBool(slotPtr(shm, axes[0].enable), true, monoNs());
        shmWriteSlotInt(slotPtr(shm, axes[0].mode), CIA402_MODE_PV, monoNs());
        step17(6);
        if (shmReadSlotBool(slotPtr(shm, axes[0].enabled)) != 1) {
            fprintf(stderr, "[FAIL] Suite 17a: failed to enable Axis 0\n");
            return 1;
        }
        mech_ecat_mock_set_actual_pos(1200);
        step17(1);

        shmWriteSlotFloat(slotPtr(shm, axes[0].targetPos), 3.0e9, monoNs());
        step17(1);
        if (outPdos[0].target_pos != int32_t.max) {
            fprintf(stderr, "[FAIL] Suite 17a: +3.0e9 targetPosF failed to clamp to int32.max (got %d)\n", outPdos[0].target_pos);
            return 1;
        }
        shmWriteSlotFloat(slotPtr(shm, axes[0].targetPos), -3.0e9, monoNs());
        step17(1);
        if (outPdos[0].target_pos != int32_t.min) {
            fprintf(stderr, "[FAIL] Suite 17a: -3.0e9 targetPosF failed to clamp to int32.min (got %d)\n", outPdos[0].target_pos);
            return 1;
        }
        /* Write raw +infinity directly into SHM slot (bypassing shmWriteSlotFloat cleanVal) and verify rejection */
        {
            auto tpSlot = slotPtr(shm, axes[0].targetPos);
            shmBeginSlotWrite(tpSlot);
            tpSlot.num_val = double.infinity;
            shmEndSlotWrite(tpSlot);
        }
        shmWriteSlotBool(slotPtr(shm, axes[0].moveAbs), true, monoNs());
        step17(1);
        shmWriteSlotBool(slotPtr(shm, axes[0].moveAbs), false, monoNs());
        if (outPdos[0].target_pos != 1200 || !ecatIsFinite(shmReadSlotFloat(slotPtr(shm, axes[0].targetPos)))) {
            fprintf(stderr, "[FAIL] Suite 17a: +double.infinity targetPosF was not rejected (outPdo.target_pos=%d)\n", outPdos[0].target_pos);
            return 1;
        }

        /* 17b. Fault Reaction Active (0x004F == 0x000F) holds ramp until 0x0008 + multi-cycle 0x0080 reset */
        mech_ecat_mock_set_fault_reset_min_cycles(4);
        mech_ecat_mock_inject_fault_reaction(0x3210, 4);
        step17(1); /* Reads 0x000F on next cycle */
        /* Assert FaultReset prematurely DURING 0x000F ramp: must NOT send 0x0000 or consume FaultReset edge! */
        shmWriteSlotBool(slotPtr(shm, axes[0].faultReset), true, monoNs());
        step17(4); /* Ramp completes 0x000F -> 0x0008 */
        if (mech_ecat_mock_get_fault_reaction_aborted() != 0) {
            fprintf(stderr, "[FAIL] Suite 17b: Fault Reaction Active (0x000F) ramp was aborted by premature 0x0000!\n");
            return 1;
        }
        /* Hold FaultReset across 4-cycle minimum 0x0080 requirement -> 0x0000 -> 0x0006 -> 0x0007 -> 0x000F */
        step17(5);
        shmWriteSlotBool(slotPtr(shm, axes[0].faultReset), false, monoNs());
        step17(8);
        mech_ecat_mock_set_fault_reset_min_cycles(1);
        if (shmReadSlotBool(slotPtr(shm, axes[0].fault)) != 0 ||
            shmReadSlotInt(slotPtr(shm, axes[0].errorCode)) != 0 ||
            shmReadSlotBool(slotPtr(shm, axes[0].enabled)) != 1) {
            fprintf(stderr, "[FAIL] Suite 17b: Multi-cycle 0x0080 fault reset failed (fault=%d err=0x%llX en=%d)\n",
                shmReadSlotBool(slotPtr(shm, axes[0].fault)),
                shmReadSlotInt(slotPtr(shm, axes[0].errorCode)),
                shmReadSlotBool(slotPtr(shm, axes[0].enabled)));
            return 1;
        }

        /* 17c. PP Set-Point Acknowledge (Bit 12) timeout raises 0xFF11 fault instead of faking PP_MOVING */
        mech_ecat_mock_suppress_pp_ack(1);
        shmWriteSlotFloat(slotPtr(shm, axes[0].targetPos), 25_000.0, monoNs());
        shmWriteSlotBool(slotPtr(shm, axes[0].moveAbs), true, monoNs());
        step17(2);
        shmWriteSlotBool(slotPtr(shm, axes[0].moveAbs), false, monoNs());
        step17(22);
        mech_ecat_mock_suppress_pp_ack(0);
        if (shmReadSlotBool(slotPtr(shm, axes[0].fault)) != 1 ||
            shmReadSlotInt(slotPtr(shm, axes[0].errorCode)) != MECH_ECAT_ERR_PP_HANDSHAKE ||
            shmReadSlotBool(slotPtr(shm, axes[0].targetReached)) != 0 ||
            (outPdos[0].controlword & CIA402_CW_BIT_NEW_SETPOINT) != 0) {
            fprintf(stderr, "[FAIL] Suite 17c: PP Bit-12 timeout did not raise 0xFF11 fault & clear Bit 4 (fault=%d err=0x%llX tr=%d cw=0x%04X)\n",
                shmReadSlotBool(slotPtr(shm, axes[0].fault)),
                shmReadSlotInt(slotPtr(shm, axes[0].errorCode)),
                shmReadSlotBool(slotPtr(shm, axes[0].targetReached)),
                outPdos[0].controlword);
            return 1;
        }
        /* Clear 0xFF11 via FaultReset edge */
        shmWriteSlotBool(slotPtr(shm, axes[0].faultReset), true, monoNs());
        step17(2);
        shmWriteSlotBool(slotPtr(shm, axes[0].faultReset), false, monoNs());
        step17(6);
        if (shmReadSlotBool(slotPtr(shm, axes[0].fault)) != 0 || shmReadSlotBool(slotPtr(shm, axes[0].enabled)) != 1) {
            fprintf(stderr, "[FAIL] Suite 17c: FaultReset did not clear PP handshake fault\n");
            return 1;
        }

        /* 17d. HM Bit 13 (0x2000 HomingError) fault & TargetPos == ActualPos sync on HM completion */
        mech_ecat_mock_inject_homing_error(1);
        shmWriteSlotBool(slotPtr(shm, axes[0].home), true, monoNs());
        step17(2);
        shmWriteSlotBool(slotPtr(shm, axes[0].home), false, monoNs());
        step17(6);
        mech_ecat_mock_inject_homing_error(0);
        if (shmReadSlotBool(slotPtr(shm, axes[0].fault)) != 1 ||
            shmReadSlotInt(slotPtr(shm, axes[0].errorCode)) != MECH_ECAT_ERR_HM_HANDSHAKE) {
            fprintf(stderr, "[FAIL] Suite 17d: HM Bit 13 HomingError did not raise 0xFF12 fault\n");
            return 1;
        }
        shmWriteSlotBool(slotPtr(shm, axes[0].faultReset), true, monoNs());
        step17(2);
        shmWriteSlotBool(slotPtr(shm, axes[0].faultReset), false, monoNs());
        step17(6);
        mech_ecat_mock_set_actual_pos(8888);
        shmWriteSlotFloat(slotPtr(shm, axes[0].targetPos), 55_555.0, monoNs());
        shmWriteSlotBool(slotPtr(shm, axes[0].home), true, monoNs());
        step17(2);
        shmWriteSlotBool(slotPtr(shm, axes[0].home), false, monoNs());
        step17(10);
        if (fabs(shmReadSlotFloat(slotPtr(shm, axes[0].actualPos)) - 0.0) > 1e-3 ||
            fabs(shmReadSlotFloat(slotPtr(shm, axes[0].targetPos)) - 0.0) > 1e-3) {
            fprintf(stderr, "[FAIL] Suite 17d: HM completion did not sync TargetPos = ActualPos (tpos=%.1f)\n",
                shmReadSlotFloat(slotPtr(shm, axes[0].targetPos)));
            return 1;
        }

        /* 17e. Safe DO de-energize on 250ms Studio heartbeat expiry + Ready.forced aux_u32 update + quiesceAndMarkShmOfflineOnExit */
        shmWriteSlotBool(slotPtr(shm, axes[0].out1Cmd), true, monoNs());
        shmWriteSlotBool(slotPtr(shm, axes[0].out2Cmd), true, monoNs());
        step17(2);
        if (outPdos[0].digital_out == 0) {
            fprintf(stderr, "[FAIL] Suite 17e: expected non-zero digital_out before SHM lease expiry\n");
            return 1;
        }
        uint32_t preStaleDisarmGen = shmReadSlotAuxU32(slotPtr(shm, bus.slaveCount));
        shm.header.engine_heartbeat_ns = monoNs() - 350_000_000UL; /* > 250 ms default timeout */
        stepEthercatMasterCycle(shm, bus, axes, rt, outPdos, inPdos, s17N, s17Wkc, 250_000_000UL, 2.0, cycleSeq, wkcMiss, needRebind);
        if (outPdos[0].digital_out != 0 ||
            outPdos[0].controlword != CIA402_CW_DISABLE_VOLTAGE ||
            shmReadSlotAuxU32(slotPtr(shm, bus.slaveCount)) == preStaleDisarmGen) {
            fprintf(stderr, "[FAIL] Suite 17e: 250ms SHM stale did not zero digital_out & bump disarm_gen (dout=0x%X)\n",
                outPdos[0].digital_out);
            return 1;
        }
        /* Force Ready slot and verify aux_u32 (bootGen) still updates unconditionally */
        auto rdySlot = slotPtr(shm, axes[0].ready);
        shmWriteSlotAuxU32(rdySlot, 99u);
        atomicStore!(MemoryOrder.rel)(rdySlot.forced, cast(ubyte)1);
        step17(1);
        atomicStore!(MemoryOrder.rel)(rdySlot.forced, cast(ubyte)0);
        if (shmReadSlotAuxU32(rdySlot) != mech_ecat_get_slave_boot_gen(0)) {
            fprintf(stderr, "[FAIL] Suite 17e: Ready.aux_u32 did not update while slot.forced == 1\n");
            return 1;
        }
        quiesceAndMarkShmOfflineOnExit(shm, bus, axes, outPdos, inPdos, 1, s17N, true);
        if (shmReadSlotBool(slotPtr(shm, bus.busUp)) != 0 ||
            slotPtr(shm, bus.busUp).quality != GVL_QUALITY_STALE ||
            slotPtr(shm, bus.heartbeat).quality != GVL_QUALITY_STALE ||
            shmReadSlotBool(slotPtr(shm, axes[0].ready)) != 0 ||
            shmReadSlotBool(slotPtr(shm, axes[0].enabled)) != 0 ||
            slotPtr(shm, axes[0].actualPos).quality != GVL_QUALITY_STALE ||
            outPdos[0].digital_out != 0) {
            fprintf(stderr, "[FAIL] Suite 17e: quiesceAndMarkShmOfflineOnExit failed to mark SHM STALE & safe-off\n");
            return 1;
        }

        /* 17f. Non-Rtelligent vendor_id (0x000001DD Delta) skips 0x2000/0x2001 SDOs + EK1100 coupler skipped + selective 2-slave boot_gen */
        mech_ecat_master_close();
        mech_ecat_reset_pinned_topology();
        mech_ecat_mock_enable(1);
        mech_ecat_mock_set_slave_identity(0x000001DDu, 0x10305070u);
        s17N = mech_ecat_master_open("mock0", 2200, 10000, s17Slaves.ptr, MECH_ECAT_MAX_SLAVES, &s17Wkc, s17Err.ptr, s17Err.length);
        if (s17N != 1 ||
            mech_ecat_mock_get_sdo_current_ma() != 0 ||
            mech_ecat_mock_get_sdo_steps_per_rev() != 0 ||
            s17Slaves[0].motor_current_ma != 0 ||
            s17Slaves[0].steps_per_rev != 0) {
            fprintf(stderr, "[FAIL] Suite 17f: Non-Rtelligent vendor 0x000001DD received proprietary 0x2000/0x2001 SDO writes!\n");
            return 1;
        }

        /* Slot 1 EK1100 coupler + Slot 2 ECR60 drive -> only 1 CiA 402 drive axis mapped */
        mech_ecat_master_close();
        mech_ecat_reset_pinned_topology();
        mech_ecat_mock_enable(1);
        mech_ecat_mock_set_present_slaves(2);
        mech_ecat_mock_set_slot1_coupler(1);
        s17N = mech_ecat_master_open("mock0", 1800, 10000, s17Slaves.ptr, MECH_ECAT_MAX_SLAVES, &s17Wkc, s17Err.ptr, s17Err.length);
        if (s17N != 1 || s17Slaves[0].slave_index != 2 || mech_ecat_mock_get_sdo_current_ma() != 1800) {
            fprintf(stderr, "[FAIL] Suite 17f: EK1100 coupler in slot 1 was not skipped cleanly (nAxes=%d slot=%u)\n",
                s17N, s17Slaves[0].slave_index);
            return 1;
        }

        /* Selective 2-drive boot_gen: Slave 1 stays OP while Slave 2 drops to INIT -> only Axis 1 boot_gen increments */
        mech_ecat_master_close();
        mech_ecat_reset_pinned_topology();
        mech_ecat_mock_enable(1);
        mech_ecat_mock_set_present_slaves(2);
        mech_ecat_mock_set_slot1_coupler(0);
        s17N = mech_ecat_master_open("mock0", 1500, 10000, s17Slaves.ptr, MECH_ECAT_MAX_SLAVES, &s17Wkc, s17Err.ptr, s17Err.length);
        uint32_t ax0GenBefore = mech_ecat_get_slave_boot_gen(0);
        uint32_t ax1GenBefore = mech_ecat_get_slave_boot_gen(1);
        mech_ecat_mock_set_slave_al_state(2, MECH_EC_STATE_INIT);
        uint32_t rebMask = 0;
        char[256] t1Ev = 0;
        int t1Rc = mech_ecat_tier1_check(inPdos.ptr, s17N, &rebMask, t1Ev.ptr, t1Ev.length);
        if (s17N != 2 || t1Rc != 1 ||
            mech_ecat_get_slave_boot_gen(0) != ax0GenBefore ||
            mech_ecat_get_slave_boot_gen(1) == ax1GenBefore) {
            fprintf(stderr, "[FAIL] Suite 17f: Selective boot_gen failed (ax0: %u->%u, ax1: %u->%u)\n",
                ax0GenBefore, mech_ecat_get_slave_boot_gen(0), ax1GenBefore, mech_ecat_get_slave_boot_gen(1));
            return 1;
        }

        /* 17g. Extended NIC safety (master, brport, upper_*, /proc/net/vlan/config, zt0, IPv6 scope 10) & --discover-json exclusivity */
        string sysNet17 = buildPath(workDir, "sys_net_17");
        mkdirRecurse(buildPath(sysNet17, "enp1s0", "device"));
        mkdirRecurse(buildPath(sysNet17, "enp1s0", "master"));
        write(buildPath(sysNet17, "enp1s0", "type"), "1\n");

        mkdirRecurse(buildPath(sysNet17, "enp2s0", "device"));
        mkdirRecurse(buildPath(sysNet17, "enp2s0", "brport"));
        write(buildPath(sysNet17, "enp2s0", "type"), "1\n");

        mkdirRecurse(buildPath(sysNet17, "enp3s0", "device"));
        mkdirRecurse(buildPath(sysNet17, "enp3s0", "upper_vlan10"));
        write(buildPath(sysNet17, "enp3s0", "type"), "1\n");

        mkdirRecurse(buildPath(sysNet17, "enp4s0", "device"));
        write(buildPath(sysNet17, "enp4s0", "type"), "1\n");

        mkdirRecurse(buildPath(sysNet17, "enp5s0", "device"));
        write(buildPath(sysNet17, "enp5s0", "type"), "1\n");

        mkdirRecurse(buildPath(sysNet17, "zt0", "device"));
        write(buildPath(sysNet17, "zt0", "type"), "1\n");

        mkdirRecurse(buildPath(sysNet17, "enp8s0", "device"));
        write(buildPath(sysNet17, "enp8s0", "type"), "1\n");

        string vlan17 = buildPath(workDir, "vlan_config_17");
        write(vlan17, "VLAN Dev name | VLAN ID\nenp4s0.20 | 20 | enp4s0\n");

        string inet6_17 = buildPath(workDir, "if_inet6_17");
        write(inet6_17,
            "fe80000000000000021122fffe334455 08 40 20 80 enp8s0\n" ~
            "fec00000000000010000000000000001 05 40 10 80 enp5s0\n"
        );

        SkippedNicEntry[] skipped17;
        auto safe17 = enumerateSafeWiredCandidateIfaces(
            sysNet17, "", inet6_17, "", "", false, null, skipped17, vlan17
        );
        if (safe17.length != 1 || safe17[0] != "enp8s0") {
            fprintf(stderr, "[FAIL] Suite 17g: Extended NIC safety expected only ['enp8s0'], got %d candidates\n",
                cast(int)safe17.length);
            return 1;
        }

        /* Verify --discover-json rejects appended --discovery-out, --bench-move, --iface, --write-conf with exit code 2 */
        string selfBin = thisExePath();
        auto rBad1 = execute([selfBin, "--discover-json", "--discovery-out", buildPath(workDir, "pwn.json")]);
        auto rBad2 = execute([selfBin, "--discover-json", "--bench-move", "1000"]);
        auto rBad3 = execute([selfBin, "--discover-json", "--iface", "lo"]);
        auto rBad4 = execute([selfBin, "--write-conf"]);
        if (rBad1.status != 2 || rBad2.status != 2 || rBad3.status != 2 || rBad4.status != 2 ||
            exists(buildPath(workDir, "pwn.json"))) {
            fprintf(stderr, "[FAIL] Suite 17g: --discover-json exclusivity failed (rc=%d,%d,%d,%d)\n",
                rBad1.status, rBad2.status, rBad3.status, rBad4.status);
            return 1;
        }
    }

    /* 18. Suite 18 (Wave 2): SHM v3 (4096 slots > 512), createLowLevelThread 1 kHz cycle, aux_u32 & SIM_MODE safe-off */
    {
        string shm18Path = buildPath(workDir, "shm_v3_4096_gate");
        int fd18 = -1;
        MechShmLayout* shm18 = createTestShmGvl(shm18Path, fd18);
        if (shm18 is null) {
            fprintf(stderr, "[FAIL] Suite 18: createTestShmGvl failed\n");
            return 1;
        }
        scope(exit) {
            if (shm18 !is null) munmap(shm18, MECH_SHM_TOTAL_BYTES);
            if (fd18 >= 0) close(fd18);
        }

        /* Pre-seed 3900 dummy globals so MOTION.* slots bind cleanly in high SHM v3 indices (3900..3937 >> 512!) */
        atomicStore!(MemoryOrder.rel)(shm18.header.num_globals, 3900U);
        for (uint g = 0; g < 3900U; ++g) {
            char[32] nm = 0;
            snprintf(nm.ptr, nm.length, "pad_var_%u", g);
            shmCopyFixedStr(shm18.globals[g].family, "PAD");
            shmCopyFixedStr(shm18.globals[g].name, shmFixedCStrSlice(nm));
            shm18.globals[g].var_type = GVL_TYPE_INT;
            shm18.globals[g].quality  = GVL_QUALITY_GOOD;
        }
        atomicStore!(MemoryOrder.rel)(shm18.header.schema_gen, 5U);
        shm18.header.engine_heartbeat_ns = monoNs();

        mech_ecat_master_close();
        mech_ecat_reset_pinned_topology();
        mech_ecat_mock_enable(1);
        mech_ecat_mock_set_carrier(1);
        mech_ecat_mock_set_present_slaves(1);
        MechEcatSlaveInfo[MECH_ECAT_MAX_SLAVES] s18Slaves;
        int s18Wkc = 0;
        char[256] e18 = 0;
        if (mech_ecat_master_open("mock0", 1500, 10000, s18Slaves.ptr, MECH_ECAT_MAX_SLAVES, &s18Wkc, e18.ptr, cast(int)e18.length) != 1) {
            fprintf(stderr, "[FAIL] Suite 18: mock0 open failed\n");
            return 1;
        }

        AxisRuntimeState[MECH_ECAT_MAX_SLAVES] rt18;
        MechCia402OutPdo[MECH_ECAT_MAX_SLAVES] out18;
        MechCia402InPdo[MECH_ECAT_MAX_SLAVES] in18;
        RtDiagAtomics diag18;
        atomicStore!(MemoryOrder.rel)(diag18.slaveCount, 1);
        atomicStore!(MemoryOrder.rel)(diag18.expectedWkc, s18Wkc);
        atomicStore!(MemoryOrder.rel)(diag18.busGate, BUS_GATE_CYCLIC_OP);
        int wkcMiss18 = 0;

        EcatRtLoopContext ctx18;
        ctx18.shm                 = shm18;
        ctx18.shmFd               = fd18;
        ctx18.cachedMechGid       = -1;
        ctx18.boundAxes           = 1;
        ctx18.periodNs            = 1_000_000UL; /* 1 kHz */
        ctx18.leaseTimeoutNs      = 0UL;
        ctx18.homingTimeoutCycles = 500u;
        ctx18.elevateRt           = false;
        ctx18.maxCycles           = 12;
        ctx18.rtStatePtr          = rt18.ptr;
        ctx18.outPdosPtr          = out18.ptr;
        ctx18.inPdosPtr           = in18.ptr;
        ctx18.diagPtr             = &diag18;
        ctx18.wkcMissStreakPtr    = &wkcMiss18;

        bindAllMotionSlotsNogc(shm18, 1, ctx18.busSlots, ctx18.axisSlots);
        ctx18.boundSchemaGen  = atomicLoad!(MemoryOrder.acq)(shm18.header.schema_gen);
        ctx18.boundNumGlobals = atomicLoad!(MemoryOrder.acq)(shm18.header.num_globals);

        if (ctx18.busSlots.busUp < 3900 || ctx18.axisSlots[0].enable < 3900 || ctx18.axisSlots[0].out2 < 3900) {
            fprintf(stderr, "[FAIL] Suite 18a: expected SHM v3 slots >= 3900, got busUp=%d enable=%d\n",
                ctx18.busSlots.busUp, ctx18.axisSlots[0].enable);
            return 1;
        }

        /* Arm Axis 0 and Out1Cmd on unregistered createLowLevelThread */
        shmWriteSlotBool(slotPtr(shm18, ctx18.axisSlots[0].enable), true, monoNs());
        shmWriteSlotBool(slotPtr(shm18, ctx18.axisSlots[0].out1Cmd), true, monoNs());

        ThreadID tid18 = createLowLevelThread(&ctx18.run);
        if (tid18 == ThreadID.init) {
            fprintf(stderr, "[FAIL] Suite 18b: createLowLevelThread returned ThreadID.init\n");
            return 1;
        }
        joinLowLevelThread(tid18);
        /* Ownership of fd18 stays with scope(exit) if not reopened */
        shm18 = ctx18.shm;
        fd18  = ctx18.shmFd;

        if (!atomicLoad!(MemoryOrder.acq)(ctx18.startedLowLevel) ||
            atomicLoad!(MemoryOrder.acq)(ctx18.completedCycles) != 12 ||
            shmReadSlotBool(slotPtr(shm18, ctx18.busSlots.busUp)) != 1 ||
            shmReadSlotBool(slotPtr(shm18, ctx18.axisSlots[0].enabled)) != 1 ||
            out18[0].controlword != CIA402_CW_ENABLE_OPERATION ||
            out18[0].digital_out == 0 ||
            shmReadSlotAuxU32(slotPtr(shm18, ctx18.axisSlots[0].ready)) != mech_ecat_get_slave_boot_gen(0)) {
            fprintf(stderr, "[FAIL] Suite 18b/c: low-level 1kHz loop or aux_u32 boot_gen failed (lowLevel=%d cyc=%lld en=%d cw=0x%04X dout=0x%X)\n",
                atomicLoad!(MemoryOrder.acq)(ctx18.startedLowLevel) ? 1 : 0,
                cast(long)atomicLoad!(MemoryOrder.acq)(ctx18.completedCycles),
                shmReadSlotBool(slotPtr(shm18, ctx18.axisSlots[0].enabled)),
                out18[0].controlword,
                out18[0].digital_out);
            return 1;
        }

        /* 18d. Activate SIM_MODE (shm.header.sim_mode = 1): physical controlword MUST clamp to 0x0000 and digital_out = 0
         * even while SHM Enable=true, Out1Cmd=true, Out2Cmd=true, and MoveAbs=true! */
        atomicStore!(MemoryOrder.rel)(shm18.header.sim_mode, 1U);
        shmWriteSlotBool(slotPtr(shm18, ctx18.axisSlots[0].enable), true, monoNs());
        shmWriteSlotBool(slotPtr(shm18, ctx18.axisSlots[0].out1Cmd), true, monoNs());
        shmWriteSlotBool(slotPtr(shm18, ctx18.axisSlots[0].out2Cmd), true, monoNs());
        shmWriteSlotBool(slotPtr(shm18, ctx18.axisSlots[0].moveAbs), true, monoNs());
        shmWriteSlotFloat(slotPtr(shm18, ctx18.axisSlots[0].targetPos), 50_000.0, monoNs());

        long cycSim = 12;
        bool rebSim = false;
        stepEthercatMasterCycle(
            shm18, ctx18.busSlots, ctx18.axisSlots, rt18, out18, in18,
            1, s18Wkc, 0UL, 1.5, cycSim, wkcMiss18, rebSim
        );
        if (out18[0].controlword != CIA402_CW_DISABLE_VOLTAGE ||
            out18[0].digital_out != 0 ||
            (mech_ecat_mock_get_raw_dout() & 0x00030003u) != 0 ||
            !rt18[0].reseedTargetOnReconnect) {
            fprintf(stderr, "[FAIL] Suite 18d: sim_mode==1 failed to clamp physical controlword=0x0000 & digital_out=0 (cw=0x%04X dout=0x%X)\n",
                out18[0].controlword, out18[0].digital_out);
            return 1;
        }

        /* Return sim_mode -> 0: verify bumpless reseed disarms SHM Enable=false instead of lunging to 50,000! */
        atomicStore!(MemoryOrder.rel)(shm18.header.sim_mode, 0U);
        stepEthercatMasterCycle(
            shm18, ctx18.busSlots, ctx18.axisSlots, rt18, out18, in18,
            1, s18Wkc, 0UL, 1.5, cycSim, wkcMiss18, rebSim
        );
        if (shmReadSlotBool(slotPtr(shm18, ctx18.axisSlots[0].enable)) != 0 ||
            fabs(shmReadSlotFloat(slotPtr(shm18, ctx18.axisSlots[0].targetPos)) - cast(double)in18[0].actual_pos) > 1e-3) {
            fprintf(stderr, "[FAIL] Suite 18d: exiting sim_mode did not bumplessly disarm & sync TargetPos\n");
            return 1;
        }
        mech_ecat_master_close();
    }

    /* 19. Suite 19 (Wave 2.1 Audit Lockdown): HM_WAIT_ACK 0x1400 (Bit12+Bit10), MECH_ECAT_BUS_ID, /usb NIC skip & Zero-memset Guest SHM Re-Attach */
    {
        /* 19a. Verify HM_WAIT_ACK holds while 0x1000 (Bit 12) is set WITHOUT 0x0400 (Bit 10), completing only when 0x1400 arrives */
        string shm19Path = buildPath(workDir, "shm_s19_gate");
        int fd19 = -1;
        MechShmLayout* shm19 = createTestShmGvl(shm19Path, fd19);
        if (shm19 is null) {
            fprintf(stderr, "[FAIL] Suite 19: createTestShmGvl failed\n");
            return 1;
        }
        scope(exit) {
            if (shm19 !is null) munmap(shm19, MECH_SHM_TOTAL_BYTES);
            if (fd19 >= 0) close(fd19);
            setActiveEcatBusId("ECAT");
        }
        shm19.header.engine_heartbeat_ns = monoNs();

        mech_ecat_master_close();
        mech_ecat_mock_enable(1);
        mech_ecat_mock_set_hm_target_reached_delay(4); /* 4 cycles of 0x1000 without 0x0400 before 0x1400 */
        MechEcatSlaveInfo[MECH_ECAT_MAX_SLAVES] s19Slaves;
        int s19Wkc = 0;
        char[256] e19 = 0;
        if (mech_ecat_master_open("mock0", 1500, 10000, s19Slaves.ptr, MECH_ECAT_MAX_SLAVES, &s19Wkc, e19.ptr, cast(int)e19.length) != 1) {
            fprintf(stderr, "[FAIL] Suite 19a: mock0 open failed\n");
            return 1;
        }
        mech_ecat_mock_set_actual_pos(12_345);

        EcatBusSlots bus19;
        AxisSlots[MECH_ECAT_MAX_SLAVES] ax19;
        AxisRuntimeState[MECH_ECAT_MAX_SLAVES] rt19;
        MechCia402OutPdo[MECH_ECAT_MAX_SLAVES] out19;
        MechCia402InPdo[MECH_ECAT_MAX_SLAVES] in19;
        int wkcMiss19 = 0;
        long cyc19 = 0;
        bool reb19 = false;
        bindAllMotionSlotsNogc(shm19, 1, bus19, ax19);

        shmWriteSlotBool(slotPtr(shm19, ax19[0].enable), true, monoNs());
        for (int k = 0; k < 10; ++k) {
            shm19.header.engine_heartbeat_ns = monoNs();
            stepEthercatMasterCycle(shm19, bus19, ax19, rt19, out19, in19, 1, s19Wkc, 0UL, 1.0, cyc19, wkcMiss19, reb19);
        }
        /* Trigger Homing: during delay cycles (sw has 0x1000 without 0x0400), R.seq MUST stay HM_WAIT_ACK! */
        shmWriteSlotBool(slotPtr(shm19, ax19[0].home), true, monoNs());
        bool sawHeldInHmWaitAck = false;
        bool completedHm = false;
        for (int k = 0; k < 14; ++k) {
            shm19.header.engine_heartbeat_ns = monoNs();
            stepEthercatMasterCycle(shm19, bus19, ax19, rt19, out19, in19, 1, s19Wkc, 0UL, 1.0, cyc19, wkcMiss19, reb19);
            if ((in19[0].statusword & 0x1400u) == 0x1000u) {
                if (rt19[0].seq != AxisSeqState.HM_WAIT_ACK) {
                    fprintf(stderr, "[FAIL] Suite 19a: HM_WAIT_ACK completed prematurely on 0x1000 without Bit 10 (0x0400)!\n");
                    return 1;
                }
                sawHeldInHmWaitAck = true;
            }
            if (sawHeldInHmWaitAck && rt19[0].seq == AxisSeqState.IDLE_PV && (in19[0].statusword & 0x1400u) == 0x1400u) {
                completedHm = true;
                break;
            }
        }
        mech_ecat_mock_set_hm_target_reached_delay(0);
        if (!sawHeldInHmWaitAck || !completedHm) {
            fprintf(stderr, "[FAIL] Suite 19a: HM 0x1400 settle sequence failed (held=%d done=%d)\n",
                sawHeldInHmWaitAck ? 1 : 0, completedHm ? 1 : 0);
            return 1;
        }

        /* 19b. Verify MECH_ECAT_BUS_ID="ECAT1" registers MOTION.ECAT1.* and MOTION.ECAT1.AXIS0.* cleanly */
        setActiveEcatBusId("ECAT1");
        EcatBusSlots bus19b;
        AxisSlots[MECH_ECAT_MAX_SLAVES] ax19b;
        bindAllMotionSlotsNogc(shm19, 1, bus19b, ax19b);
        if (shmFindSlotBySlice(shm19, "MOTION.ECAT1.BusUp", false) < 0 ||
            shmFindSlotBySlice(shm19, "MOTION.ECAT1.AXIS0.Enable", false) < 0 ||
            !areMotionSlotsAligned(shm19, bus19b, ax19b, 1)) {
            fprintf(stderr, "[FAIL] Suite 19b: MECH_ECAT_BUS_ID=ECAT1 slot binding failed\n");
            return 1;
        }
        setActiveEcatBusId("ECAT");

        /* 19c. Verify /usb sysfs device symlink and enx* USB NICs are rejected by shouldSkipEcatCandidateIface */
        string sysUsbDir = buildPath(workDir, "sys_usb_net");
        mkdirRecurse(buildPath(sysUsbDir, "pci0000:00/usb1/1-2:1.0"));
        mkdirRecurse(buildPath(sysUsbDir, "enp0s20f0u2"));
        symlink("../pci0000:00/usb1/1-2:1.0", buildPath(sysUsbDir, "enp0s20f0u2/device"));
        write(buildPath(sysUsbDir, "enp0s20f0u2/type"), "1\n");
        string usbReason1, usbReason2;
        if (!shouldSkipEcatCandidateIface("enp0s20f0u2", null, sysUsbDir, usbReason1) ||
            !shouldSkipEcatCandidateIface("enx00e04c680001", null, "", usbReason2)) {
            fprintf(stderr, "[FAIL] Suite 19c: USB Ethernet NIC was not skipped (r1=%.*s r2=%.*s)\n",
                cast(int)usbReason1.length, usbReason1.ptr, cast(int)usbReason2.length, usbReason2.ptr);
            return 1;
        }

        /* 19d. Verify Zero-memset Guest SHM Re-Attach: corrupting magic=0 disarms drive (0x0000) WITHOUT zeroing Studio's slots,
         * and atomic rename of a new SHM inode cleanly re-attaches! */
        shmWriteSlotInt(&shm19.globals[0], 0x1234_5678L, monoNs());
        shm19.header.magic = 0U; /* Simulate Studio mid-transition / invalid header */

        RtDiagAtomics diag19;
        atomicStore!(MemoryOrder.rel)(diag19.slaveCount, 1);
        atomicStore!(MemoryOrder.rel)(diag19.expectedWkc, s19Wkc);
        atomicStore!(MemoryOrder.rel)(diag19.busGate, BUS_GATE_CYCLIC_OP);

        EcatRtLoopContext ctx19;
        ctx19.shm                 = shm19;
        ctx19.shmFd               = -1; /* keep fd19 owned by scope(exit) */
        ctx19.cachedMechGid       = -1;
        ctx19.boundAxes           = 1;
        ctx19.periodNs            = 500_000UL;
        ctx19.leaseTimeoutNs      = 0UL;
        ctx19.elevateRt           = false;
        ctx19.maxCycles           = 4;
        ctx19.busSlots            = bus19;
        ctx19.axisSlots           = ax19;
        ctx19.rtStatePtr          = rt19.ptr;
        ctx19.outPdosPtr          = out19.ptr;
        ctx19.inPdosPtr           = in19.ptr;
        ctx19.diagPtr             = &diag19;
        ctx19.wkcMissStreakPtr    = &wkcMiss19;

        ThreadID tid19a = createLowLevelThread(&ctx19.run);
        joinLowLevelThread(tid19a);
        if (out19[0].controlword != CIA402_CW_DISABLE_VOLTAGE ||
            shmReadSlotInt(&shm19.globals[0]) != 0x1234_5678L ||
            shm19.header.magic != 0U) {
            fprintf(stderr, "[FAIL] Suite 19d: sidecar failed to disarm or illegally memset Studio SHM (cw=0x%04X slot0=%lld magic=0x%X)\n",
                out19[0].controlword, cast(long)shmReadSlotInt(&shm19.globals[0]), shm19.header.magic);
            return 1;
        }

        /* Atomically publish a fresh SHM image onto shm19Path and verify st_ino re-attach */
        int fd19New = -1;
        MechShmLayout* shm19New = createTestShmGvl(shm19Path, fd19New);
        if (shm19New is null) return 1;
        shm19New.header.engine_heartbeat_ns = monoNs();
        stat_t st19New;
        fstat(fd19New, &st19New);
        close(fd19New);
        munmap(shm19New, MECH_SHM_TOTAL_BYTES);

        memcpy(ctx19.shmPathZ.ptr, shm19Path.ptr, shm19Path.length);
        ctx19.shmPathZ[shm19Path.length] = 0;
        ctx19.shm            = null;
        ctx19.shmFd          = -1;
        ctx19.boundShmIno    = 0;
        ctx19.completedCycles = 0;
        ctx19.maxCycles      = 6;
        atomicStore!(MemoryOrder.rel)(diag19.latestDiskShmIno, cast(ulong)st19New.st_ino);

        ThreadID tid19b = createLowLevelThread(&ctx19.run);
        joinLowLevelThread(tid19b);
        bool reattachedOk = (ctx19.shm !is null && ctx19.boundShmIno == cast(ulong)st19New.st_ino &&
                             shmFindSlotBySlice(ctx19.shm, "MOTION.ECAT.BusUp", false) >= 0);
        if (ctx19.shm !is null) munmap(ctx19.shm, MECH_SHM_TOTAL_BYTES);
        if (ctx19.shmFd >= 0) close(ctx19.shmFd);
        mech_ecat_master_close();
        if (!reattachedOk) {
            fprintf(stderr, "[FAIL] Suite 19d: guest atomic st_ino re-attach failed\n");
            return 1;
        }
    }

    /* 20. Gate 1 Multi-Day Rollover (> 50,000,000 = > 3 * 2^24 & uint32 wrap), WKC Glitch Filter,
     *     shm==null TX-Drop Gate, Advisory Daemon Lock & CSP-Locked ECR60 (0x6061==8) Motion Suite */
    {
        string shm20Path = buildPath(workDir, "mech_gvl_soak20.shm");
        int fd20 = -1;
        MechShmLayout* shm20 = createTestShmGvl(shm20Path, fd20);
        if (shm20 is null) return 1;
        scope(exit) {
            munmap(shm20, MECH_SHM_TOTAL_BYTES);
            if (fd20 >= 0) close(fd20);
        }

        mech_ecat_reset_pinned_topology();
        mech_ecat_mock_enable(1);
        mech_ecat_mock_seed_generations(50_000_000u, 50_000_000u, 50_000_000u);
        MechEcatSlaveInfo[MECH_ECAT_MAX_SLAVES] s20Slaves;
        int s20Wkc = 0;
        char[128] s20Err = 0;
        if (mech_ecat_master_open("mock0", 3800, 10000, s20Slaves.ptr, MECH_ECAT_MAX_SLAVES, &s20Wkc, s20Err.ptr, s20Err.length) != 1) {
            fprintf(stderr, "[FAIL] Suite 20a: mock master_open failed\n");
            return 1;
        }
        if (mech_ecat_get_bus_boot_gen() != 50_000_001u ||
            mech_ecat_get_bus_disarm_gen() != 50_000_001u ||
            mech_ecat_get_slave_boot_gen(0) != 50_000_001u) {
            fprintf(stderr, "[FAIL] Suite 20a: 50,000,000 generation seed/increment failed (%u / %u / %u)\n",
                mech_ecat_get_bus_boot_gen(), mech_ecat_get_bus_disarm_gen(), mech_ecat_get_slave_boot_gen(0));
            return 1;
        }

        EcatBusSlots bus20;
        AxisSlots[MECH_ECAT_MAX_SLAVES] ax20;
        AxisRuntimeState[MECH_ECAT_MAX_SLAVES] rt20;
        MechCia402OutPdo[MECH_ECAT_MAX_SLAVES] out20;
        MechCia402InPdo[MECH_ECAT_MAX_SLAVES] in20;
        mech_ecat_read_cached_inputs(in20.ptr, 1);
        bindAllMotionSlotsNogc(shm20, 1, bus20, ax20);

        long cyc20 = 50_000_000L; /* > 3 * 2^24 (16,777,216) */
        int wkcMiss20 = 0;
        bool reb20 = false;
        auto step20 = (int n) {
            for (int k = 0; k < n; ++k) {
                shm20.header.engine_heartbeat_ns = monoNs();
                stepEthercatMasterCycle(shm20, bus20, ax20, rt20, out20, in20, 1, s20Wkc, 1_000_000_000UL, 1.0, cyc20, wkcMiss20, reb20);
            }
        };

        /* 20a. Enable drive at 50,000,000+ scans & wrap uint32 generations across 0xFFFFFFFE..0x00000005 */
        shmWriteSlotBool(slotPtr(shm20, ax20[0].enable), true, monoNs());
        step20(8);
        long hbAfter8 = shmReadSlotInt(slotPtr(shm20, bus20.heartbeat));
        if (hbAfter8 != 50_000_008L ||
            shmReadSlotBool(slotPtr(shm20, ax20[0].enabled)) != 1 ||
            (in20[0].statusword & CIA402_SW_MASK_STD) != CIA402_SW_OPERATION_ENABLED) {
            fprintf(stderr, "[FAIL] Suite 20a: 50M-tick rollover broke heartbeat or 0x0F enable (hb=%lld en=%d sw=0x%04X)\n",
                hbAfter8, shmReadSlotBool(slotPtr(shm20, ax20[0].enabled)), in20[0].statusword);
            return 1;
        }

        mech_ecat_mock_seed_generations(0xFFFF_FFFEu, 0xFFFF_FFFEu, 0xFFFF_FFFEu);
        for (int w = 0; w < 5; ++w) {
            mech_ecat_bump_bus_disarm_gen();
        }
        uint32_t wrappedDisarm = mech_ecat_get_bus_disarm_gen();
        if (wrappedDisarm == 0u || wrappedDisarm == 1u || wrappedDisarm != 5u) {
            fprintf(stderr, "[FAIL] Suite 20a: uint32 disarm_gen wrap failed to skip 0/1 cleanly (got=%u)\n", wrappedDisarm);
            return 1;
        }
        step20(2);
        if (shmReadSlotBool(slotPtr(shm20, ax20[0].enabled)) != 1 ||
            shmReadSlotAuxU32(slotPtr(shm20, bus20.slaveCount)) != 5u) {
            fprintf(stderr, "[FAIL] Suite 20a: uint32 wrap broke SHM aux_u32 or Operation Enabled\n");
            return 1;
        }

        /* 20b. Verify 1-cycle & 2-cycle WKC glitches do NOT disarm torque, while 3-cycle loss disarms & yields */
        ulong gBefore = atomicLoad!(MemoryOrder.acq)(g_wkc_glitches);
        uint32_t dBefore = mech_ecat_get_bus_disarm_gen();
        mech_ecat_mock_force_wkc_drop(1);
        step20(2); /* 2 consecutive missed frames (< 3) */
        if (shmReadSlotBool(slotPtr(shm20, bus20.busUp)) != 1 ||
            shmReadSlotBool(slotPtr(shm20, ax20[0].enabled)) != 1 ||
            mech_ecat_get_bus_disarm_gen() != dBefore) {
            fprintf(stderr, "[FAIL] Suite 20b: 2-cycle transient WKC glitch prematurely disarmed Axis 0!\n");
            return 1;
        }
        mech_ecat_mock_force_wkc_drop(0);
        step20(2);
        ulong gAfter = atomicLoad!(MemoryOrder.acq)(g_wkc_glitches);
        if (gAfter != gBefore + 1UL || shmReadSlotBool(slotPtr(shm20, ax20[0].enabled)) != 1) {
            fprintf(stderr, "[FAIL] Suite 20b: expected wkc_glitches+1 on transient recovery (before=%llu after=%llu)\n",
                cast(ulong)gBefore, cast(ulong)gAfter);
            return 1;
        }

        /* Verify shm==null WKC loss transitions diag.busGate -> BUS_GATE_SUPERVISOR in 3 cycles (zero 1 kHz TX storm) */
        RtDiagAtomics diag20;
        atomicStore!(MemoryOrder.rel)(diag20.slaveCount, 1);
        atomicStore!(MemoryOrder.rel)(diag20.expectedWkc, s20Wkc);
        atomicStore!(MemoryOrder.rel)(diag20.busGate, BUS_GATE_CYCLIC_OP);
        int nullWkcMiss = 0;
        EcatRtLoopContext ctx20;
        ctx20.shm              = null;
        ctx20.boundAxes        = 1;
        ctx20.periodNs         = 200_000UL;
        ctx20.elevateRt        = false;
        ctx20.maxCycles        = 6;
        ctx20.rtStatePtr       = rt20.ptr;
        ctx20.outPdosPtr       = out20.ptr;
        ctx20.inPdosPtr        = in20.ptr;
        ctx20.diagPtr          = &diag20;
        ctx20.wkcMissStreakPtr = &nullWkcMiss;
        mech_ecat_mock_force_wkc_drop(1);
        ThreadID tid20 = createLowLevelThread(&ctx20.run);
        joinLowLevelThread(tid20);
        mech_ecat_mock_force_wkc_drop(0);
        if (atomicLoad!(MemoryOrder.acq)(diag20.busGate) != BUS_GATE_SUPERVISOR || nullWkcMiss != 3) {
            fprintf(stderr, "[FAIL] Suite 20b: shm==null WKC loss failed to yield busGate to supervisor at 3 misses (gate=%u miss=%d)\n",
                atomicLoad!(MemoryOrder.acq)(diag20.busGate), nullWkcMiss);
            return 1;
        }

        /* Verify advisory daemon lock protects active interface even when SHM BusUp == false */
        string lock20 = buildPath(workDir, "ethercat20.lock");
        string manifest20 = buildPath(workDir, "hw20.json");
        write(manifest20, `{"interface":"enp8s0","slaves":[{"slave_index":1,"name":"ECR60","vendor_id":"0x00000A88","product_code":"0x0A880001"}]}`);
        shmWriteSlotBool(slotPtr(shm20, bus20.busUp), false, monoNs());
        int lfd20 = acquireDaemonLockFile(lock20, "enp8s0");
        scope(exit) { if (lfd20 >= 0) close(lfd20); }
        string lockedActIface;
        JSONValue lockedHwJson;
        if (lfd20 < 0 || !checkLiveOperationalMaster(shm20Path, manifest20, lockedActIface, lockedHwJson, lock20) || lockedActIface != "enp8s0") {
            fprintf(stderr, "[FAIL] Suite 20b: advisory daemon lock failed to protect enp8s0 while BusUp==false (fd=%d iface=%.*s)\n",
                lfd20, cast(int)lockedActIface.length, lockedActIface.ptr);
            return 1;
        }

        /* 20c. Verify CSP-Locked ECR60 (0x6061 == 8 while Mode == 3 PV / 1 PP) enables to 0x1237 & executes +200 -> 0 move */
        mech_ecat_master_close();
        mech_ecat_reset_pinned_topology();
        mech_ecat_mock_enable(1);
        mech_ecat_mock_set_csp_locked(1);
        if (mech_ecat_master_open("mock0", 3800, 10000, s20Slaves.ptr, MECH_ECAT_MAX_SLAVES, &s20Wkc, s20Err.ptr, s20Err.length) != 1) {
            fprintf(stderr, "[FAIL] Suite 20c: CSP-locked master_open failed\n");
            return 1;
        }
        mech_ecat_read_cached_inputs(in20.ptr, 1);
        rt20[0] = AxisRuntimeState.init;
        wkcMiss20 = 0;
        shmWriteSlotInt(slotPtr(shm20, ax20[0].mode), CIA402_MODE_PV, monoNs());
        shmWriteSlotFloat(slotPtr(shm20, ax20[0].targetPos), 0.0, monoNs());
        shmWriteSlotFloat(slotPtr(shm20, ax20[0].profileVel), 10_000.0, monoNs());
        shmWriteSlotFloat(slotPtr(shm20, ax20[0].accel), 100_000.0, monoNs());
        shmWriteSlotFloat(slotPtr(shm20, ax20[0].decel), 100_000.0, monoNs());
        shmWriteSlotBool(slotPtr(shm20, ax20[0].enable), true, monoNs());
        step20(12);
        if (shmReadSlotBool(slotPtr(shm20, ax20[0].enabled)) != 1 ||
            in20[0].mode_disp != CIA402_MODE_CSP ||
            (in20[0].statusword & CIA402_SW_MASK_STD) != CIA402_SW_OPERATION_ENABLED) {
            fprintf(stderr, "[FAIL] Suite 20c: CSP-locked ECR60 deadlocked in Switched On (sw=0x%04X mdisp=%d en=%d)\n",
                in20[0].statusword, cast(int)in20[0].mode_disp, shmReadSlotBool(slotPtr(shm20, ax20[0].enabled)));
            return 1;
        }
        shmWriteSlotFloat(slotPtr(shm20, ax20[0].targetPos), 200.0, monoNs());
        shmWriteSlotBool(slotPtr(shm20, ax20[0].moveAbs), true, monoNs());
        step20(2);
        shmWriteSlotBool(slotPtr(shm20, ax20[0].moveAbs), false, monoNs());
        step20(120);
        if (in20[0].actual_pos != 200 || shmReadSlotBool(slotPtr(shm20, ax20[0].targetReached)) != 1) {
            fprintf(stderr, "[FAIL] Suite 20c: CSP-locked +200 pulse move failed (apos=%d tr=%d)\n",
                in20[0].actual_pos, shmReadSlotBool(slotPtr(shm20, ax20[0].targetReached)));
            return 1;
        }
        shmWriteSlotFloat(slotPtr(shm20, ax20[0].targetPos), 0.0, monoNs());
        shmWriteSlotBool(slotPtr(shm20, ax20[0].moveAbs), true, monoNs());
        step20(2);
        shmWriteSlotBool(slotPtr(shm20, ax20[0].moveAbs), false, monoNs());
        step20(120);
        if (in20[0].actual_pos != 0 || shmReadSlotBool(slotPtr(shm20, ax20[0].targetReached)) != 1) {
            fprintf(stderr, "[FAIL] Suite 20c: CSP-locked return-to-0 move failed (apos=%d tr=%d)\n",
                in20[0].actual_pos, shmReadSlotBool(slotPtr(shm20, ax20[0].targetReached)));
            return 1;
        }
        /* 20d. Verify --diag mock probe & explicit Mode=8 (CSP) pre-enable 0x607A==0x6064 clamp + smooth 1 ms ramp */
        if (mech_ecat_diag_iface("mock0", 1) != 1) {
            fprintf(stderr, "[FAIL] Suite 20d: mech_ecat_diag_iface(mock0) failed\n");
            return 1;
        }
        shmWriteSlotBool(slotPtr(shm20, ax20[0].enable), false, monoNs());
        step20(4);
        mech_ecat_mock_set_actual_pos(1250);
        step20(2);
        shmWriteSlotInt(slotPtr(shm20, ax20[0].mode), CIA402_MODE_CSP, monoNs());
        shmWriteSlotFloat(slotPtr(shm20, ax20[0].targetPos), 1450.0, monoNs());
        /* Prior to 0x0F Operation Enabled, O.target_pos MUST match I.actual_pos (1250), NOT jump to 1450! */
        step20(1);
        if (out20[0].target_pos != 1250) {
            fprintf(stderr, "[FAIL] Suite 20d: CSP pre-enable failed to seed 0x607A=0x6064 (got %d expected 1250)\n",
                out20[0].target_pos);
            return 1;
        }
        shmWriteSlotBool(slotPtr(shm20, ax20[0].enable), true, monoNs());
        step20(6); /* Reach Operation Enabled (0x1237) */
        if (fabs(cast(double)(in20[0].actual_pos - 1250)) > 40.0) {
            fprintf(stderr, "[FAIL] Suite 20d: CSP jumped discontinuously at 0x0F enable (apos=%d)\n", in20[0].actual_pos);
            return 1;
        }
        step20(120);
        if (in20[0].actual_pos != 1450 || shmReadSlotBool(slotPtr(shm20, ax20[0].targetReached)) != 1) {
            fprintf(stderr, "[FAIL] Suite 20d: CSP smooth ramp 1250->1450 failed (apos=%d tr=%d)\n",
                in20[0].actual_pos, shmReadSlotBool(slotPtr(shm20, ax20[0].targetReached)));
            return 1;
        }
        mech_ecat_mock_set_csp_locked(0);
        mech_ecat_master_close();
    }

    printf("[PASS] mech-ethercat v%s --selftest | SHM_v3_4096=OK | LowLevelRT_1kHz=OK | Soak50M_Wrap_GlitchFilter_CSP=OK | SIM_SafeOff=OK | HM_0x1400_MultiBus_ZeroMemset=OK | ECR60 PreOp->Op=OK | DS402_FaultRxn_QS_PP=OK | ColdBoot_Tier1_Tier2_TopoPin=OK | NIC_Safety_DiscoverLock=OK\n",
        MECH_ETHERCAT_VERSION.ptr);
    fflush(stdout);
    return 0;
}

// ============================================================================
// Unregistered @nogc nothrow 1 kHz SCHED_FIFO RT Cyclic Loop Context
// ============================================================================
struct EcatRtLoopContext {
    MechShmLayout* shm               = null;
    int            shmFd             = -1;
    ulong          boundShmIno       = 0;
    int            cachedMechGid     = -1;
    char[256]      shmPathZ          = 0;
    int            boundAxes         = 1;
    uint           boundSchemaGen    = 0;
    uint           boundNumGlobals   = 0;
    ulong          periodNs          = 1_000_000UL;
    ulong          leaseTimeoutNs    = 250_000_000UL;
    uint           homingTimeoutCycles = 30_000u;
    bool           elevateRt         = true;
    long           maxCycles         = 0;

    EcatBusSlots                    busSlots;
    AxisSlots[MECH_ECAT_MAX_SLAVES] axisSlots;
    AxisRuntimeState*               rtStatePtr       = null;
    MechCia402OutPdo*               outPdosPtr       = null;
    MechCia402InPdo*                inPdosPtr        = null;
    RtDiagAtomics*                  diagPtr          = null;
    int*                            wkcMissStreakPtr = null;

    shared(bool) stopFlag        = false;
    shared(bool) startedLowLevel = false;
    shared(long) completedCycles = 0;

    void run() nothrow @nogc {
        atomicStore!(MemoryOrder.rel)(startedLowLevel, findLowLevelThread(pthread_self()));
        if (elevateRt) {
            mlockall(MCL_CURRENT | MCL_FUTURE);
            sched_param sp;
            sp.sched_priority = 80;
            pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
        }

        auto rtStateRef = cast(AxisRuntimeState[MECH_ECAT_MAX_SLAVES]*)rtStatePtr;
        auto outPdosRef = cast(MechCia402OutPdo[MECH_ECAT_MAX_SLAVES]*)outPdosPtr;
        auto inPdosRef  = cast(MechCia402InPdo[MECH_ECAT_MAX_SLAVES]*)inPdosPtr;

        long cycleSeq   = 0;
        bool needRebind = false;

        timespec nextWake;
        clock_gettime(CLOCK_MONOTONIC, &nextWake);

        while (!atomicLoad!(MemoryOrder.acq)(stopFlag) && !atomicLoad!(MemoryOrder.acq)(g_stop_requested)) {
            if (maxCycles > 0 && cycleSeq >= maxCycles) break;

            nextWake.tv_nsec += cast(long)periodNs;
            while (nextWake.tv_nsec >= 1_000_000_000L) {
                nextWake.tv_nsec -= 1_000_000_000L;
                nextWake.tv_sec  += 1;
            }
            clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &nextWake, null);

            timespec actualWake;
            clock_gettime(CLOCK_MONOTONIC, &actualWake);
            long diffNs = (cast(long)actualWake.tv_sec - cast(long)nextWake.tv_sec) * 1_000_000_000L
                        + (cast(long)actualWake.tv_nsec - cast(long)nextWake.tv_nsec);
            double jitterUs = diffNs > 0 ? cast(double)diffNs / 1000.0 : 0.0;
            if (diffNs > cast(long)periodNs) {
                nextWake = actualWake;
            }

            /* Guest-only SHM attachment & atomic st_ino rotation (P0-05: ZERO sidecar memset!) */
            ulong diskIno = atomicLoad!(MemoryOrder.acq)(diagPtr.latestDiskShmIno);
            if (shmPathZ[0] != 0 && (shm is null || (diskIno != 0 && diskIno != boundShmIno) || ((cycleSeq & 255) == 0))) {
                bool tryReopen = (shm is null) || (diskIno != 0 && diskIno != boundShmIno);
                if (!tryReopen && (cycleSeq & 255) == 0) {
                    stat_t curSt;
                    if (stat(shmPathZ.ptr, &curSt) == 0 && cast(ulong)curSt.st_ino != boundShmIno) {
                        tryReopen = true;
                    }
                }
                if (tryReopen) {
                    int newFd = -1;
                    ulong newIno = 0;
                    MechShmLayout* newShm = attachGuestShmGvlNogc(shmPathZ.ptr, newFd, newIno);
                    if (newShm !is null) {
                        if (shm !is null) munmap(shm, MECH_SHM_TOTAL_BYTES);
                        if (shmFd >= 0) close(shmFd);
                        shm = newShm;
                        shmFd = newFd;
                        boundShmIno = newIno;
                        needRebind = true;
                    }
                }
            }

            int curSlaveCount  = atomicLoad!(MemoryOrder.acq)(diagPtr.slaveCount);
            int curExpectedWkc = atomicLoad!(MemoryOrder.acq)(diagPtr.expectedWkc);
            if (curSlaveCount > boundAxes) {
                boundAxes  = curSlaveCount < MECH_ECAT_MAX_SLAVES ? curSlaveCount : MECH_ECAT_MAX_SLAVES;
                needRebind = true;
            }

            /* If Mech-Studio has not published a valid v3 SHM header yet, hold all physical drives DISARMED (0x0000) and never mutate SHM! */
            if (shm is null || shm.header.magic != MECH_SHM_MAGIC || shm.header.version_ != SHM_GVL_VERSION) {
                int nDisarm = curSlaveCount < MECH_ECAT_MAX_SLAVES ? curSlaveCount : MECH_ECAT_MAX_SLAVES;
                for (int a = 0; a < MECH_ECAT_MAX_SLAVES; ++a) {
                    (*outPdosRef)[a]             = MechCia402OutPdo.init;
                    (*outPdosRef)[a].controlword = CIA402_CW_DISABLE_VOLTAGE; /* 0x0000 */
                    (*outPdosRef)[a].mode_op     = CIA402_MODE_PV;
                    (*outPdosRef)[a].digital_out = 0;
                    (*rtStateRef)[a].reseedTargetOnReconnect = true;
                }
                if (atomicLoad!(MemoryOrder.acq)(diagPtr.busGate) == BUS_GATE_CYCLIC_OP && nDisarm > 0) {
                    int rawWkc = mech_ecat_cycle_exchange(outPdosRef.ptr, inPdosRef.ptr, nDisarm);
                    if (curExpectedWkc > 0 && rawWkc >= curExpectedWkc) {
                        if (*wkcMissStreakPtr > 0 && *wkcMissStreakPtr < 3) {
                            atomicOp!"+="(g_wkc_glitches, 1UL);
                        }
                        *wkcMissStreakPtr = 0;
                    } else {
                        (*wkcMissStreakPtr)++;
                        if (*wkcMissStreakPtr >= 3) {
                            atomicStore!(MemoryOrder.rel)(diagPtr.busGate, BUS_GATE_SUPERVISOR);
                        }
                    }
                } else if (atomicLoad!(MemoryOrder.acq)(diagPtr.busGate) == BUS_GATE_QUIESCE_REQ) {
                    atomicStore!(MemoryOrder.rel)(diagPtr.busGate, BUS_GATE_SUPERVISOR);
                }
                cycleSeq++;
                atomicStore!(MemoryOrder.rel)(completedCycles, cycleSeq);
                continue;
            }

            uint curGen = atomicLoad!(MemoryOrder.acq)(shm.header.schema_gen);
            uint curNum = atomicLoad!(MemoryOrder.acq)(shm.header.num_globals);
            if (needRebind || curGen != boundSchemaGen || curNum != boundNumGlobals) {
                bindAllMotionSlotsNogc(shm, boundAxes, busSlots, axisSlots);
                if (atomicLoad!(MemoryOrder.acq)(diagPtr.busGate) == BUS_GATE_CYCLIC_OP) {
                    for (int a = 0; a < boundAxes && a < MECH_ECAT_MAX_SLAVES; ++a) {
                        (*rtStateRef)[a].hasDoutInit = false;
                    }
                }
                boundSchemaGen  = atomicLoad!(MemoryOrder.acq)(shm.header.schema_gen);
                boundNumGlobals = atomicLoad!(MemoryOrder.acq)(shm.header.num_globals);
                needRebind = false;
            }

            uint gate = atomicLoad!(MemoryOrder.acq)(diagPtr.busGate);
            if (gate == BUS_GATE_CYCLIC_OP && curSlaveCount > 0) {
                stepEthercatMasterCycle(
                    shm, busSlots, axisSlots, *rtStateRef, *outPdosRef, *inPdosRef,
                    curSlaveCount, curExpectedWkc, leaseTimeoutNs, jitterUs, cycleSeq, *wkcMissStreakPtr, needRebind, homingTimeoutCycles
                );

                ulong nowCheckNs = monoNs();
                ulong hbNs = atomicLoad!(MemoryOrder.acq)(*cast(const shared(ulong)*)&shm.header.engine_heartbeat_ns);
                bool stStale = (hbNs > 0 && leaseTimeoutNs > 0 && nowCheckNs > hbNs && (nowCheckNs - hbNs) > leaseTimeoutNs);
                atomicStore!(MemoryOrder.rel)(diagPtr.studioStale, stStale);

                uint fMask = ((((*inPdosRef)[0].statusword & CIA402_SW_BIT_FAULT) != 0) || (*rtStateRef)[0].handshakeFault) ? 1u : 0u;
                atomicStore!(MemoryOrder.rel)(diagPtr.axis0Sw,   cast(uint)(*inPdosRef)[0].statusword);
                atomicStore!(MemoryOrder.rel)(diagPtr.axis0Err,  cast(uint)((*inPdosRef)[0].error_code != 0 ? (*inPdosRef)[0].error_code : (*rtStateRef)[0].handshakeErrorCode));
                atomicStore!(MemoryOrder.rel)(diagPtr.faultMask, fMask);

                if (*wkcMissStreakPtr >= 3) {
                    atomicStore!(MemoryOrder.rel)(diagPtr.busGate, BUS_GATE_SUPERVISOR);
                }
            } else {
                if (gate == BUS_GATE_QUIESCE_REQ) {
                    atomicStore!(MemoryOrder.rel)(diagPtr.busGate, BUS_GATE_SUPERVISOR);
                }
                stepOfflineEthercatCycle(
                    shm, busSlots, axisSlots, boundAxes, curSlaveCount, curExpectedWkc, jitterUs, cycleSeq, needRebind
                );
            }
            atomicStore!(MemoryOrder.rel)(completedCycles, cycleSeq);
        }
    }
}

int main(string[] args) {
    signal(SIGINT,  &onEcatSignal);
    signal(SIGTERM, &onEcatSignal);
    signal(SIGPIPE, SIG_IGN);

    /* Strict sudoers lockdown: --discover-json MUST be exclusive (argc == 2, zero extra flags) */
    if (args.length > 1 && args[1 .. $].canFind("--discover-json")) {
        if (args.length != 2 || args[1] != "--discover-json") {
            fprintf(stderr, "[MECH-ETHERCAT] ERROR: --discover-json does not accept additional arguments.\n");
            return 2;
        }
        EcatConfig discCfg;
        parseEcatConfigFile(DEFAULT_ECAT_CONF_PATH, discCfg);
        discCfg.discoveryPath  = DEFAULT_DISCOVERY_JSON;
        discCfg.hwManifestPath = DEFAULT_HW_MANIFEST;
        discCfg.shmPath        = "/dev/shm/mech_gvl";
        return runCliDiscoverJson(discCfg, "", DEFAULT_DISCOVERY_JSON);
    }

    string confPath         = DEFAULT_ECAT_CONF_PATH;
    string cliIface         = "";
    string cliShmPath       = "";
    string cliManifest      = "";
    int    cliAxis          = 0;
    bool   doScan           = false;
    bool   doDiag           = false;
    bool   doStatus         = false;
    bool   doBenchJog       = false;
    double benchJogVel      = 2000.0;
    int    benchJogDurMs    = 500;
    bool   doBenchMove      = false;
    double benchMoveTarget  = 0.0;
    double benchMoveProfVel = 0.0;
    bool   doJson           = false;
    bool   doSelfTest       = false;

    for (size_t i = 1; i < args.length; ++i) {
        if (args[i] == "--version" || args[i] == "-V") {
            printf("mech-ethercat %s (Mech-ABI %s, SOEM v1.4.0 static)\n",
                MECH_ETHERCAT_VERSION.ptr, MECH_ABI_VERSION_STR.ptr);
            return 0;
        } else if (args[i] == "--selftest") {
            doSelfTest = true;
        } else if (args[i] == "--scan") {
            doScan = true;
        } else if (args[i] == "--diag") {
            doDiag = true;
        } else if (args[i] == "--status") {
            doStatus = true;
        } else if (args[i] == "--bench-jog") {
            if (i + 2 >= args.length) {
                fprintf(stderr, "Usage: sudo mech-ethercat --bench-jog <vel_pulses_s> <duration_ms> [--axis <n>] [--json]\n");
                return 2;
            }
            doBenchJog = true;
            try {
                benchJogVel   = args[++i].strip().to!double;
                benchJogDurMs = args[++i].strip().to!int;
            } catch (Exception) {
                fprintf(stderr, "Invalid --bench-jog arguments. Expected: --bench-jog <vel_pulses_s> <duration_ms>\n");
                return 2;
            }
        } else if (args[i] == "--bench-move") {
            if (i + 1 >= args.length) {
                fprintf(stderr, "Usage: sudo mech-ethercat --bench-move <target_pos> [profile_vel] [--axis <n>] [--json]\n");
                return 2;
            }
            doBenchMove = true;
            try {
                benchMoveTarget = args[++i].strip().to!double;
                if (i + 1 < args.length && !args[i + 1].startsWith("--") && args[i + 1] != "-V") {
                    benchMoveProfVel = args[++i].strip().to!double;
                }
            } catch (Exception) {
                fprintf(stderr, "Invalid --bench-move arguments. Expected: --bench-move <target_pos> [profile_vel]\n");
                return 2;
            }
        } else if (args[i] == "--axis" && i + 1 < args.length) {
            try { cliAxis = args[++i].strip().to!int; } catch (Exception) { return 2; }
        } else if (args[i] == "--json") {
            doJson = true;
        } else if (args[i] == "--config" && i + 1 < args.length) {
            confPath = args[++i];
        } else if (args[i] == "--iface" && i + 1 < args.length) {
            cliIface = args[++i].strip();
        } else if (args[i] == "--shm" && i + 1 < args.length) {
            cliShmPath = args[++i].strip();
        } else if (args[i] == "--manifest" && i + 1 < args.length) {
            cliManifest = args[++i].strip();
        } else {
            fprintf(stderr, "[MECH-ETHERCAT] ERROR: Unrecognized or incomplete option: %.*s\n",
                cast(int)args[i].length, args[i].ptr);
            return 2;
        }
    }

    if (doSelfTest) {
        return runSelfTest();
    }
    if (doBenchMove) {
        return runCliBenchMove(cliShmPath, confPath, cliAxis, benchMoveTarget, benchMoveProfVel, doJson);
    }
    if (doBenchJog) {
        return runCliBenchJog(cliShmPath, confPath, cliAxis, benchJogVel, benchJogDurMs, doJson);
    }
    if (doStatus) {
        return runCliStatus(cliShmPath, cliManifest, confPath, doJson);
    }
    if (doDiag) {
        return runCliDiag(cliIface, confPath, doJson);
    }
    if (doScan) {
        EcatConfig scanCfg;
        parseEcatConfigFile(confPath, scanCfg);
        applyEnvOverrides(scanCfg);
        return runCliBusScan(
            cliIface,
            doJson,
            cliShmPath.length ? cliShmPath : scanCfg.shmPath,
            cliManifest.length ? cliManifest : scanCfg.hwManifestPath
        );
    }

    EcatConfig cfg;
    parseEcatConfigFile(confPath, cfg);
    applyEnvOverrides(cfg);
    if (cliIface.length > 0) cfg.iface = cliIface;
    if (cliShmPath.length > 0) cfg.shmPath = cliShmPath;
    if (cliManifest.length > 0) cfg.hwManifestPath = cliManifest;
    setActiveEcatBusId(cfg.busId);

    if (cfg.iface.length == 0 || cfg.iface.toLower() == "none") {
        printf("[MECH-ETHERCAT] MECH_ECAT_IFACE=none in %s; idling cleanly (run 'sudo mech-ethercat --scan' once Cat6 slave is connected).\n",
            confPath.toStringz());
        fflush(stdout);
        return 0;
    }

    int daemonLockFd = acquireDaemonLockFile(DEFAULT_DAEMON_LOCK_PATH, cfg.iface);
    mech_ecat_set_persistent_socket(1);
    scope(exit) {
        mech_ecat_set_persistent_socket(0);
        if (daemonLockFd >= 0) close(daemonLockFd);
    }

    if (cfg.iface.toLower() != "auto") {
        mech_ecat_apply_nic_power_tuning(cfg.iface.toStringz());
    }

    /* Pre-populate fixed stack NUL-terminated SHM path before entering SCHED_FIFO RT loop (zero GC toStringz!) */
    char[256] shmPathZ = 0;
    {
        size_t copyLen = cfg.shmPath.length < (shmPathZ.length - 1) ? cfg.shmPath.length : (shmPathZ.length - 1);
        if (copyLen > 0) memcpy(shmPathZ.ptr, cfg.shmPath.ptr, copyLen);
        shmPathZ[copyLen] = 0;
    }

    int shmFd = -1;
    ulong boundShmIno = 0;
    MechShmLayout* shm = attachGuestShmGvlNogc(shmPathZ.ptr, shmFd, boundShmIno);
    scope(exit) {
        if (shm !is null) munmap(shm, MECH_SHM_TOTAL_BYTES);
        if (shmFd >= 0) close(shmFd);
    }

    EcatBusSlots busSlots;
    AxisSlots[MECH_ECAT_MAX_SLAVES] axisSlots;
    AxisRuntimeState[MECH_ECAT_MAX_SLAVES] rtState;
    MechCia402OutPdo[MECH_ECAT_MAX_SLAVES] outPdos;
    MechCia402InPdo[MECH_ECAT_MAX_SLAVES] inPdos;

    /* Bind baseline MOTION.<BUS>.* + MOTION.[<BUS>.]AXIS0.* tags if Studio's SHM backplane is already live */
    int boundAxes = 1;
    if (shm !is null) {
        bindAllMotionSlots(shm, boundAxes, busSlots, axisSlots, true);
    }

    FieldbusSupervisor sup;
    sup.confPath = confPath;
    RtDiagAtomics diag;
    atomicStore!(MemoryOrder.rel)(diag.latestDiskShmIno, boundShmIno);
    int wkcMissStreak = 0;

    /* Attempt immediate synchronous bring-up at boot; if drives are unpowered, supervisor continues in background */
    stepFieldbusSupervisor(sup, diag, cfg, shm, rtState, outPdos, inPdos, wkcMissStreak, monoNs(), true, false);
    {
        int initSlaves = atomicLoad!(MemoryOrder.acq)(diag.slaveCount);
        if (initSlaves > boundAxes) {
            boundAxes = initSlaves < MECH_ECAT_MAX_SLAVES ? initSlaves : MECH_ECAT_MAX_SLAVES;
            if (shm !is null) bindAllMotionSlots(shm, boundAxes, busSlots, axisSlots, true);
        }
    }

    uint boundSchemaGen  = shm !is null ? atomicLoad!(MemoryOrder.acq)(shm.header.schema_gen) : 0U;
    uint boundNumGlobals = shm !is null ? atomicLoad!(MemoryOrder.acq)(shm.header.num_globals) : 0U;
    int  cachedMechGid   = queryMechGroupGid();

    ulong periodNs            = cast(ulong)cfg.cycleUs * 1000UL;
    ulong leaseTimeoutNs      = cast(ulong)cfg.shmLeaseMs * 1_000_000UL;
    uint  homingTimeoutCycles = cast(uint)((cast(ulong)cfg.homingTimeoutMs * 1000UL) / (cfg.cycleUs > 0 ? cfg.cycleUs : 1000u));
    if (homingTimeoutCycles < 50u) homingTimeoutCycles = 50u;

    EcatRtLoopContext rtCtx;
    rtCtx.shm                 = shm;
    rtCtx.shmFd               = shmFd;
    rtCtx.boundShmIno         = boundShmIno;
    rtCtx.cachedMechGid       = cachedMechGid;
    rtCtx.shmPathZ            = shmPathZ;
    rtCtx.boundAxes           = boundAxes;
    rtCtx.boundSchemaGen      = boundSchemaGen;
    rtCtx.boundNumGlobals     = boundNumGlobals;
    rtCtx.periodNs            = periodNs;
    rtCtx.leaseTimeoutNs      = leaseTimeoutNs;
    rtCtx.homingTimeoutCycles = homingTimeoutCycles;
    rtCtx.elevateRt           = true;
    rtCtx.busSlots            = busSlots;
    rtCtx.axisSlots           = axisSlots;
    rtCtx.rtStatePtr          = rtState.ptr;
    rtCtx.outPdosPtr          = outPdos.ptr;
    rtCtx.inPdosPtr           = inPdos.ptr;
    rtCtx.diagPtr             = &diag;
    rtCtx.wkcMissStreakPtr    = &wkcMissStreak;

    /* Non-RT (SCHED_OTHER) Fieldbus Supervisor Thread: handles cold-boot, Tier-1 ecatcheck, Tier-2 re-init & journald logs */
    shared(bool) stopSupervisor = false;
    auto supThread = new Thread({
        while (!atomicLoad!(MemoryOrder.acq)(stopSupervisor) && !atomicLoad!(MemoryOrder.acq)(g_stop_requested)) {
            if (shmPathZ[0] != 0) {
                stat_t stPoll;
                if (stat(shmPathZ.ptr, &stPoll) == 0 && stPoll.st_size >= cast(long)MECH_SHM_TOTAL_BYTES) {
                    atomicStore!(MemoryOrder.rel)(diag.latestDiskShmIno, cast(ulong)stPoll.st_ino);
                }
            }
            stepFieldbusSupervisor(sup, diag, cfg, null, rtState, outPdos, inPdos, wkcMissStreak, monoNs(), false, false);
            uint curGate = atomicLoad!(MemoryOrder.acq)(diag.busGate);
            Thread.sleep(dur!"msecs"(curGate == BUS_GATE_CYCLIC_OP ? 25 : 50));
        }
    });
    supThread.start();

    /* Unregistered @nogc nothrow 1 kHz SCHED_FIFO prio-80 thread: immune to D GC SIGUSR1/SIGRTMIN stop-the-world! */
    ThreadID rtTid = createLowLevelThread(&rtCtx.run);
    if (rtTid == ThreadID.init) {
        fprintf(stderr, "[MECH-ETHERCAT] FATAL: createLowLevelThread failed\n");
        atomicStore!(MemoryOrder.rel)(stopSupervisor, true);
        supThread.join(false);
        return 1;
    }

    scope(exit) {
        atomicStore!(MemoryOrder.rel)(rtCtx.stopFlag, true);
        joinLowLevelThread(rtTid);
        shm       = rtCtx.shm;
        shmFd     = rtCtx.shmFd;
        boundAxes = rtCtx.boundAxes;
        busSlots  = rtCtx.busSlots;
        axisSlots = rtCtx.axisSlots;

        atomicStore!(MemoryOrder.rel)(diag.busGate, BUS_GATE_QUIESCE_REQ);
        atomicStore!(MemoryOrder.rel)(stopSupervisor, true);
        supThread.join(false);
        int exitSlaves = atomicLoad!(MemoryOrder.acq)(diag.slaveCount);
        quiesceAndMarkShmOfflineOnExit(shm, busSlots, axisSlots, outPdos, inPdos, boundAxes, exitSlaves, sup.busOpen);
        mech_ecat_master_close();
    }

    while (!atomicLoad!(MemoryOrder.acq)(g_stop_requested)) {
        usleep(25_000);
    }

    printf("[MECH-ETHERCAT] Disarming CiA 402 drives and closing %s cleanly.\n", cfg.iface.toStringz());
    fflush(stdout);
    return 0;
}
