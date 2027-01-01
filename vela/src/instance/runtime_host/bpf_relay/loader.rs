//! Pure-Rust minimal ELF64 eBPF loader & `SYS_bpf` wrapper (zero `libbpf`/`libelf` dependency).
//!
//! Embeds pre-compiled little-endian eBPF bytecode (`-target bpfel -mcpu=v2`) that only uses
//! stable Linux UAPI packet headers and standard `R_BPF_64_64` map relocations, allowing single
//! static binaries (including musl cross-builds across x86_64/aarch64/riscv64/armv7/mipsel).

use std::{
    collections::HashMap,
    io,
    mem::size_of,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

use anyhow::{Context, Result, bail};
use nix::libc;

pub(crate) const XDP_BPF_ELF: &[u8] = include_bytes!("../../../../bpf/vela_xdp_relay.bpfel.o");
pub(crate) const TC_BPF_ELF: &[u8] = include_bytes!("../../../../bpf/vela_tc_relay.bpfel.o");

pub(crate) const ET_MAX_LISTEN_PORTS: usize = 16;
pub(crate) const ET_MAX_ROUTES: u32 = 16384;
pub(crate) const ET_MAX_DEVMAP_ENTRIES: u32 = 4096;

/* Linux UAPI bpf(2) command numbers */
const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
const BPF_PROG_LOAD: libc::c_long = 5;
const BPF_PROG_ATTACH: libc::c_long = 8;
const BPF_PROG_DETACH: libc::c_long = 9;
#[cfg(test)]
const BPF_PROG_TEST_RUN: libc::c_long = 10;
const BPF_MAP_FREEZE: libc::c_long = 22;

/* Linux UAPI bpf_map_type */
const BPF_MAP_TYPE_HASH: u32 = 1;
pub(in crate::instance::runtime_host) const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub(in crate::instance::runtime_host) const BPF_MAP_TYPE_PROG_ARRAY: u32 = 3;
pub(in crate::instance::runtime_host) const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
pub(in crate::instance::runtime_host) const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
pub(in crate::instance::runtime_host) const BPF_MAP_TYPE_LPM_TRIE: u32 = 11;
const BPF_MAP_TYPE_DEVMAP: u32 = 14;
pub(in crate::instance::runtime_host) const BPF_MAP_TYPE_SOCKHASH: u32 = 18;
pub(in crate::instance::runtime_host) const BPF_MAP_TYPE_RINGBUF: u32 = 27;
pub(in crate::instance::runtime_host) const BPF_F_NO_PREALLOC: u32 = 1;
pub(in crate::instance::runtime_host) const BPF_F_NO_COMMON_LRU: u32 = 1 << 1;
pub(in crate::instance::runtime_host) const BPF_F_RDONLY_PROG: u32 = 1 << 7;

/* Linux UAPI bpf_prog_type */
pub(in crate::instance::runtime_host) const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
pub(crate) const BPF_PROG_TYPE_XDP: u32 = 6;
pub(in crate::instance::runtime_host) const BPF_PROG_TYPE_SK_SKB: u32 = 14;
pub(in crate::instance::runtime_host) const BPF_PROG_TYPE_SK_MSG: u32 = 16;
pub(in crate::instance::runtime_host) const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;

/* Linux UAPI bpf_attach_type */
pub(in crate::instance::runtime_host) const BPF_SK_SKB_STREAM_VERDICT: u32 = 5;
pub(in crate::instance::runtime_host) const BPF_SK_MSG_VERDICT: u32 = 7;
pub(in crate::instance::runtime_host) const BPF_CGROUP_INET4_CONNECT: u32 = 10;
pub(in crate::instance::runtime_host) const BPF_CGROUP_INET6_CONNECT: u32 = 11;
pub(in crate::instance::runtime_host) const BPF_CGROUP_UDP4_SENDMSG: u32 = 14;
pub(in crate::instance::runtime_host) const BPF_CGROUP_UDP6_SENDMSG: u32 = 15;

pub(in crate::instance::runtime_host) const BPF_PSEUDO_MAP_FD: u8 = 1;
pub(in crate::instance::runtime_host) const BPF_PSEUDO_MAP_VALUE: u8 = 2;
const BPF_ANY: u64 = 0;

/* ELF64 constants */
const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EM_BPF: u16 = 247;
const SHT_SYMTAB: u32 = 2;
const SHT_REL: u32 = 9;
const R_BPF_64_64: u32 = 1;

/// Exact C ABI mirror of `struct et_xdp_config` in `easytier/bpf/xdp_relay_common.h`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct BpfRelayConfig {
    pub my_peer_id: u32,
    pub enabled: u32,
    pub auto_learn: u32,
    pub drop_on_hoplimit: u32,
    pub listen_ports: [u16; ET_MAX_LISTEN_PORTS], // network byte order (be16 stored as raw u16)
    pub num_ports: u32,
    pub allow_kcp: u8,
    pub allow_quic: u8,
    pub max_v6_udp_len: u16,
}

/// Exact C ABI mirror of `struct et_route_entry` in `easytier/bpf/xdp_relay_common.h`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BpfRouteEntry {
    pub conn_id: u32,
    pub out_ifindex: u32,
    pub family: u8,
    pub valid: u8,
    pub _pad: [u8; 2],
    pub src_port: u16,
    pub dst_port: u16,
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub src_ip: [u32; 4],
    pub dst_ip: [u32; 4],
}

/// Exact C ABI mirror of `struct et_xdp_stats` in `easytier/bpf/xdp_relay_common.h`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BpfRelayStats {
    pub fwd_v4_pkts: u64,
    pub fwd_v4_bytes: u64,
    pub fwd_v6_pkts: u64,
    pub fwd_v6_bytes: u64,
    pub pass_non_et: u64,
    pub pass_local: u64,
    pub pass_ctrl: u64,
    pub pass_fec: u64,
    pub pass_miss: u64,
    pub pass_disabled: u64,
    pub pass_family_mismatch: u64,
    pub drop_hoplimit: u64,
    pub learned_updates: u64,
    pub tx_errors: u64,
}

impl BpfRelayStats {
    pub(crate) fn total_fwd_pkts(&self) -> u64 {
        self.fwd_v4_pkts.saturating_add(self.fwd_v6_pkts)
    }

    pub(crate) fn total_fwd_bytes(&self) -> u64 {
        self.fwd_v4_bytes.saturating_add(self.fwd_v6_bytes)
    }

    fn accumulate(&mut self, other: &Self) {
        self.fwd_v4_pkts = self.fwd_v4_pkts.wrapping_add(other.fwd_v4_pkts);
        self.fwd_v4_bytes = self.fwd_v4_bytes.wrapping_add(other.fwd_v4_bytes);
        self.fwd_v6_pkts = self.fwd_v6_pkts.wrapping_add(other.fwd_v6_pkts);
        self.fwd_v6_bytes = self.fwd_v6_bytes.wrapping_add(other.fwd_v6_bytes);
        self.pass_non_et = self.pass_non_et.wrapping_add(other.pass_non_et);
        self.pass_local = self.pass_local.wrapping_add(other.pass_local);
        self.pass_ctrl = self.pass_ctrl.wrapping_add(other.pass_ctrl);
        self.pass_fec = self.pass_fec.wrapping_add(other.pass_fec);
        self.pass_miss = self.pass_miss.wrapping_add(other.pass_miss);
        self.pass_disabled = self.pass_disabled.wrapping_add(other.pass_disabled);
        self.pass_family_mismatch = self
            .pass_family_mismatch
            .wrapping_add(other.pass_family_mismatch);
        self.drop_hoplimit = self.drop_hoplimit.wrapping_add(other.drop_hoplimit);
        self.learned_updates = self.learned_updates.wrapping_add(other.learned_updates);
        self.tx_errors = self.tx_errors.wrapping_add(other.tx_errors);
    }
}

const _: () = assert!(size_of::<BpfRelayConfig>() == 56);
const _: () = assert!(size_of::<BpfRouteEntry>() == 60);
const _: () = assert!(size_of::<BpfRelayStats>() == 112);

/// Zero-initialized 128-byte `union bpf_attr` staging buffer (safe across Linux 4.18..6.12+).
#[repr(C, align(8))]
struct BpfAttrBuf([u8; 128]);

impl BpfAttrBuf {
    fn zeroed() -> Self {
        Self([0u8; 128])
    }

    fn put_u32(&mut self, offset: usize, val: u32) {
        self.0[offset..offset + 4].copy_from_slice(&val.to_ne_bytes());
    }

    fn put_u64(&mut self, offset: usize, val: u64) {
        self.0[offset..offset + 8].copy_from_slice(&val.to_ne_bytes());
    }

    fn put_name(&mut self, offset: usize, name: &str) {
        let bytes = name.as_bytes();
        let len = bytes.len().min(15); // BPF_OBJ_NAME_LEN - 1
        self.0[offset..offset + len].copy_from_slice(&bytes[..len]);
    }
}

fn sys_bpf(cmd: libc::c_long, attr: &BpfAttrBuf, size: usize) -> io::Result<libc::c_long> {
    let ret = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.0.as_ptr(), size as u32) };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

pub(in crate::instance::runtime_host) fn bpf_map_create(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    name: &str,
) -> io::Result<OwnedFd> {
    bpf_map_create_with_flags(map_type, key_size, value_size, max_entries, 0, name)
}

pub(in crate::instance::runtime_host) fn bpf_map_create_with_flags(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    name: &str,
) -> io::Result<OwnedFd> {
    let mut attr = BpfAttrBuf::zeroed();
    attr.put_u32(0, map_type);
    attr.put_u32(4, key_size);
    attr.put_u32(8, value_size);
    attr.put_u32(12, max_entries);
    attr.put_u32(16, map_flags);
    attr.put_name(28, name);

    // Retry without map_name if an ancient kernel (< 4.15) rejects non-zero name bytes.
    let fd = match sys_bpf(BPF_MAP_CREATE, &attr, 48) {
        Ok(fd) => fd,
        Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {
            attr.0[28..44].fill(0);
            sys_bpf(BPF_MAP_CREATE, &attr, 20)?
        }
        Err(err) => return Err(err),
    };
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// Create an `LRU_HASH` map preferring `BPF_F_NO_COMMON_LRU` (per-CPU lock-free freelists),
/// automatically falling back to standard `LRU_HASH` if rejected on older kernels.
pub(in crate::instance::runtime_host) fn bpf_map_create_lru_no_common(
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    name: &str,
) -> io::Result<(OwnedFd, bool)> {
    match bpf_map_create_with_flags(
        BPF_MAP_TYPE_LRU_HASH,
        key_size,
        value_size,
        max_entries,
        BPF_F_NO_COMMON_LRU,
        name,
    ) {
        Ok(fd) => Ok((fd, true)),
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::EINVAL) | Some(libc::EOPNOTSUPP)
            ) =>
        {
            let fd = bpf_map_create(
                BPF_MAP_TYPE_LRU_HASH,
                key_size,
                value_size,
                max_entries,
                name,
            )?;
            Ok((fd, false))
        }
        Err(err) => Err(err),
    }
}

/// Freeze a map (used on `.rodata` `ARRAY` maps so the kernel verifier treats values as
/// compile-time constants and dead-code-eliminates disabled branches).
pub(in crate::instance::runtime_host) fn bpf_map_freeze(map_fd: &OwnedFd) -> io::Result<()> {
    let mut attr = BpfAttrBuf::zeroed();
    attr.put_u32(0, map_fd.as_raw_fd() as u32);
    sys_bpf(BPF_MAP_FREEZE, &attr, 4).map(|_| ())
}

pub(in crate::instance::runtime_host) fn bpf_map_update_elem_bytes(
    map_fd: &OwnedFd,
    key: &[u8],
    value: &[u8],
) -> io::Result<()> {
    let mut attr = BpfAttrBuf::zeroed();
    attr.put_u32(0, map_fd.as_raw_fd() as u32);
    attr.put_u64(8, key.as_ptr() as usize as u64);
    attr.put_u64(16, value.as_ptr() as usize as u64);
    attr.put_u64(24, BPF_ANY);
    sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, 32).map(|_| ())
}

pub(in crate::instance::runtime_host) fn bpf_prog_attach(
    target_fd: i32,
    prog_fd: i32,
    attach_type: u32,
    flags: u32,
) -> io::Result<()> {
    let mut attr = BpfAttrBuf::zeroed();
    attr.put_u32(0, target_fd as u32);
    attr.put_u32(4, prog_fd as u32);
    attr.put_u32(8, attach_type);
    attr.put_u32(12, flags);
    sys_bpf(BPF_PROG_ATTACH, &attr, 16).map(|_| ())
}

pub(in crate::instance::runtime_host) fn bpf_prog_detach(
    target_fd: i32,
    prog_fd: i32,
    attach_type: u32,
) -> io::Result<()> {
    let mut attr = BpfAttrBuf::zeroed();
    attr.put_u32(0, target_fd as u32);
    attr.put_u32(4, prog_fd as u32);
    attr.put_u32(8, attach_type);
    sys_bpf(BPF_PROG_DETACH, &attr, 12).map(|_| ())
}

/// Run a loaded TC/XDP BPF program in the kernel verifier's `BPF_PROG_TEST_RUN` harness.
#[cfg(test)]
pub(in crate::instance::runtime_host) fn bpf_prog_test_run_skb(
    prog_fd: &OwnedFd,
    data_in: &[u8],
    data_out: &mut [u8],
    ctx_in: Option<&[u8]>,
) -> io::Result<(u32, usize)> {
    let mut attr = BpfAttrBuf::zeroed();
    // struct bpf_attr.test layout (Linux UAPI):
    // 0: prog_fd(u32), 4: retval(u32), 8: data_size_in(u32), 12: data_size_out(u32),
    // 16: data_in(u64), 24: data_out(u64), 32: repeat(u32), 36: duration(u32),
    // 40: ctx_size_in(u32), 44: ctx_size_out(u32), 48: ctx_in(u64), 56: ctx_out(u64)
    attr.put_u32(0, prog_fd.as_raw_fd() as u32);
    attr.put_u32(8, data_in.len() as u32);
    attr.put_u32(12, data_out.len() as u32);
    attr.put_u64(16, data_in.as_ptr() as usize as u64);
    attr.put_u64(24, data_out.as_mut_ptr() as usize as u64);
    attr.put_u32(32, 1); // repeat = 1
    if let Some(ctx) = ctx_in {
        attr.put_u32(40, ctx.len() as u32);
        attr.put_u64(48, ctx.as_ptr() as usize as u64);
    }
    sys_bpf(BPF_PROG_TEST_RUN, &attr, 64)?;
    let retval = u32::from_ne_bytes(attr.0[4..8].try_into().unwrap());
    let out_len = u32::from_ne_bytes(attr.0[12..16].try_into().unwrap()) as usize;
    Ok((retval, out_len.min(data_out.len())))
}

pub(crate) fn bpf_map_update_elem<K, V>(map_fd: &OwnedFd, key: &K, value: &V) -> io::Result<()> {
    let mut attr = BpfAttrBuf::zeroed();
    attr.put_u32(0, map_fd.as_raw_fd() as u32);
    attr.put_u64(8, (key as *const K) as usize as u64);
    attr.put_u64(16, (value as *const V) as usize as u64);
    attr.put_u64(24, BPF_ANY);
    sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, 32).map(|_| ())
}

pub(crate) fn bpf_map_delete_elem<K>(map_fd: &OwnedFd, key: &K) -> io::Result<()> {
    let mut attr = BpfAttrBuf::zeroed();
    attr.put_u32(0, map_fd.as_raw_fd() as u32);
    attr.put_u64(8, (key as *const K) as usize as u64);
    sys_bpf(BPF_MAP_DELETE_ELEM, &attr, 16).map(|_| ())
}

pub(crate) fn bpf_map_lookup_percpu_stats(
    map_fd: &OwnedFd,
    possible_cpus: usize,
) -> io::Result<BpfRelayStats> {
    let mut percpu = vec![BpfRelayStats::default(); possible_cpus.max(1)];
    let key: u32 = 0;
    let mut attr = BpfAttrBuf::zeroed();
    attr.put_u32(0, map_fd.as_raw_fd() as u32);
    attr.put_u64(8, (&key as *const u32) as usize as u64);
    attr.put_u64(16, percpu.as_mut_ptr() as usize as u64);
    sys_bpf(BPF_MAP_LOOKUP_ELEM, &attr, 24)?;

    let mut total = BpfRelayStats::default();
    for slot in &percpu {
        total.accumulate(slot);
    }
    Ok(total)
}

pub(in crate::instance::runtime_host) fn bpf_map_lookup_percpu_elem<T: Clone + Default>(
    map_fd: &OwnedFd,
    possible_cpus: usize,
) -> io::Result<Vec<T>> {
    let mut percpu = vec![T::default(); possible_cpus.max(1)];
    let key: u32 = 0;
    let mut attr = BpfAttrBuf::zeroed();
    attr.put_u32(0, map_fd.as_raw_fd() as u32);
    attr.put_u64(8, (&key as *const u32) as usize as u64);
    attr.put_u64(16, percpu.as_mut_ptr() as usize as u64);
    sys_bpf(BPF_MAP_LOOKUP_ELEM, &attr, 24)?;
    Ok(percpu)
}

pub(in crate::instance::runtime_host) fn bpf_prog_load_with_license(
    prog_type: u32,
    insns: &[u8],
    prog_name: &str,
    license: &[u8],
) -> Result<OwnedFd> {
    bpf_prog_load_typed(prog_type, None, insns, prog_name, license)
}

pub(in crate::instance::runtime_host) fn bpf_prog_load_typed(
    prog_type: u32,
    expected_attach_type: Option<u32>,
    insns: &[u8],
    prog_name: &str,
    license: &[u8],
) -> Result<OwnedFd> {
    if insns.is_empty() || insns.len() % 8 != 0 {
        bail!("invalid eBPF instruction buffer length: {}", insns.len());
    }
    let insn_cnt = (insns.len() / 8) as u32;

    let mut attr = BpfAttrBuf::zeroed();
    attr.put_u32(0, prog_type);
    attr.put_u32(4, insn_cnt);
    attr.put_u64(8, insns.as_ptr() as usize as u64);
    attr.put_u64(16, license.as_ptr() as usize as u64);
    if let Some(eat) = expected_attach_type {
        attr.put_u32(68, eat);
    }
    attr.put_name(48, prog_name);

    match sys_bpf(BPF_PROG_LOAD, &attr, 72) {
        Ok(fd) => Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) }),
        Err(first_err) => {
            // Re-run once with verifier log enabled to produce an actionable diagnostic.
            let mut log_buf = vec![0u8; 64 * 1024];
            let mut dbg_attr = BpfAttrBuf::zeroed();
            dbg_attr.put_u32(0, prog_type);
            dbg_attr.put_u32(4, insn_cnt);
            dbg_attr.put_u64(8, insns.as_ptr() as usize as u64);
            dbg_attr.put_u64(16, license.as_ptr() as usize as u64);
            dbg_attr.put_u32(24, 1); // log_level = 1
            dbg_attr.put_u32(28, log_buf.len() as u32);
            dbg_attr.put_u64(32, log_buf.as_mut_ptr() as usize as u64);
            if let Some(eat) = expected_attach_type {
                dbg_attr.put_u32(68, eat);
            }
            dbg_attr.put_name(48, prog_name);

            let _ = sys_bpf(BPF_PROG_LOAD, &dbg_attr, 72);
            let nul = log_buf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(log_buf.len());
            let verifier_tail = String::from_utf8_lossy(&log_buf[..nul]);
            let tail = verifier_tail
                .lines()
                .rev()
                .take(8)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join(" | ");
            if tail.is_empty() {
                Err(anyhow::anyhow!(
                    "bpf_prog_load({prog_name}) failed: {first_err}"
                ))
            } else {
                Err(anyhow::anyhow!(
                    "bpf_prog_load({prog_name}) failed: {first_err} (verifier: {tail})"
                ))
            }
        }
    }
}

fn bpf_prog_load(prog_type: u32, insns: &[u8], prog_name: &str) -> Result<OwnedFd> {
    bpf_prog_load_with_license(prog_type, insns, prog_name, b"Apache-2.0\0")
}

/// Loaded BPF relay program and its kernel map FDs (automatically closed on `Drop`).
pub(crate) struct LoadedBpfRelay {
    pub prog_fd: OwnedFd,
    pub config_map_fd: OwnedFd,
    pub route_map_fd: OwnedFd,
    pub stats_map_fd: OwnedFd,
    pub tx_port_map_fd: Option<OwnedFd>,
    pub possible_cpus: usize,
}

impl LoadedBpfRelay {
    pub(crate) fn load_xdp() -> Result<Self> {
        Self::load_from_elf(
            XDP_BPF_ELF,
            "xdp",
            "vela_xdp_relay",
            BPF_PROG_TYPE_XDP,
            true,
        )
    }

    pub(crate) fn load_tc() -> Result<Self> {
        Self::load_from_elf(
            TC_BPF_ELF,
            "tc",
            "vela_tc_relay",
            BPF_PROG_TYPE_SCHED_CLS,
            false,
        )
    }

    pub(crate) fn update_config(&self, cfg: &BpfRelayConfig) -> io::Result<()> {
        let key: u32 = 0;
        bpf_map_update_elem(&self.config_map_fd, &key, cfg)
    }

    pub(crate) fn delete_route(&self, peer_id: u32) -> io::Result<()> {
        match bpf_map_delete_elem(&self.route_map_fd, &peer_id) {
            Ok(()) => Ok(()),
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(()),
            Err(err) => Err(err),
        }
    }

    pub(crate) fn update_tx_port(&self, ifindex: u32) -> io::Result<()> {
        if let Some(devmap) = &self.tx_port_map_fd {
            bpf_map_update_elem(devmap, &ifindex, &ifindex)?;
        }
        Ok(())
    }

    pub(crate) fn read_stats(&self) -> io::Result<BpfRelayStats> {
        bpf_map_lookup_percpu_stats(&self.stats_map_fd, self.possible_cpus)
    }

    fn load_from_elf(
        elf: &[u8],
        section_name: &str,
        func_name: &str,
        prog_type: u32,
        need_devmap: bool,
    ) -> Result<Self> {
        let parsed = parse_bpf_elf(elf, section_name, func_name)?;

        let config_map_fd = bpf_map_create(
            BPF_MAP_TYPE_ARRAY,
            size_of::<u32>() as u32,
            size_of::<BpfRelayConfig>() as u32,
            1,
            "et_cfg_map",
        )
        .context("create config_map")?;
        let route_map_fd = bpf_map_create(
            BPF_MAP_TYPE_HASH,
            size_of::<u32>() as u32,
            size_of::<BpfRouteEntry>() as u32,
            ET_MAX_ROUTES,
            "et_route_map",
        )
        .context("create route_map")?;
        let stats_map_fd = bpf_map_create(
            BPF_MAP_TYPE_PERCPU_ARRAY,
            size_of::<u32>() as u32,
            size_of::<BpfRelayStats>() as u32,
            1,
            "et_stats_map",
        )
        .context("create stats_map")?;
        let tx_port_map_fd = if need_devmap {
            Some(
                bpf_map_create(
                    BPF_MAP_TYPE_DEVMAP,
                    size_of::<u32>() as u32,
                    size_of::<u32>() as u32,
                    ET_MAX_DEVMAP_ENTRIES,
                    "et_tx_devmap",
                )
                .context("create tx_port_map")?,
            )
        } else {
            None
        };

        let mut map_fds: HashMap<&str, i32> = HashMap::new();
        map_fds.insert("config_map", config_map_fd.as_raw_fd());
        map_fds.insert("route_map", route_map_fd.as_raw_fd());
        map_fds.insert("stats_map", stats_map_fd.as_raw_fd());
        if let Some(ref fd) = tx_port_map_fd {
            map_fds.insert("tx_port_map", fd.as_raw_fd());
        }

        let mut insns = parsed.insns;
        for rel in &parsed.relocs {
            let Some(&map_fd) = map_fds.get(rel.symbol.as_str()) else {
                bail!("unexpected BPF map symbol in relocation: {}", rel.symbol);
            };
            if rel.insn_byte_offset + 16 > insns.len() {
                bail!("relocation offset {} out of bounds", rel.insn_byte_offset);
            }
            // Patch LD_IMM64 (16-byte double instruction):
            // byte 1 upper nibble = src_reg = BPF_PSEUDO_MAP_FD (1), bytes 4..8 = map_fd (i32 LE).
            let off = rel.insn_byte_offset;
            insns[off + 1] = (insns[off + 1] & 0x0f) | (BPF_PSEUDO_MAP_FD << 4);
            insns[off + 4..off + 8].copy_from_slice(&(map_fd).to_le_bytes());
        }

        let prog_fd = bpf_prog_load(prog_type, &insns, func_name)?;
        let possible_cpus = num_possible_cpus();
        Ok(Self {
            prog_fd,
            config_map_fd,
            route_map_fd,
            stats_map_fd,
            tx_port_map_fd,
            possible_cpus,
        })
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ElfMapReloc {
    pub insn_byte_offset: usize,
    pub symbol: String,
    pub is_rodata: bool,
    pub sym_value: usize,
}

#[derive(Debug)]
pub(crate) struct ParsedBpfProgram {
    pub insns: Vec<u8>,
    pub relocs: Vec<ElfMapReloc>,
}

#[derive(Debug, Clone)]
pub(in crate::instance::runtime_host) struct ParsedBpfRodata {
    pub bytes: Vec<u8>,
    pub symbols: HashMap<String, usize>,
}

impl ParsedBpfRodata {
    pub(in crate::instance::runtime_host) fn set_u32(
        &mut self,
        sym_name: &str,
        value: u32,
    ) -> bool {
        if let Some(&off) = self.symbols.get(sym_name)
            && off + 4 <= self.bytes.len()
        {
            self.bytes[off..off + 4].copy_from_slice(&value.to_le_bytes());
            return true;
        }
        false
    }
}

fn rd_u16(buf: &[u8], off: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        buf.get(off..off + 2)
            .context("ELF truncated (u16)")?
            .try_into()
            .unwrap(),
    ))
}

fn rd_u32(buf: &[u8], off: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        buf.get(off..off + 4)
            .context("ELF truncated (u32)")?
            .try_into()
            .unwrap(),
    ))
}

fn rd_u64(buf: &[u8], off: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        buf.get(off..off + 8)
            .context("ELF truncated (u64)")?
            .try_into()
            .unwrap(),
    ))
}

fn read_cstr(strtab: &[u8], offset: usize) -> Result<&str> {
    let slice = strtab
        .get(offset..)
        .context("ELF string offset out of range")?;
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    std::str::from_utf8(&slice[..end]).context("ELF string is not valid UTF-8")
}

struct SectionHeader<'a> {
    name: &'a str,
    sh_type: u32,
    sh_offset: usize,
    sh_size: usize,
    sh_link: u32,
    sh_info: u32,
    sh_entsize: usize,
}

pub(crate) fn parse_bpf_elf(
    elf: &[u8],
    target_section: &str,
    target_func: &str,
) -> Result<ParsedBpfProgram> {
    if elf.len() < 64 || elf[0..4] != ELF_MAGIC {
        bail!("invalid ELF header");
    }
    if elf[4] != ELFCLASS64 || elf[5] != ELFDATA2LSB {
        bail!("expected 64-bit little-endian ELF");
    }
    if rd_u16(elf, 18)? != EM_BPF {
        bail!("expected EM_BPF ELF object");
    }

    let e_shoff = rd_u64(elf, 40)? as usize;
    let e_shentsize = rd_u16(elf, 58)? as usize;
    let e_shnum = rd_u16(elf, 60)? as usize;
    let e_shstrndx = rd_u16(elf, 62)? as usize;

    if e_shentsize < 64 || e_shstrndx >= e_shnum {
        bail!("invalid ELF section header table");
    }

    let shstr_hdr_off = e_shoff + e_shstrndx * e_shentsize;
    let shstr_off = rd_u64(elf, shstr_hdr_off + 24)? as usize;
    let shstr_size = rd_u64(elf, shstr_hdr_off + 32)? as usize;
    let shstrtab = elf
        .get(shstr_off..shstr_off + shstr_size)
        .context("shstrtab out of bounds")?;

    let mut sections = Vec::with_capacity(e_shnum);
    for i in 0..e_shnum {
        let base = e_shoff + i * e_shentsize;
        let name_off = rd_u32(elf, base)? as usize;
        sections.push(SectionHeader {
            name: read_cstr(shstrtab, name_off)?,
            sh_type: rd_u32(elf, base + 4)?,
            sh_offset: rd_u64(elf, base + 24)? as usize,
            sh_size: rd_u64(elf, base + 32)? as usize,
            sh_link: rd_u32(elf, base + 40)?,
            sh_info: rd_u32(elf, base + 44)?,
            sh_entsize: rd_u64(elf, base + 56)? as usize,
        });
    }

    let (prog_sec_idx, prog_sec) = sections
        .iter()
        .enumerate()
        .find(|(_, s)| s.name == target_section)
        .with_context(|| format!("missing BPF section '{target_section}'"))?;

    let symtab = sections
        .iter()
        .find(|s| s.sh_type == SHT_SYMTAB)
        .context("missing .symtab section")?;
    let strtab_sec = sections
        .get(symtab.sh_link as usize)
        .context("invalid .symtab sh_link")?;
    let strtab = elf
        .get(strtab_sec.sh_offset..strtab_sec.sh_offset + strtab_sec.sh_size)
        .context(".strtab out of bounds")?;

    let sym_entsize = if symtab.sh_entsize >= 24 {
        symtab.sh_entsize
    } else {
        24
    };
    let sym_count = symtab.sh_size / sym_entsize;

    let rodata_sec_idx = sections.iter().position(|s| s.name == ".rodata");

    let mut func_range: Option<(usize, usize)> = None;
    let mut sym_infos: Vec<(String, usize, usize)> = Vec::with_capacity(sym_count);
    for idx in 0..sym_count {
        let off = symtab.sh_offset + idx * sym_entsize;
        let st_name = rd_u32(elf, off)? as usize;
        let st_shndx = rd_u16(elf, off + 6)? as usize;
        let st_value = rd_u64(elf, off + 8)? as usize;
        let st_size = rd_u64(elf, off + 16)? as usize;
        let name = read_cstr(strtab, st_name)?.to_owned();
        if name == target_func && st_shndx == prog_sec_idx {
            func_range = Some((st_value, st_size));
        }
        sym_infos.push((name, st_shndx, st_value));
    }

    let (fn_start, fn_size) =
        func_range.with_context(|| format!("missing BPF function symbol '{target_func}'"))?;
    let sec_bytes = elf
        .get(prog_sec.sh_offset..prog_sec.sh_offset + prog_sec.sh_size)
        .context("program section out of bounds")?;
    let fn_end = fn_start + fn_size;
    let insns = sec_bytes
        .get(fn_start..fn_end)
        .context("function byte range out of bounds")?
        .to_vec();

    let mut relocs = Vec::new();
    if let Some(rel_sec) = sections
        .iter()
        .find(|s| s.sh_type == SHT_REL && s.sh_info as usize == prog_sec_idx)
    {
        let rel_entsize = if rel_sec.sh_entsize >= 16 {
            rel_sec.sh_entsize
        } else {
            16
        };
        let rel_count = rel_sec.sh_size / rel_entsize;
        for i in 0..rel_count {
            let off = rel_sec.sh_offset + i * rel_entsize;
            let r_offset = rd_u64(elf, off)? as usize;
            let r_info = rd_u64(elf, off + 8)?;
            let r_sym = (r_info >> 32) as usize;
            let r_type = (r_info & 0xffff_ffff) as u32;
            if r_offset < fn_start || r_offset >= fn_end {
                continue;
            }
            if r_type != R_BPF_64_64 {
                bail!("unsupported BPF relocation type {r_type} at offset {r_offset}");
            }
            let (symbol, st_shndx, st_value) = sym_infos
                .get(r_sym)
                .cloned()
                .context("relocation symbol index out of range")?;
            let is_rodata = rodata_sec_idx.is_some_and(|idx| idx == st_shndx);
            relocs.push(ElfMapReloc {
                insn_byte_offset: r_offset - fn_start,
                symbol,
                is_rodata,
                sym_value: st_value,
            });
        }
    }

    Ok(ParsedBpfProgram { insns, relocs })
}

/// Extract `.rodata` section bytes and symbol offsets from a BPF ELF object.
pub(in crate::instance::runtime_host) fn parse_bpf_elf_rodata(
    elf: &[u8],
) -> Result<Option<ParsedBpfRodata>> {
    if elf.len() < 64 || elf[0..4] != ELF_MAGIC {
        bail!("invalid ELF header");
    }
    let e_shoff = rd_u64(elf, 40)? as usize;
    let e_shentsize = rd_u16(elf, 58)? as usize;
    let e_shnum = rd_u16(elf, 60)? as usize;
    let e_shstrndx = rd_u16(elf, 62)? as usize;
    let shstr_hdr_off = e_shoff + e_shstrndx * e_shentsize;
    let shstr_off = rd_u64(elf, shstr_hdr_off + 24)? as usize;
    let shstr_size = rd_u64(elf, shstr_hdr_off + 32)? as usize;
    let shstrtab = elf
        .get(shstr_off..shstr_off + shstr_size)
        .context("shstrtab out of bounds")?;

    let mut sections = Vec::with_capacity(e_shnum);
    for i in 0..e_shnum {
        let base = e_shoff + i * e_shentsize;
        let name_off = rd_u32(elf, base)? as usize;
        sections.push(SectionHeader {
            name: read_cstr(shstrtab, name_off)?,
            sh_type: rd_u32(elf, base + 4)?,
            sh_offset: rd_u64(elf, base + 24)? as usize,
            sh_size: rd_u64(elf, base + 32)? as usize,
            sh_link: rd_u32(elf, base + 40)?,
            sh_info: rd_u32(elf, base + 44)?,
            sh_entsize: rd_u64(elf, base + 56)? as usize,
        });
    }

    let Some((ro_idx, ro_sec)) = sections
        .iter()
        .enumerate()
        .find(|(_, s)| s.name == ".rodata")
    else {
        return Ok(None);
    };
    if ro_sec.sh_size == 0 {
        return Ok(None);
    }
    let bytes = elf
        .get(ro_sec.sh_offset..ro_sec.sh_offset + ro_sec.sh_size)
        .context(".rodata out of bounds")?
        .to_vec();

    let symtab = sections
        .iter()
        .find(|s| s.sh_type == SHT_SYMTAB)
        .context("missing .symtab")?;
    let strtab_sec = sections
        .get(symtab.sh_link as usize)
        .context("invalid .symtab sh_link")?;
    let strtab = elf
        .get(strtab_sec.sh_offset..strtab_sec.sh_offset + strtab_sec.sh_size)
        .context(".strtab out of bounds")?;
    let sym_entsize = symtab.sh_entsize.max(24);
    let sym_count = symtab.sh_size / sym_entsize;
    let mut symbols = HashMap::new();
    for idx in 0..sym_count {
        let off = symtab.sh_offset + idx * sym_entsize;
        let st_name = rd_u32(elf, off)? as usize;
        let st_shndx = rd_u16(elf, off + 6)? as usize;
        let st_value = rd_u64(elf, off + 8)? as usize;
        if st_shndx == ro_idx {
            let name = read_cstr(strtab, st_name)?;
            if !name.is_empty() {
                symbols.insert(name.to_owned(), st_value);
            }
        }
    }
    Ok(Some(ParsedBpfRodata { bytes, symbols }))
}

/// Patch both standard map FDs (`BPF_PSEUDO_MAP_FD`) and `.rodata` global references
/// (`BPF_PSEUDO_MAP_VALUE`) in an extracted BPF program buffer.
pub(in crate::instance::runtime_host) fn patch_bpf_relocs(
    insns: &mut [u8],
    relocs: &[ElfMapReloc],
    map_fds: &HashMap<&str, i32>,
    rodata_map_fd: Option<i32>,
    func_name: &str,
) -> Result<()> {
    for rel in relocs {
        let off = rel.insn_byte_offset;
        if off + 16 > insns.len() {
            bail!("relocation offset {off} out of bounds in {func_name}");
        }
        if rel.is_rodata {
            let ro_fd = rodata_map_fd.with_context(|| {
                format!("missing .rodata map for '{}' in {func_name}", rel.symbol)
            })?;
            let existing_addend = u32::from_le_bytes(insns[off + 12..off + 16].try_into().unwrap());
            let total_off = existing_addend.wrapping_add(rel.sym_value as u32);
            insns[off + 1] = (insns[off + 1] & 0x0f) | (BPF_PSEUDO_MAP_VALUE << 4);
            insns[off + 4..off + 8].copy_from_slice(&ro_fd.to_le_bytes());
            insns[off + 12..off + 16].copy_from_slice(&total_off.to_le_bytes());
        } else {
            let Some(&fd) = map_fds.get(rel.symbol.as_str()) else {
                bail!("unexpected BPF map symbol '{}' in {func_name}", rel.symbol);
            };
            insns[off + 1] = (insns[off + 1] & 0x0f) | (BPF_PSEUDO_MAP_FD << 4);
            insns[off + 4..off + 8].copy_from_slice(&fd.to_le_bytes());
        }
    }
    Ok(())
}

/// Parses `/sys/devices/system/cpu/possible` (e.g. `"0-31"` or `"0,2-7"`) into possible CPU count.
pub(crate) fn num_possible_cpus() -> usize {
    std::fs::read_to_string("/sys/devices/system/cpu/possible")
        .ok()
        .and_then(|s| parse_cpu_range_max(&s))
        .map(|max_id| max_id + 1)
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        })
}

fn parse_cpu_range_max(spec: &str) -> Option<usize> {
    let mut max_cpu: Option<usize> = None;
    for part in spec.trim().split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let hi = match part.split_once('-') {
            Some((_, end)) => end.trim().parse::<usize>().ok()?,
            None => part.parse::<usize>().ok()?,
        };
        max_cpu = Some(max_cpu.map_or(hi, |cur| cur.max(hi)));
    }
    max_cpu
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_xdp_and_tc_elfs_parse_cleanly() {
        let xdp = parse_bpf_elf(XDP_BPF_ELF, "xdp", "vela_xdp_relay").unwrap();
        assert!(xdp.insns.len() >= 1024 && xdp.insns.len() % 8 == 0);
        assert!(xdp.relocs.iter().any(|r| r.symbol == "config_map"));
        assert!(xdp.relocs.iter().any(|r| r.symbol == "route_map"));
        assert!(xdp.relocs.iter().any(|r| r.symbol == "stats_map"));
        assert!(xdp.relocs.iter().any(|r| r.symbol == "tx_port_map"));

        let tc = parse_bpf_elf(TC_BPF_ELF, "tc", "vela_tc_relay").unwrap();
        assert!(tc.insns.len() >= 1024 && tc.insns.len() % 8 == 0);
        assert!(tc.relocs.iter().any(|r| r.symbol == "config_map"));
        assert!(tc.relocs.iter().any(|r| r.symbol == "route_map"));
        assert!(tc.relocs.iter().any(|r| r.symbol == "stats_map"));
    }

    #[test]
    fn parses_possible_cpu_specs() {
        assert_eq!(parse_cpu_range_max("0\n"), Some(0));
        assert_eq!(parse_cpu_range_max("0-31\n"), Some(31));
        assert_eq!(parse_cpu_range_max("0-3,8-15\n"), Some(15));
        assert_eq!(parse_cpu_range_max(""), None);
    }

    const XDP_PASS: u32 = 2;
    const XDP_TX: u32 = 3;
    const TC_ACT_OK: u32 = 0;
    const TC_ACT_REDIRECT: u32 = 7;

    const ET_UDP_MSG_DATA: u8 = 3;
    const ET_PKT_DATA_VNET: u8 = 22;
    const ET_PKT_FEC_SOURCE: u8 = 23;
    const ET_PKT_FEC_REPAIR: u8 = 24;
    const ET_PKT_FEC_FEEDBACK: u8 = 25;
    const ET_FLAG_ENCRYPTED: u8 = 0x01;
    const ET_FLAG_LATENCY_FIRST: u8 = 0x02;
    const ET_AEAD_TAIL_SIZE: usize = 28;

    fn loopback_ifindex() -> u32 {
        let idx = unsafe { libc::if_nametoindex(b"lo\0".as_ptr().cast()) };
        if idx == 0 { 1 } else { idx }
    }

    fn ipv4_to_route_words(ip: [u8; 4]) -> [u32; 4] {
        [u32::from_ne_bytes(ip), 0, 0, 0]
    }

    fn ipv6_to_route_words(ip: [u8; 16]) -> [u32; 4] {
        [
            u32::from_ne_bytes(ip[0..4].try_into().unwrap()),
            u32::from_ne_bytes(ip[4..8].try_into().unwrap()),
            u32::from_ne_bytes(ip[8..12].try_into().unwrap()),
            u32::from_ne_bytes(ip[12..16].try_into().unwrap()),
        ]
    }

    fn make_v4_route(
        conn_id: u32,
        out_ifindex: u32,
        src_port: u16,
        dst_port: u16,
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
    ) -> BpfRouteEntry {
        BpfRouteEntry {
            conn_id,
            out_ifindex,
            family: 4,
            valid: 1,
            _pad: [0; 2],
            src_port: src_port.to_be(),
            dst_port: dst_port.to_be(),
            src_mac,
            dst_mac,
            src_ip: ipv4_to_route_words(src_ip),
            dst_ip: ipv4_to_route_words(dst_ip),
        }
    }

    fn make_v6_route(
        conn_id: u32,
        out_ifindex: u32,
        src_port: u16,
        dst_port: u16,
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        src_ip: [u8; 16],
        dst_ip: [u8; 16],
    ) -> BpfRouteEntry {
        BpfRouteEntry {
            conn_id,
            out_ifindex,
            family: 6,
            valid: 1,
            _pad: [0; 2],
            src_port: src_port.to_be(),
            dst_port: dst_port.to_be(),
            src_mac,
            dst_mac,
            src_ip: ipv6_to_route_words(src_ip),
            dst_ip: ipv6_to_route_words(dst_ip),
        }
    }

    fn ones_complement_add(mut sum: u32, data: &[u8]) -> u32 {
        for chunk in data.chunks(2) {
            let word = u16::from_be_bytes([chunk[0], chunk.get(1).copied().unwrap_or(0)]);
            sum += u32::from(word);
        }
        sum
    }

    fn fold_ones_complement(mut sum: u32) -> u16 {
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
        fold_ones_complement(ones_complement_add(0, hdr))
    }

    fn compute_ipv4_udp_checksum(src: [u8; 4], dst: [u8; 4], udp_seg: &[u8]) -> u16 {
        let mut pseudo = [0u8; 12];
        pseudo[0..4].copy_from_slice(&src);
        pseudo[4..8].copy_from_slice(&dst);
        pseudo[9] = 17; // IPPROTO_UDP
        pseudo[10..12].copy_from_slice(&(udp_seg.len() as u16).to_be_bytes());
        let sum = ones_complement_add(ones_complement_add(0, &pseudo), udp_seg);
        let csum = fold_ones_complement(sum);
        if csum == 0 { 0xffff } else { csum }
    }

    fn verify_ipv4_udp_checksum(ip_and_udp: &[u8]) -> u16 {
        let src: [u8; 4] = ip_and_udp[12..16].try_into().unwrap();
        let dst: [u8; 4] = ip_and_udp[16..20].try_into().unwrap();
        let tot_len = u16::from_be_bytes([ip_and_udp[2], ip_and_udp[3]]) as usize;
        let udp_seg = &ip_and_udp[20..tot_len];
        let mut pseudo = [0u8; 12];
        pseudo[0..4].copy_from_slice(&src);
        pseudo[4..8].copy_from_slice(&dst);
        pseudo[9] = 17;
        pseudo[10..12].copy_from_slice(&(udp_seg.len() as u16).to_be_bytes());
        let sum = ones_complement_add(ones_complement_add(0, &pseudo), udp_seg);
        fold_ones_complement(sum)
    }

    fn compute_ipv6_udp_checksum(src: [u8; 16], dst: [u8; 16], udp_seg: &[u8]) -> u16 {
        let mut pseudo = [0u8; 40];
        pseudo[0..16].copy_from_slice(&src);
        pseudo[16..32].copy_from_slice(&dst);
        pseudo[32..36].copy_from_slice(&(udp_seg.len() as u32).to_be_bytes());
        pseudo[39] = 17; // IPPROTO_UDP
        let sum = ones_complement_add(ones_complement_add(0, &pseudo), udp_seg);
        let csum = fold_ones_complement(sum);
        if csum == 0 { 0xffff } else { csum }
    }

    fn verify_ipv6_udp_checksum(ip6_and_udp: &[u8]) -> u16 {
        let src: [u8; 16] = ip6_and_udp[8..24].try_into().unwrap();
        let dst: [u8; 16] = ip6_and_udp[24..40].try_into().unwrap();
        let payload_len = u16::from_be_bytes([ip6_and_udp[4], ip6_and_udp[5]]) as usize;
        let udp_seg = &ip6_and_udp[40..40 + payload_len];
        let mut pseudo = [0u8; 40];
        pseudo[0..16].copy_from_slice(&src);
        pseudo[16..32].copy_from_slice(&dst);
        pseudo[32..36].copy_from_slice(&(udp_seg.len() as u32).to_be_bytes());
        pseudo[39] = 17;
        let sum = ones_complement_add(ones_complement_add(0, &pseudo), udp_seg);
        fold_ones_complement(sum)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_vela_v4_packet(
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        conn_id: u32,
        from_peer: u32,
        to_peer: u32,
        pkt_type: u8,
        flags: u8,
        forward_counter: u8,
        pm_len: u32,
        payload: &[u8],
        zero_udp_csum: bool,
    ) -> Vec<u8> {
        let uh_len = 16 + payload.len();
        let udp_len = 8 + 8 + uh_len;
        let ip_len = 20 + udp_len;
        let mut pkt = vec![0u8; 14 + ip_len];

        // Ethernet
        pkt[0..6].copy_from_slice(&dst_mac);
        pkt[6..12].copy_from_slice(&src_mac);
        pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

        // IPv4
        pkt[14] = 0x45;
        pkt[16..18].copy_from_slice(&(ip_len as u16).to_be_bytes());
        pkt[20..22].copy_from_slice(&0x4000u16.to_be_bytes());
        pkt[22] = 64;
        pkt[23] = 17;
        pkt[26..30].copy_from_slice(&src_ip);
        pkt[30..34].copy_from_slice(&dst_ip);
        let ip_csum = ipv4_header_checksum(&pkt[14..34]);
        pkt[24..26].copy_from_slice(&ip_csum.to_be_bytes());

        // UDP
        pkt[34..36].copy_from_slice(&src_port.to_be_bytes());
        pkt[36..38].copy_from_slice(&dst_port.to_be_bytes());
        pkt[38..40].copy_from_slice(&(udp_len as u16).to_be_bytes());

        // et_udp_tunnel_hdr (LE)
        pkt[42..46].copy_from_slice(&conn_id.to_le_bytes());
        pkt[46] = ET_UDP_MSG_DATA;
        pkt[47] = 0;
        pkt[48..50].copy_from_slice(&(uh_len as u16).to_le_bytes());

        // et_peer_mgr_hdr (LE)
        pkt[50..54].copy_from_slice(&from_peer.to_le_bytes());
        pkt[54..58].copy_from_slice(&to_peer.to_le_bytes());
        pkt[58] = pkt_type;
        pkt[59] = flags;
        pkt[60] = forward_counter;
        pkt[61] = 0;
        pkt[62..66].copy_from_slice(&pm_len.to_le_bytes());

        // Payload
        pkt[66..].copy_from_slice(payload);

        if !zero_udp_csum {
            let udp_csum = compute_ipv4_udp_checksum(src_ip, dst_ip, &pkt[34..]);
            pkt[40..42].copy_from_slice(&udp_csum.to_be_bytes());
        }
        pkt
    }

    #[allow(clippy::too_many_arguments)]
    fn build_vela_v6_packet(
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        src_ip: [u8; 16],
        dst_ip: [u8; 16],
        src_port: u16,
        dst_port: u16,
        conn_id: u32,
        from_peer: u32,
        to_peer: u32,
        pkt_type: u8,
        flags: u8,
        forward_counter: u8,
        pm_len: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let uh_len = 16 + payload.len();
        let udp_len = 8 + 8 + uh_len;
        let mut pkt = vec![0u8; 14 + 40 + udp_len];

        // Ethernet
        pkt[0..6].copy_from_slice(&dst_mac);
        pkt[6..12].copy_from_slice(&src_mac);
        pkt[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());

        // IPv6
        pkt[14] = 0x60;
        pkt[18..20].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt[20] = 17; // IPPROTO_UDP
        pkt[21] = 64; // hop_limit
        pkt[22..38].copy_from_slice(&src_ip);
        pkt[38..54].copy_from_slice(&dst_ip);

        // UDP
        pkt[54..56].copy_from_slice(&src_port.to_be_bytes());
        pkt[56..58].copy_from_slice(&dst_port.to_be_bytes());
        pkt[58..60].copy_from_slice(&(udp_len as u16).to_be_bytes());

        // et_udp_tunnel_hdr (LE)
        pkt[62..66].copy_from_slice(&conn_id.to_le_bytes());
        pkt[66] = ET_UDP_MSG_DATA;
        pkt[67] = 0;
        pkt[68..70].copy_from_slice(&(uh_len as u16).to_le_bytes());

        // et_peer_mgr_hdr (LE)
        pkt[70..74].copy_from_slice(&from_peer.to_le_bytes());
        pkt[74..78].copy_from_slice(&to_peer.to_le_bytes());
        pkt[78] = pkt_type;
        pkt[79] = flags;
        pkt[80] = forward_counter;
        pkt[81] = 0;
        pkt[82..86].copy_from_slice(&pm_len.to_le_bytes());

        // Payload
        pkt[86..].copy_from_slice(payload);

        let udp_csum = compute_ipv6_udp_checksum(src_ip, dst_ip, &pkt[54..]);
        pkt[60..62].copy_from_slice(&udp_csum.to_be_bytes());
        pkt
    }

    fn make_relay_cfg(my_peer_id: u32, listen_port: u16) -> BpfRelayConfig {
        let mut cfg = BpfRelayConfig {
            my_peer_id,
            enabled: 1,
            auto_learn: 0,
            drop_on_hoplimit: 1,
            num_ports: 1,
            allow_kcp: 1,
            allow_quic: 1,
            max_v6_udp_len: 1460,
            ..Default::default()
        };
        cfg.listen_ports[0] = listen_port.to_be();
        cfg
    }

    fn sample_payload(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| seed.wrapping_add((i * 37 + 13) as u8))
            .collect()
    }

    fn run_same_family_and_fec_suite(loaded: &LoadedBpfRelay, expected_fwd_rc: u32) {
        let ifidx = loopback_ifindex();
        let relay_peer = 1000u32;
        let peer_a = 1001u32;
        let peer_b_v4 = 1002u32;
        let peer_b_v6 = 1003u32;
        let listen_port = 11010u16;

        loaded
            .update_config(&make_relay_cfg(relay_peer, listen_port))
            .unwrap();
        loaded.update_tx_port(ifidx).unwrap();

        let dst_v4_route = make_v4_route(
            0x2233_4455,
            ifidx,
            11010,
            42002,
            [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
            [10, 200, 2, 1],
            [10, 200, 2, 20],
        );
        bpf_map_update_elem(&loaded.route_map_fd, &peer_b_v4, &dst_v4_route).unwrap();

        let dst_v6_src: [u8; 16] = "fd00:e8:2::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let dst_v6_dst: [u8; 16] = "fd00:e8:2::20"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let dst_v6_route = make_v6_route(
            0x6677_8899,
            ifidx,
            11010,
            52002,
            [0x02, 0x00, 0x00, 0x00, 0x00, 0x11],
            [0x02, 0x00, 0x00, 0x00, 0x00, 0x22],
            dst_v6_src,
            dst_v6_dst,
        );
        bpf_map_update_elem(&loaded.route_map_fd, &peer_b_v6, &dst_v6_route).unwrap();

        let mut out = vec![0u8; 2048];

        // 1. v4 -> v4 across ET_PKT_FEC_SOURCE, ET_PKT_FEC_REPAIR, ET_PKT_FEC_FEEDBACK, ET_PKT_DATA_VNET
        let v4_cases: &[(u8, u8, u8, usize, usize, u8)] = &[
            (ET_PKT_FEC_SOURCE, 0, 1, 45, 45, 0),
            (
                ET_PKT_FEC_REPAIR,
                ET_FLAG_ENCRYPTED,
                1,
                64,
                64 + ET_AEAD_TAIL_SIZE,
                ET_FLAG_ENCRYPTED,
            ),
            (
                ET_PKT_FEC_FEEDBACK,
                ET_FLAG_LATENCY_FIRST,
                3,
                31,
                31,
                0, // forward_counter > 2 clears LATENCY_FIRST
            ),
            (
                ET_PKT_DATA_VNET,
                ET_FLAG_ENCRYPTED,
                2,
                120,
                120 + ET_AEAD_TAIL_SIZE,
                ET_FLAG_ENCRYPTED,
            ),
        ];

        for (idx, &(ptype, flags, fc, pm_len, wire_payload_len, expected_flags)) in
            v4_cases.iter().enumerate()
        {
            let payload = sample_payload(wire_payload_len, (idx as u8) + 1);
            let pkt = build_vela_v4_packet(
                [0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01],
                [0xaa, 0xbb, 0xcc, 0x00, 0x00, 0xff],
                [10, 200, 1, 10],
                [10, 200, 1, 1],
                41001,
                listen_port,
                0x1111_2222,
                peer_a,
                peer_b_v4,
                ptype,
                flags,
                fc,
                pm_len as u32,
                &payload,
                false,
            );
            let (rc, out_len) =
                bpf_prog_test_run_skb(&loaded.prog_fd, &pkt, &mut out, None).unwrap();
            assert_eq!(rc, expected_fwd_rc, "v4->v4 ptype={ptype}");
            assert_eq!(out_len, pkt.len());
            assert_eq!(&out[0..6], &dst_v4_route.dst_mac);
            assert_eq!(&out[6..12], &dst_v4_route.src_mac);
            assert_eq!(&out[12..14], &0x0800u16.to_be_bytes());
            assert_eq!(&out[26..30], &[10, 200, 2, 1]);
            assert_eq!(&out[30..34], &[10, 200, 2, 20]);
            assert_eq!(ipv4_header_checksum(&out[14..34]), 0, "IPv4 hdr csum");
            assert_eq!(
                verify_ipv4_udp_checksum(&out[14..out_len]),
                0,
                "IPv4 UDP csum"
            );
            assert_eq!(u16::from_be_bytes([out[34], out[35]]), 11010);
            assert_eq!(u16::from_be_bytes([out[36], out[37]]), 42002);
            assert_eq!(
                u32::from_le_bytes(out[42..46].try_into().unwrap()),
                0x2233_4455
            );
            assert_eq!(out[58], ptype);
            assert_eq!(out[59], expected_flags);
            assert_eq!(out[60], fc + 1);
            assert_eq!(&out[66..out_len], payload.as_slice());
        }

        // 2. v6 -> v6 across ET_PKT_FEC_SOURCE, ET_PKT_FEC_REPAIR, ET_PKT_FEC_FEEDBACK, ET_PKT_DATA_VNET
        let in_v6_src: [u8; 16] = "fd00:e8:1::10"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let in_v6_dst: [u8; 16] = "fd00:e8:1::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        for (idx, &(ptype, flags, fc, pm_len, wire_payload_len, expected_flags)) in
            v4_cases.iter().enumerate()
        {
            let payload = sample_payload(wire_payload_len, (idx as u8) + 0x40);
            let pkt = build_vela_v6_packet(
                [0xaa, 0xbb, 0xcc, 0x00, 0x01, 0x01],
                [0xaa, 0xbb, 0xcc, 0x00, 0x01, 0xff],
                in_v6_src,
                in_v6_dst,
                51001,
                listen_port,
                0x3333_4444,
                peer_a,
                peer_b_v6,
                ptype,
                flags,
                fc,
                pm_len as u32,
                &payload,
            );
            let (rc, out_len) =
                bpf_prog_test_run_skb(&loaded.prog_fd, &pkt, &mut out, None).unwrap();
            assert_eq!(rc, expected_fwd_rc, "v6->v6 ptype={ptype}");
            assert_eq!(out_len, pkt.len());
            assert_eq!(&out[0..6], &dst_v6_route.dst_mac);
            assert_eq!(&out[6..12], &dst_v6_route.src_mac);
            assert_eq!(&out[12..14], &0x86DDu16.to_be_bytes());
            assert_eq!(&out[22..38], &dst_v6_src);
            assert_eq!(&out[38..54], &dst_v6_dst);
            assert_ne!(u16::from_be_bytes([out[60], out[61]]), 0);
            assert_eq!(
                verify_ipv6_udp_checksum(&out[14..out_len]),
                0,
                "IPv6 UDP csum"
            );
            assert_eq!(
                u32::from_le_bytes(out[62..66].try_into().unwrap()),
                0x6677_8899
            );
            assert_eq!(out[78], ptype);
            assert_eq!(out[79], expected_flags);
            assert_eq!(out[80], fc + 1);
            assert_eq!(&out[86..out_len], payload.as_slice());
        }

        let stats = loaded.read_stats().unwrap();
        assert_eq!(stats.fwd_v4_pkts, 4);
        assert_eq!(stats.fwd_v6_pkts, 4);
        assert_eq!(stats.pass_fec, 0);
        assert_eq!(stats.pass_family_mismatch, 0);
        assert_eq!(stats.tx_errors, 0);
    }

    fn run_cross_family_v4_to_v6_suite(loaded: &LoadedBpfRelay, expected_fwd_rc: u32) {
        let ifidx = loopback_ifindex();
        let relay_peer = 2000u32;
        let peer_a = 2001u32;
        let peer_b_v6 = 2002u32;
        let listen_port = 11010u16;

        loaded
            .update_config(&make_relay_cfg(relay_peer, listen_port))
            .unwrap();
        loaded.update_tx_port(ifidx).unwrap();

        let v6_src: [u8; 16] = "2001:db8:2::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let v6_dst: [u8; 16] = "2001:db8:2::beef"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let route_v6 = make_v6_route(
            0xdead_beef,
            ifidx,
            11010,
            60606,
            [0x12, 0x34, 0x56, 0x78, 0x9a, 0x01],
            [0x12, 0x34, 0x56, 0x78, 0x9a, 0x02],
            v6_src,
            v6_dst,
        );
        bpf_map_update_elem(&loaded.route_map_fd, &peer_b_v6, &route_v6).unwrap();

        let mut out = vec![0u8; 2048];
        let payload = sample_payload(53, 0x5a); // odd payload length
        let pkt = build_vela_v4_packet(
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb],
            [198, 51, 100, 10],
            [198, 51, 100, 1],
            34567,
            listen_port,
            0x0102_0304,
            peer_a,
            peer_b_v6,
            ET_PKT_FEC_SOURCE,
            ET_FLAG_LATENCY_FIRST,
            3, // > 2 -> clears LATENCY_FIRST, becomes 4
            payload.len() as u32,
            &payload,
            false,
        );
        let expected_udp_len = (8 + 8 + 16 + payload.len()) as u16;

        let (rc, out_len) = bpf_prog_test_run_skb(&loaded.prog_fd, &pkt, &mut out, None).unwrap();
        assert_eq!(rc, expected_fwd_rc);
        assert_eq!(out_len, pkt.len() + 20);

        // Ethernet header
        assert_eq!(&out[0..6], &route_v6.dst_mac);
        assert_eq!(&out[6..12], &route_v6.src_mac);
        assert_eq!(&out[12..14], &0x86DDu16.to_be_bytes());

        // IPv6 header (40 bytes at offset 14..54)
        assert_eq!(&out[14..18], &[0x60, 0x00, 0x00, 0x00]); // version=6, tc=0, flow=0
        assert_eq!(u16::from_be_bytes([out[18], out[19]]), expected_udp_len);
        assert_eq!(out[20], 17); // IPPROTO_UDP
        assert_eq!(out[21], 64); // hop_limit
        assert_eq!(&out[22..38], &v6_src);
        assert_eq!(&out[38..54], &v6_dst);

        // UDP header (8 bytes at offset 54..62)
        assert_eq!(u16::from_be_bytes([out[54], out[55]]), 11010);
        assert_eq!(u16::from_be_bytes([out[56], out[57]]), 60606);
        assert_eq!(u16::from_be_bytes([out[58], out[59]]), expected_udp_len);
        assert_ne!(
            u16::from_be_bytes([out[60], out[61]]),
            0,
            "RFC 8200 forbids zero IPv6 UDP checksum"
        );
        assert_eq!(
            verify_ipv6_udp_checksum(&out[14..out_len]),
            0,
            "from-scratch RFC 8200 IPv6 UDP checksum must verify to 0"
        );

        // EasyTier/Vela headers + payload
        assert_eq!(
            u32::from_le_bytes(out[62..66].try_into().unwrap()),
            0xdead_beef
        );
        assert_eq!(out[78], ET_PKT_FEC_SOURCE);
        assert_eq!(out[79], 0); // LATENCY_FIRST cleared
        assert_eq!(out[80], 4); // forward_counter 3 -> 4
        assert_eq!(&out[86..out_len], payload.as_slice());

        let stats = loaded.read_stats().unwrap();
        assert_eq!(stats.fwd_v6_pkts, 1);
        assert_eq!(stats.fwd_v6_bytes, out_len as u64);
        assert_eq!(stats.fwd_v4_pkts, 0);
        assert_eq!(stats.pass_family_mismatch, 0);
        assert_eq!(stats.tx_errors, 0);
    }

    fn run_cross_family_v6_to_v4_suite(loaded: &LoadedBpfRelay, expected_fwd_rc: u32) {
        let ifidx = loopback_ifindex();
        let relay_peer = 3000u32;
        let peer_a = 3001u32;
        let peer_b_v4 = 3002u32;
        let listen_port = 11010u16;

        loaded
            .update_config(&make_relay_cfg(relay_peer, listen_port))
            .unwrap();
        loaded.update_tx_port(ifidx).unwrap();

        let route_v4 = make_v4_route(
            0xcafe_babe,
            ifidx,
            11010,
            45678,
            [0x22, 0x33, 0x44, 0x55, 0x66, 0x01],
            [0x22, 0x33, 0x44, 0x55, 0x66, 0x02],
            [203, 0, 113, 1],
            [203, 0, 113, 99],
        );
        bpf_map_update_elem(&loaded.route_map_fd, &peer_b_v4, &route_v4).unwrap();

        let v6_src: [u8; 16] = "2001:db8:1::99"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let v6_dst: [u8; 16] = "2001:db8:1::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();

        let mut out = vec![0u8; 2048];
        let payload = sample_payload(61 + ET_AEAD_TAIL_SIZE, 0xa5); // odd length + AEAD tail
        let pkt = build_vela_v6_packet(
            [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x01],
            [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x02],
            v6_src,
            v6_dst,
            54321,
            listen_port,
            0x5566_7788,
            peer_a,
            peer_b_v4,
            ET_PKT_FEC_SOURCE,
            ET_FLAG_ENCRYPTED | ET_FLAG_LATENCY_FIRST,
            3,
            61,
            &payload,
        );
        let expected_udp_len = (8 + 8 + 16 + payload.len()) as u16;
        let expected_ip_tot_len = 20 + expected_udp_len;

        let (rc, out_len) = bpf_prog_test_run_skb(&loaded.prog_fd, &pkt, &mut out, None).unwrap();
        assert_eq!(rc, expected_fwd_rc);
        assert_eq!(out_len, pkt.len() - 20);

        // Ethernet header
        assert_eq!(&out[0..6], &route_v4.dst_mac);
        assert_eq!(&out[6..12], &route_v4.src_mac);
        assert_eq!(&out[12..14], &0x0800u16.to_be_bytes());

        // IPv4 header (20 bytes at offset 14..34)
        assert_eq!(out[14], 0x45);
        assert_eq!(out[15], 0);
        assert_eq!(u16::from_be_bytes([out[16], out[17]]), expected_ip_tot_len);
        assert_eq!(u16::from_be_bytes([out[18], out[19]]), 0); // id=0
        assert_eq!(u16::from_be_bytes([out[20], out[21]]), 0x4000); // DF=1
        assert_eq!(out[22], 64); // TTL=64
        assert_eq!(out[23], 17); // IPPROTO_UDP
        assert_eq!(&out[26..30], &[203, 0, 113, 1]);
        assert_eq!(&out[30..34], &[203, 0, 113, 99]);
        assert_eq!(
            ipv4_header_checksum(&out[14..34]),
            0,
            "from-scratch IPv4 header checksum must verify to 0"
        );

        // UDP header (8 bytes at offset 34..42)
        assert_eq!(u16::from_be_bytes([out[34], out[35]]), 11010);
        assert_eq!(u16::from_be_bytes([out[36], out[37]]), 45678);
        assert_eq!(u16::from_be_bytes([out[38], out[39]]), expected_udp_len);
        assert_ne!(u16::from_be_bytes([out[40], out[41]]), 0);
        assert_eq!(
            verify_ipv4_udp_checksum(&out[14..out_len]),
            0,
            "from-scratch IPv4 UDP checksum must verify to 0"
        );

        // EasyTier/Vela headers + payload
        assert_eq!(
            u32::from_le_bytes(out[42..46].try_into().unwrap()),
            0xcafe_babe
        );
        assert_eq!(out[58], ET_PKT_FEC_SOURCE);
        assert_eq!(out[59], ET_FLAG_ENCRYPTED); // LATENCY_FIRST cleared, ENCRYPTED kept
        assert_eq!(out[60], 4);
        assert_eq!(&out[66..out_len], payload.as_slice());

        let stats = loaded.read_stats().unwrap();
        assert_eq!(stats.fwd_v4_pkts, 1);
        assert_eq!(stats.fwd_v4_bytes, out_len as u64);
        assert_eq!(stats.fwd_v6_pkts, 0);
        assert_eq!(stats.pass_family_mismatch, 0);
        assert_eq!(stats.tx_errors, 0);
    }

    fn run_safety_guards_suite(
        loaded: &LoadedBpfRelay,
        expected_pass_rc: u32,
        expected_fwd_rc: u32,
    ) {
        let ifidx = loopback_ifindex();
        let relay_peer = 4000u32;
        let peer_a = 4001u32;
        let peer_b_v6 = 4002u32;
        let peer_b_v4 = 4003u32;
        let listen_port = 11010u16;

        loaded
            .update_config(&make_relay_cfg(relay_peer, listen_port))
            .unwrap();
        loaded.update_tx_port(ifidx).unwrap();

        let v6_src: [u8; 16] = "fd00:99::1".parse::<std::net::Ipv6Addr>().unwrap().octets();
        let v6_dst: [u8; 16] = "fd00:99::2".parse::<std::net::Ipv6Addr>().unwrap().octets();
        bpf_map_update_elem(
            &loaded.route_map_fd,
            &peer_b_v6,
            &make_v6_route(
                0x1001,
                ifidx,
                11010,
                55555,
                [0x02, 0, 0, 0, 0, 1],
                [0x02, 0, 0, 0, 0, 2],
                v6_src,
                v6_dst,
            ),
        )
        .unwrap();
        bpf_map_update_elem(
            &loaded.route_map_fd,
            &peer_b_v4,
            &make_v4_route(
                0x1002,
                ifidx,
                11010,
                44444,
                [0x02, 0, 0, 0, 0, 3],
                [0x02, 0, 0, 0, 0, 4],
                [10, 99, 0, 1],
                [10, 99, 0, 2],
            ),
        )
        .unwrap();

        let mut out = vec![0u8; 2048];

        // 1. v4 -> v6 with udph->check == 0 must pass to userspace (pass_family_mismatch == 1)
        let small = sample_payload(32, 1);
        let zero_csum_pkt = build_vela_v4_packet(
            [1; 6],
            [2; 6],
            [10, 1, 0, 2],
            [10, 1, 0, 1],
            40000,
            listen_port,
            0xaaaa,
            peer_a,
            peer_b_v6,
            ET_PKT_FEC_SOURCE,
            0,
            1,
            small.len() as u32,
            &small,
            true,
        );
        let (rc, _) =
            bpf_prog_test_run_skb(&loaded.prog_fd, &zero_csum_pkt, &mut out, None).unwrap();
        assert_eq!(rc, expected_pass_rc);
        let st = loaded.read_stats().unwrap();
        assert_eq!(st.pass_family_mismatch, 1);
        assert_eq!(st.fwd_v6_pkts, 0);

        // 2. v4 -> v6 oversized (udp_len = 1461 > 1460 -> 40 + 1461 > 1500 MTU) must pass
        let oversize = sample_payload(1461 - 32, 2);
        let oversize_pkt = build_vela_v4_packet(
            [1; 6],
            [2; 6],
            [10, 1, 0, 2],
            [10, 1, 0, 1],
            40001,
            listen_port,
            0xaaab,
            peer_a,
            peer_b_v6,
            ET_PKT_FEC_SOURCE,
            0,
            1,
            oversize.len() as u32,
            &oversize,
            false,
        );
        let (rc, _) =
            bpf_prog_test_run_skb(&loaded.prog_fd, &oversize_pkt, &mut out, None).unwrap();
        assert_eq!(rc, expected_pass_rc);
        let st = loaded.read_stats().unwrap();
        assert_eq!(st.pass_family_mismatch, 2);
        assert_eq!(st.fwd_v6_pkts, 0);

        // 3. Exact MTU boundary (udp_len = 1460 -> 40 + 1460 = 1500) must forward cleanly
        let exact_mtu = sample_payload(1460 - 32, 3);
        let exact_mtu_pkt = build_vela_v4_packet(
            [1; 6],
            [2; 6],
            [10, 1, 0, 2],
            [10, 1, 0, 1],
            40002,
            listen_port,
            0xaaac,
            peer_a,
            peer_b_v6,
            ET_PKT_FEC_SOURCE,
            0,
            1,
            exact_mtu.len() as u32,
            &exact_mtu,
            false,
        );
        let (rc, out_len) =
            bpf_prog_test_run_skb(&loaded.prog_fd, &exact_mtu_pkt, &mut out, None).unwrap();
        assert_eq!(rc, expected_fwd_rc);
        assert_eq!(out_len, 14 + 40 + 1460);
        assert_eq!(verify_ipv6_udp_checksum(&out[14..out_len]), 0);
        let st = loaded.read_stats().unwrap();
        assert_eq!(st.fwd_v6_pkts, 1);

        // 3b. Dynamic narrow IPv6 RA MTU (e.g. 1464 B -> max_v6_udp_len = 1424):
        //     udp_len = 1425 must pass; udp_len = 1424 must forward cleanly.
        let mut narrow_cfg = make_relay_cfg(relay_peer, listen_port);
        narrow_cfg.max_v6_udp_len = 1424;
        loaded.update_config(&narrow_cfg).unwrap();

        let narrow_over = sample_payload(1425 - 32, 4);
        let narrow_over_pkt = build_vela_v4_packet(
            [1; 6],
            [2; 6],
            [10, 1, 0, 2],
            [10, 1, 0, 1],
            40005,
            listen_port,
            0xaaaf,
            peer_a,
            peer_b_v6,
            ET_PKT_FEC_SOURCE,
            0,
            1,
            narrow_over.len() as u32,
            &narrow_over,
            false,
        );
        let (rc, _) =
            bpf_prog_test_run_skb(&loaded.prog_fd, &narrow_over_pkt, &mut out, None).unwrap();
        assert_eq!(rc, expected_pass_rc);
        let st = loaded.read_stats().unwrap();
        assert_eq!(st.pass_family_mismatch, 3);
        assert_eq!(st.fwd_v6_pkts, 1);

        let narrow_exact = sample_payload(1424 - 32, 5);
        let narrow_exact_pkt = build_vela_v4_packet(
            [1; 6],
            [2; 6],
            [10, 1, 0, 2],
            [10, 1, 0, 1],
            40006,
            listen_port,
            0xaab0,
            peer_a,
            peer_b_v6,
            ET_PKT_FEC_SOURCE,
            0,
            1,
            narrow_exact.len() as u32,
            &narrow_exact,
            false,
        );
        let (rc, out_len) =
            bpf_prog_test_run_skb(&loaded.prog_fd, &narrow_exact_pkt, &mut out, None).unwrap();
        assert_eq!(rc, expected_fwd_rc);
        assert_eq!(out_len, 14 + 40 + 1424);
        assert_eq!(verify_ipv6_udp_checksum(&out[14..out_len]), 0);
        let st = loaded.read_stats().unwrap();
        assert_eq!(st.fwd_v6_pkts, 2);

        // 3c. Uninitialized/disabled max_v6_udp_len = 0 must safely pass v4 -> v6 to userspace.
        let mut zero_mtu_cfg = make_relay_cfg(relay_peer, listen_port);
        zero_mtu_cfg.max_v6_udp_len = 0;
        loaded.update_config(&zero_mtu_cfg).unwrap();

        let small_v4_to_v6 = build_vela_v4_packet(
            [1; 6],
            [2; 6],
            [10, 1, 0, 2],
            [10, 1, 0, 1],
            40007,
            listen_port,
            0xaab1,
            peer_a,
            peer_b_v6,
            ET_PKT_FEC_SOURCE,
            0,
            1,
            small.len() as u32,
            &small,
            false,
        );
        let (rc, _) =
            bpf_prog_test_run_skb(&loaded.prog_fd, &small_v4_to_v6, &mut out, None).unwrap();
        assert_eq!(rc, expected_pass_rc);
        let st = loaded.read_stats().unwrap();
        assert_eq!(st.pass_family_mismatch, 4);
        assert_eq!(st.fwd_v6_pkts, 2);

        loaded
            .update_config(&make_relay_cfg(relay_peer, listen_port))
            .unwrap();

        // 4. Legacy hop-by-hop 0xC0 FEC frames (0x40 / 0x80) must pass with pass_fec++
        let legacy_fec_v4 = build_vela_v4_packet(
            [1; 6],
            [2; 6],
            [10, 1, 0, 2],
            [10, 1, 0, 1],
            40003,
            listen_port,
            0xaaad,
            peer_a,
            peer_b_v4,
            0x41, // legacy FEC_SOURCE_KIND | Data
            0,
            1,
            small.len() as u32,
            &small,
            false,
        );
        let (rc, _) =
            bpf_prog_test_run_skb(&loaded.prog_fd, &legacy_fec_v4, &mut out, None).unwrap();
        assert_eq!(rc, expected_pass_rc);
        let st = loaded.read_stats().unwrap();
        assert_eq!(st.pass_fec, 1);
        assert_eq!(st.fwd_v4_pkts, 0);

        let legacy_fec_v6 = build_vela_v6_packet(
            [1; 6],
            [2; 6],
            v6_dst,
            v6_src,
            40004,
            listen_port,
            0xaaae,
            peer_a,
            peer_b_v6,
            0x81, // legacy FEC_REPAIR_KIND | Data
            0,
            1,
            small.len() as u32,
            &small,
        );
        let (rc, _) =
            bpf_prog_test_run_skb(&loaded.prog_fd, &legacy_fec_v6, &mut out, None).unwrap();
        assert_eq!(rc, expected_pass_rc);
        let st = loaded.read_stats().unwrap();
        assert_eq!(st.pass_fec, 2);
        assert_eq!(st.fwd_v6_pkts, 2);
    }

    #[test]
    fn xdp_prog_test_run_same_family_fec_and_vnet_passthrough() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let loaded = LoadedBpfRelay::load_xdp().expect("load vela_xdp_relay into kernel");
        run_same_family_and_fec_suite(&loaded, XDP_TX);
    }

    #[test]
    fn tc_prog_test_run_same_family_fec_and_vnet_passthrough() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let loaded = LoadedBpfRelay::load_tc().expect("load vela_tc_relay into kernel");
        run_same_family_and_fec_suite(&loaded, TC_ACT_REDIRECT);
    }

    #[test]
    fn xdp_prog_test_run_cross_family_v4_to_v6() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let loaded = LoadedBpfRelay::load_xdp().expect("load vela_xdp_relay into kernel");
        run_cross_family_v4_to_v6_suite(&loaded, XDP_TX);
    }

    #[test]
    fn tc_prog_test_run_cross_family_v4_to_v6() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let loaded = LoadedBpfRelay::load_tc().expect("load vela_tc_relay into kernel");
        run_cross_family_v4_to_v6_suite(&loaded, TC_ACT_REDIRECT);
    }

    #[test]
    fn xdp_prog_test_run_cross_family_v6_to_v4() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let loaded = LoadedBpfRelay::load_xdp().expect("load vela_xdp_relay into kernel");
        run_cross_family_v6_to_v4_suite(&loaded, XDP_TX);
    }

    #[test]
    fn tc_prog_test_run_cross_family_v6_to_v4() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let loaded = LoadedBpfRelay::load_tc().expect("load vela_tc_relay into kernel");
        run_cross_family_v6_to_v4_suite(&loaded, TC_ACT_REDIRECT);
    }

    #[test]
    fn xdp_prog_test_run_safety_guards() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let loaded = LoadedBpfRelay::load_xdp().expect("load vela_xdp_relay into kernel");
        run_safety_guards_suite(&loaded, XDP_PASS, XDP_TX);
    }

    #[test]
    fn tc_prog_test_run_safety_guards() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let loaded = LoadedBpfRelay::load_tc().expect("load vela_tc_relay into kernel");
        run_safety_guards_suite(&loaded, TC_ACT_OK, TC_ACT_REDIRECT);
    }
}
