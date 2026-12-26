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

pub(crate) const ET_MAX_LISTEN_PORTS: usize = 8;
pub(crate) const ET_MAX_ROUTES: u32 = 16384;
pub(crate) const ET_MAX_DEVMAP_ENTRIES: u32 = 4096;

/* Linux UAPI bpf(2) command numbers */
const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
const BPF_PROG_LOAD: libc::c_long = 5;

/* Linux UAPI bpf_map_type */
const BPF_MAP_TYPE_HASH: u32 = 1;
pub(in crate::instance::runtime_host) const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub(in crate::instance::runtime_host) const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
pub(in crate::instance::runtime_host) const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
pub(in crate::instance::runtime_host) const BPF_MAP_TYPE_LPM_TRIE: u32 = 11;
const BPF_MAP_TYPE_DEVMAP: u32 = 14;
pub(in crate::instance::runtime_host) const BPF_F_NO_PREALLOC: u32 = 1;

/* Linux UAPI bpf_prog_type */
pub(in crate::instance::runtime_host) const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
pub(crate) const BPF_PROG_TYPE_XDP: u32 = 6;

pub(in crate::instance::runtime_host) const BPF_PSEUDO_MAP_FD: u8 = 1;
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
    pub _pad: [u8; 2],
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

const _: () = assert!(size_of::<BpfRelayConfig>() == 40);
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
    if insns.is_empty() || insns.len() % 8 != 0 {
        bail!("invalid eBPF instruction buffer length: {}", insns.len());
    }
    let insn_cnt = (insns.len() / 8) as u32;

    let mut attr = BpfAttrBuf::zeroed();
    attr.put_u32(0, prog_type);
    attr.put_u32(4, insn_cnt);
    attr.put_u64(8, insns.as_ptr() as usize as u64);
    attr.put_u64(16, license.as_ptr() as usize as u64);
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
}

#[derive(Debug)]
pub(crate) struct ParsedBpfProgram {
    pub insns: Vec<u8>,
    pub relocs: Vec<ElfMapReloc>,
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

    let mut func_range: Option<(usize, usize)> = None;
    let mut sym_names: Vec<String> = Vec::with_capacity(sym_count);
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
        sym_names.push(name);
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
            let symbol = sym_names
                .get(r_sym)
                .cloned()
                .context("relocation symbol index out of range")?;
            relocs.push(ElfMapReloc {
                insn_byte_offset: r_offset - fn_start,
                symbol,
            });
        }
    }

    Ok(ParsedBpfProgram { insns, relocs })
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
}
