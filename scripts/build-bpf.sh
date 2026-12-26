#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BPF_DIR="${ROOT_DIR}/vela/bpf"

# Build architecture-independent little-endian eBPF objects (no DWARF/BTF bloat).
# Pure-Rust loader in vela/src/instance/runtime_host/bpf_relay/loader.rs parses
# ELF64 program sections + R_BPF_64_64 map relocations directly via SYS_bpf.
CLANG="${CLANG:-clang}"
INC_MULTIARCH="${INC_MULTIARCH:-/usr/include/x86_64-linux-gnu}"
EXTRA_INC=()
if [ -d "${INC_MULTIARCH}" ]; then
    EXTRA_INC=(-I"${INC_MULTIARCH}")
fi

"${CLANG}" -O2 -target bpfel -mcpu=v2 "${EXTRA_INC[@]}" \
    -c "${BPF_DIR}/vela_xdp_relay.bpf.c" \
    -o "${BPF_DIR}/vela_xdp_relay.bpfel.o"

"${CLANG}" -O2 -target bpfel -mcpu=v2 "${EXTRA_INC[@]}" \
    -c "${BPF_DIR}/vela_tc_relay.bpf.c" \
    -o "${BPF_DIR}/vela_tc_relay.bpfel.o"

"${CLANG}" -O2 -target bpfel -mcpu=v2 "${EXTRA_INC[@]}" \
    -c "${BPF_DIR}/vela_tc_nat.bpf.c" \
    -o "${BPF_DIR}/vela_tc_nat.bpfel.o"

ls -lh "${BPF_DIR}"/*.bpfel.o
