# eBPF Observability Daemon (obsd)

An eBPF-based Linux observability tool that:

- Traces sys_enter and sys_exit
- Measures syscall latency
- Tracks scheduler context switches
- Detects process stalls
- Uses ring buffer for high-performance event delivery
- Built using libbpf

## Architecture

User space (libbpf)  
↓  
eBPF programs (tracepoints)  
↓  
Ring buffer  
↓  
Event sorting + latency analysis  

## Build

clang -target bpf ...
gcc user/obsd.c -lbpf ...
