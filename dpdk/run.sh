#!/usr/bin/env sh

######################################################################
# @author      : t-hara (t-hara@$HOSTNAME)
# @file        : run
# @created     : Friday Dec 19, 2025 00:49:10 JST
#
# @description : 
######################################################################

sudo LD_PRELOAD=build/bpftime/runtime/syscall-server/libbpftime-syscall-server.so SPDLOG_LEVEL=debug xdp_progs/xdp-mlp-ids/main eno8303 base.btf 
sudo LD_LIBRARY_PATH=$LD_LIBRARY_PATH:/home/t-hara/work/ubpf-journal/userspace-xdp/afxdp/lib/libbpf/src ./build/l2fwd-static -l 0-4 -n 4 -a 0000:8a:00.1 -- -p 0x1 -T 1 -q 4

