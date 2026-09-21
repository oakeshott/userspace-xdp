// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "xdpsock.h"

struct {
    __uint(type, BPF_MAP_TYPE_XSKMAP);
    __uint(max_entries, MAX_SOCKS);
    __uint(key_size, sizeof(int));
    __uint(value_size, sizeof(int));
} xsks_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xdp_cpu_stats);
} xdp_stats SEC(".maps");

SEC("xdp")
int xdp_sock_prog(struct xdp_md *ctx)
{
    int qid = (int)ctx->rx_queue_index;
    /*
     * Only redirect if userspace has installed an XSK for this queue.
     * Otherwise, let the kernel networking stack handle the packet.
     *
     * This avoids dropping traffic when RSS delivers packets to RX queues
     * that the userspace app didn't create sockets for.
     */
    if (bpf_map_lookup_elem(&xsks_map, &qid))
        return bpf_redirect_map(&xsks_map, qid, 0);
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";

