// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "xdpsock.h"


/* XSK redirect map: key = rx_queue_index */
struct {
  __uint(type, BPF_MAP_TYPE_XSKMAP);
  __uint(max_entries, MAX_SOCKS);
  __type(key, int);
  __type(value, int);
} xsks_map SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, int);
  __type(value, struct xdp_cpu_stats);
  __uint(max_entries, 1);
} xdp_stats SEC(".maps");

/* IMPORTANT: section must be "xdp" or "xdp/<name>" so libbpf infers XDP type */
SEC("xdp")
int xdp_pass(struct xdp_md *ctx)
{
  int qid = (int)ctx->rx_queue_index;
  return bpf_redirect_map(&xsks_map, qid, XDP_DROP);
}

char _license[] SEC("license") = "GPL";

