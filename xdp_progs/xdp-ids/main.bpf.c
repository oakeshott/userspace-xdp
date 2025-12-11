// examples/c/xdp_pass.bpf.c
// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>
#include "common.h"
#include "helper.h"
#include "dt.bpf.h"

#undef bpf_printk
#define bpf_printk(fmt, ...)                            \
({                                                      \
        char ____fmt[] = fmt;                           \
        bpf_trace_printk(____fmt, sizeof(____fmt),      \
                         ##__VA_ARGS__);                \
})

#define ETH_P_IP 0x0800
#define MAX_DEVMAP_ENTRIES 256

char LICENSE[] SEC("license") = "Dual BSD/GPL";


struct {
  __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
  __uint(max_entries, 1024);
  __type(key, u32);
  __type(value, u32);
} progs SEC(".maps");


/* struct { */
/*     __uint(type, BPF_MAP_TYPE_DEVMAP); */
/*     __uint(max_entries, MAX_DEVMAP_ENTRIES); */
/*     __type(key, __u32); */
/*     __type(value, __u32); */
/* } tx_port_map SEC(".maps"); */

/* static __always_inline int do_l2fwd_devmap(struct xdp_md *ctx) */
/* { */
/*     void *data_end = (void *)(long)ctx->data_end; */
/*     void *data     = (void *)(long)ctx->data; */
/*  */
/*     struct ethhdr *eth = data; */
/*     if ((void *)(eth + 1) > data_end) */
/*         return XDP_PASS; */
/*  */
/*     // ingress ifindex（受信インタフェース） */
/*     __u32 in_ifindex = ctx->ingress_ifindex; */
/*  */
/*     // DEVMAP にエントリが登録されているか確認（なければ PASS） */
/*     __u32 *out_ifindex = bpf_map_lookup_elem(&tx_port_map, &in_ifindex); */
/*     if (!out_ifindex) */
/*         return XDP_PASS; */
/*  */
/*     // DPDK l2fwd ライクに src/dst MAC を入れ替え */
/*     __u16 *dst = (__u16 *)eth->h_dest; */
/*     __u16 *src = (__u16 *)eth->h_source; */
/*     __u16 tmp; */
/*  */
/* #pragma clang loop unroll(full) */
/*     for (int i = 0; i < 3; i++) { */
/*         tmp     = src[i]; */
/*         src[i]  = dst[i]; */
/*         dst[i]  = tmp; */
/*     } */
/*  */
/*     #<{(| */
/*      * bpf_redirect_map(): */
/*      *   - map: BPF_MAP_TYPE_DEVMAP */
/*      *   - key: tx_port_map の key（ここでは in_ifindex をそのまま key に使う） */
/*      *   map[key] に格納されている ifindex に向けて XDP_REDIRECT する。 */
/*      |)}># */
/*     return bpf_redirect_map(&tx_port_map, in_ifindex, 0); */
/* } */

static inline int flow_extraction(struct xdp_md *ctx, struct flow_t *f)
{
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;

  struct ethhdr *eth = data;

  if (eth + 1 > (struct ethhdr *)data_end)
    return -1;

  if (eth->h_proto != bpf_htons(ETH_P_IP))
    return -1;

  struct iphdr *ip = data + sizeof(struct ethhdr);
  if (ip + 1 > (struct iphdr *)data_end)
    return -1;

  if (ip->protocol == IPPROTO_TCP) {
    struct tcphdr *tcp = data + sizeof(struct ethhdr) + sizeof(struct iphdr);
    if (tcp + 1 > (struct tcphdr *)data_end)
      return -1;
    f->saddr = ip->saddr;
    f->daddr = ip->daddr;
    f->sport = tcp->source;
    f->dport = tcp->dest;
    f->protocol = 1;
  } else if (ip->protocol == IPPROTO_UDP) {
    struct udphdr *udp = data + sizeof(struct ethhdr) + sizeof(struct iphdr);
    if (udp + 1 > (struct udphdr *)data_end)
      return -1;
    f->saddr = ip->saddr;
    f->daddr = ip->daddr;
    f->sport = udp->source;
    f->dport = udp->dest;
    f->protocol = 0;
  } else {
    return -1;
  }
  return 0;
}

SEC("xdp")
int xdp_pass(struct xdp_md *ctx)
{
  bpf_printk("Packet arrival");
  struct flow_t f = {};
  if (flow_extraction(ctx, &f) < 0)
    return XDP_PASS;
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;

  struct ethhdr *eth = data;

  if (eth + 1 > (struct ethhdr *)data_end)
    return XDP_PASS;

  if (eth->h_proto != bpf_htons(ETH_P_IP))
    return XDP_PASS;

  struct iphdr *iph = data + sizeof(struct ethhdr);
  if (iph + 1 > (struct iphdr *)data_end)
    return XDP_PASS;

  __u64 pkt_len = bpf_ntohs(iph->tot_len) - iph->ihl * 4;
  __u32 hdr_len  = iph->ihl * 4;

  if (iph->protocol == IPPROTO_TCP) {
    struct tcphdr *tcph = data + sizeof(struct ethhdr) + sizeof(struct iphdr);
    if (tcph + 1 > (struct tcphdr *)data_end)
      return XDP_PASS;
    update_tcp_flow_statistics(&f, tcph, hdr_len, pkt_len);
  }
  else if (iph->protocol == IPPROTO_UDP){
    struct udphdr *udph = data + sizeof(struct ethhdr) + sizeof(struct iphdr);
    if (udph + 1 > (struct udphdr *)data_end)
      return XDP_PASS;
    update_udp_flow_statistics(&f, udph, pkt_len, hdr_len);
  }
  else {
    return XDP_PASS;
  }

  struct flow_stats_t *flow_stats = (struct flow_stats_t *)bpf_map_lookup_elem(&flow_map, &f);
  if (!flow_stats)
    return XDP_PASS;

  int64_t x[20] = {
    flow_stats->sport,
    flow_stats->dport,
    flow_stats->protocol,
    flow_stats->num_pkts,
    flow_stats->iat_tot,
    flow_stats->iat_min,
    flow_stats->iat_max,
    flow_stats->iat_mean,
    flow_stats->iat_var,
    flow_stats->pkt_len_tot,
    flow_stats->pkt_len_min,
    flow_stats->pkt_len_max,
    flow_stats->pkt_len_mean,
    flow_stats->pkt_len_var,
    flow_stats->hdr_len,
    flow_stats->init_win_bytes_fwd,
    flow_stats->ack_cnt,
    flow_stats->syn_cnt,
    flow_stats->rst_cnt,
    flow_stats->fin_cnt
  };

  int ret = dt_classifier(x);
  bpf_printk("%d", ret);

  /* set_inputs(x, flow_stats->hidden2, 20); */
  int zero = 0;
  struct xdp_cpu_stats *stats = bpf_map_lookup_elem(&xdp_stats, &zero);
  if (!stats)
    return XDP_PASS;
  stats->rx_npkts++;
  return XDP_PASS;
}

char _license[] SEC("license") = "Dual BSD/GPL";
