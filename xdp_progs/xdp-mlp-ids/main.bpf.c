// examples/c/xdp_pass.bpf.c
// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>
#include "common.h"
/* #include "helper.h" */
#include "mlp.bpf.h"

/* #undef bpf_printk */
/* #define bpf_printk(fmt, ...)                            \ */
/* ({                                                      \ */
/*         char ____fmt[] = fmt;                           \ */
/*         bpf_trace_printk(____fmt, sizeof(____fmt),      \ */
/*                          ##__VA_ARGS__);                \ */
/* }) */

#define ETH_P_IP 0x0800
#define MAX_DEVMAP_ENTRIES 256
#define MAX_PACKET_REACORD 40000

char LICENSE[] SEC("license") = "GPL";


/* struct { */
/*   __uint(type, BPF_MAP_TYPE_PROG_ARRAY); */
/*   __uint(max_entries, 32); */
/*   __type(key, u32); */
/*   __type(value, int); */
/* 	#<{(| __uint(pinning, LIBBPF_PIN_BY_NAME); // <- pin |)}># */
/* } prog_array SEC(".maps"); */

struct flow_t {
  __be32 saddr;
  __be32 daddr;
  __u8 protocol;
  __be16 sport;
  __be16 dport;
};


struct flow_stats_t {
  __u16 sport;
  __u16 dport;
  __u8 protocol;
  __u64 num_pkts;

  __u64 iat_tot;
  __u64 iat_cnt;
  __u64 iat_min;
  __u64 iat_max;
  __u64 iat_mean;
  __u64 iat_M2;
  __u64 iat_var;


  __u64 pkt_len_tot;
  __u64 pkt_len_cnt;
  __u64 pkt_len_min;
  __u64 pkt_len_max;
  __u64 pkt_len_mean;
  __u64 pkt_len_M2;
  __u64 pkt_len_var;

  __u32 hdr_len;

  __u32 init_win_bytes_fwd;
  __u8  init_win_seen;

  __u64 ack_cnt;
  __u64 syn_cnt;
  __u64 rst_cnt;
  __u64 fin_cnt;

  __u64 last_pkt_time;

  s32 mlp_idx;
  s32 hidden1[32];
  s32 hidden2[32];
};


struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  /* __uint(type, BPF_MAP_TYPE_LRU_HASH); */
  __uint(max_entries, MAX_PACKET_REACORD);
  __type(key, struct flow_t);
  __type(value, struct flow_stats_t);
} flow_map SEC(".maps");

/* struct */
/* { */
/* 	__uint(type, BPF_MAP_TYPE_RINGBUF); */
/* 	__uint(max_entries, 256 * 1024); */
/* } ringbuf SEC(".maps"); */


/* struct { */
/*     __uint(type, BPF_MAP_TYPE_DEVMAP); */
/*     __uint(max_entries, MAX_DEVMAP_ENTRIES); */
/*     __type(key, __u32); */
/*     __type(value, __u32); */
/* } tx_port_map SEC(".maps"); */

static __always_inline int do_l2fwd_devmap(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    /* // ingress ifindex（受信インタフェース） */
    /* __u32 in_ifindex = ctx->ingress_ifindex; */
    /*  */
    /* // DEVMAP にエントリが登録されているか確認（なければ PASS） */
    /* __u32 *out_ifindex = bpf_map_lookup_elem(&tx_port_map, &in_ifindex); */
    /* if (!out_ifindex) */
    /*     return XDP_PASS; */

    // DPDK l2fwd ライクに src/dst MAC を入れ替え
    __u16 *dst = (__u16 *)eth->h_dest;
    __u16 *src = (__u16 *)eth->h_source;
    __u16 tmp;

#pragma clang loop unroll(full)
    for (int i = 0; i < 3; i++) {
        tmp     = src[i];
        src[i]  = dst[i];
        dst[i]  = tmp;
    }
    return XDP_TX;

    /*
     * bpf_redirect_map():
     *   - map: BPF_MAP_TYPE_DEVMAP
     *   - key: tx_port_map の key（ここでは in_ifindex をそのまま key に使う）
     *   map[key] に格納されている ifindex に向けて XDP_REDIRECT する。
     */
    /* return bpf_redirect_map(&tx_port_map, in_ifindex, 0); */
}

static inline void init_flow_statistics(struct flow_stats_t *stats)
{
    stats->num_pkts = 0;

    stats->pkt_len_min  = 0x3fffffffffffffffULL;
    stats->pkt_len_max  = 0;
    stats->pkt_len_mean = 0;
    stats->pkt_len_M2   = 0;
    stats->pkt_len_tot  = 0;

    stats->iat_min  = 0x3fffffffffffffffULL;
    stats->iat_max  = 0;
    stats->iat_mean = 0;
    stats->iat_M2   = 0;
    stats->iat_tot  = 0;

    stats->ack_cnt = 0;
    stats->syn_cnt = 0;
    stats->rst_cnt = 0;
    stats->fin_cnt = 0;

    stats->hdr_len = 0;
    stats->init_win_bytes_fwd = 0;
    stats->init_win_seen = 0;

    stats->sport = 0;
    stats->dport = 0;

    stats->last_pkt_time = 0;
}

static __always_inline __s64 sdiv64(__s64 a, __u64 b)
{
    if (a >= 0)
        return (__s64)(((__u64)a) / b);
    else
        return -(__s64)(((__u64)(-a)) / b);
}

static inline void update_tcp_flow_statistics(struct flow_t *f, struct tcphdr *tcph, __u32 hdr_len, __u64 pkt_len)
{
  __u64 pkt_time = bpf_ktime_get_ns();

  struct flow_stats_t *stats_ptr = (struct flow_stats_t *)bpf_map_lookup_elem(&flow_map, f);

  if (!stats_ptr)
  {
    struct flow_stats_t stats = {};
    init_flow_statistics(&stats);
    stats.last_pkt_time = pkt_time;
    stats.sport = bpf_ntohs(tcph->source);
    stats.dport = bpf_ntohs(tcph->dest);
    stats.protocol = 1;
    bpf_map_update_elem(&flow_map, f, &stats, BPF_NOEXIST);
    stats_ptr = (struct flow_stats_t *)bpf_map_lookup_elem(&flow_map, f);
    if (!stats_ptr)
      return;
  }

  stats_ptr->num_pkts += 1;
  stats_ptr->hdr_len += sizeof(*tcph);
  // Welford
  stats_ptr->pkt_len_tot += pkt_len;
  if (pkt_len < stats_ptr->pkt_len_min)
    stats_ptr->pkt_len_min = pkt_len;
  if (pkt_len > stats_ptr->pkt_len_max)
    stats_ptr->pkt_len_max = pkt_len;
  if (stats_ptr->num_pkts <= 1) {
    stats_ptr->pkt_len_mean = pkt_len;
    stats_ptr->pkt_len_M2 = 0;
  } else {
    __s64 delta = (__s64)pkt_len - (__s64)stats_ptr->pkt_len_mean;
    __s64 delta_n = sdiv64(delta, stats_ptr->num_pkts);
    __u64 mean_new = stats_ptr->pkt_len_mean + delta_n;
    __s64 delta2 = (__s64)pkt_len - (__s64)mean_new;
    __s64 m2_add = delta * delta2;
    stats_ptr->pkt_len_M2 += m2_add;
    stats_ptr->pkt_len_mean = stats_ptr->pkt_len_tot / stats_ptr->num_pkts;
    // stats_ptr->pkt_len_mean = mean_new;
    /* bpf_printk("%ld, %ld, %ld", delta, stats_ptr->pkt_len_M2, stats_ptr->num_pkts); */
    stats_ptr->pkt_len_var = stats_ptr->pkt_len_M2 / stats_ptr->num_pkts;
  }


  if (stats_ptr->last_pkt_time > 0) {
    stats_ptr->iat_cnt++;
    __u64 iat = pkt_time - stats_ptr->last_pkt_time / 1000 / 1000;
    stats_ptr->iat_tot += iat;
    if (iat < stats_ptr->iat_min)
      stats_ptr->iat_min = iat;
    if (iat > stats_ptr->iat_max)
      stats_ptr->iat_max = iat;
    // Welford
    if (stats_ptr->iat_cnt <= 1) {
      stats_ptr->iat_mean = iat;
      stats_ptr->iat_M2 = 0;
    } else {
      __s64 delta = (__s64)iat - (__s64)stats_ptr->iat_mean;
      __s64 delta_n = sdiv64(delta, stats_ptr->iat_cnt);
      __u64 mean_new = stats_ptr->iat_mean + delta_n;
      __s64 delta2 = (__s64)iat - (__s64)mean_new;
      __s64 m2_add = delta * delta2;
      stats_ptr->iat_M2 += m2_add;
      stats_ptr->iat_mean = stats_ptr->iat_tot / stats_ptr->num_pkts;
      // stats_ptr->iat_mean = mean_new;
      stats_ptr->iat_var = stats_ptr->iat_M2 / stats_ptr->iat_cnt;
    }
    stats_ptr->iat_mean = stats_ptr->iat_tot / stats_ptr->num_pkts;
  }
  stats_ptr->last_pkt_time = pkt_time;

  hdr_len += tcph->doff * 4;

  __u8 flags = ((__u8 *)tcph)[13];
  if (!stats_ptr->init_win_seen) {
    stats_ptr->init_win_bytes_fwd = bpf_ntohs(tcph->window);
    stats_ptr->init_win_seen      = 1;
  }
  if (flags & 0x10) stats_ptr->ack_cnt++; // ACK
  if (flags & 0x02) stats_ptr->syn_cnt++; // SYN
  if (flags & 0x04) stats_ptr->rst_cnt++; // RST
  if (flags & 0x01) stats_ptr->fin_cnt++; // FIN
}

static inline void update_udp_flow_statistics(struct flow_t *f, struct udphdr *udph, __u32 hdr_len, __u64 pkt_len)
{
  __u64 pkt_time = bpf_ktime_get_ns();

  struct flow_stats_t *stats_ptr = (struct flow_stats_t *)bpf_map_lookup_elem(&flow_map, f);

  if (!stats_ptr)
  {
    struct flow_stats_t stats = {};
    init_flow_statistics(&stats);
    stats.last_pkt_time = pkt_time;
    stats.sport = bpf_ntohs(udph->source);
    stats.dport = bpf_ntohs(udph->dest);
    stats.protocol = 1;
    bpf_map_update_elem(&flow_map, f, &stats, BPF_NOEXIST);
    stats_ptr = (struct flow_stats_t *)bpf_map_lookup_elem(&flow_map, f);
    if (!stats_ptr)
      return;
  }

  stats_ptr->num_pkts += 1;
  stats_ptr->hdr_len += sizeof(*udph);

  // Welford
  stats_ptr->pkt_len_tot += pkt_len;
  if (pkt_len < stats_ptr->pkt_len_min)
    stats_ptr->pkt_len_min = pkt_len;
  if (pkt_len > stats_ptr->pkt_len_max)
    stats_ptr->pkt_len_max = pkt_len;
  if (stats_ptr->num_pkts <= 1) {
    stats_ptr->pkt_len_mean = pkt_len;
    stats_ptr->pkt_len_M2 = 0;
  } else {
    __s64 delta = (__s64)pkt_len - (__s64)stats_ptr->pkt_len_mean;
    __s64 delta_n = sdiv64(delta, stats_ptr->num_pkts);
    __u64 mean_new = stats_ptr->pkt_len_mean + delta_n;
    __s64 delta2 = (__s64)pkt_len - (__s64)mean_new;
    __s64 m2_add = delta * delta2;
    stats_ptr->pkt_len_M2 += m2_add;
    stats_ptr->pkt_len_mean = stats_ptr->pkt_len_tot / stats_ptr->num_pkts;
    // stats_ptr->pkt_len_mean = mean_new;
    stats_ptr->pkt_len_var = stats_ptr->pkt_len_M2 / stats_ptr->num_pkts;
  }


  if (stats_ptr->last_pkt_time > 0) {
    stats_ptr->iat_cnt++;
    __u64 iat = (pkt_time - stats_ptr->last_pkt_time) / 1000 / 1000; // us
    stats_ptr->iat_tot += iat;
    if (iat < stats_ptr->iat_min)
      stats_ptr->iat_min = iat;
    if (iat > stats_ptr->iat_max)
      stats_ptr->iat_max = iat;
    // Welford
    if (stats_ptr->iat_cnt <= 1) {
      stats_ptr->iat_mean = iat;
      stats_ptr->iat_M2 = 0;
    } else {
      __s64 delta = (__s64)iat - (__s64)stats_ptr->iat_mean;
      __s64 delta_n = sdiv64(delta, stats_ptr->iat_cnt);
      __u64 mean_new = stats_ptr->iat_mean + delta_n;
      __s64 delta2 = (__s64)iat - (__s64)mean_new;
      __s64 m2_add = delta * delta2;
      stats_ptr->iat_M2 += m2_add;
      stats_ptr->iat_mean = stats_ptr->iat_tot / stats_ptr->num_pkts;
      // stats_ptr->iat_mean = mean_new;
      stats_ptr->iat_var = stats_ptr->iat_M2 / stats_ptr->iat_cnt;
    }
  }
  stats_ptr->last_pkt_time = pkt_time;
}


static inline int flow_extraction(struct xdp_md *ctx, struct flow_t *f)
{
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;

  struct ethhdr *eth = data;

  __u64 nh_off = sizeof(*eth);

  if (data + nh_off > data_end)
    return -1;

  if (eth->h_proto != bpf_htons(ETH_P_IP))
    return -1;

  struct iphdr *ip = data + sizeof(struct ethhdr);
  if ((void*)&ip[1] > data_end)
    return -1;

  if (ip->protocol == IPPROTO_TCP) {
    struct tcphdr *tcp = data + sizeof(struct ethhdr) + sizeof(struct iphdr);
    if ((void*)(tcp + 1) > data_end)
      return -1;
    f->saddr = ip->saddr;
    f->daddr = ip->daddr;
    f->sport = tcp->source;
    f->dport = tcp->dest;
    f->protocol = 1;
  } else if (ip->protocol == IPPROTO_UDP) {
    struct udphdr *udp = data + sizeof(struct ethhdr) + sizeof(struct iphdr);
    if ((void*)(udp + 1) > data_end)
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
int xdp_pass(struct xdp_md *ctx) {
  struct flow_t f = {};
  if (flow_extraction(ctx, &f) < 0)
    return XDP_PASS;

  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;

  struct ethhdr *eth = data;
  __u64 nh_off = sizeof(*eth);

  if (data + nh_off > data_end)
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
    /* update_tcp_flow_statistics(&f, tcph, hdr_len, pkt_len); */
    __u64 pkt_time = bpf_ktime_get_ns();

    struct flow_stats_t *stats_ptr = (struct flow_stats_t *)bpf_map_lookup_elem(&flow_map, &f);

    if (!stats_ptr)
    {
      struct flow_stats_t stats = {};
      init_flow_statistics(&stats);
      stats.last_pkt_time = pkt_time;
      stats.sport = bpf_ntohs(tcph->source);
      stats.dport = bpf_ntohs(tcph->dest);
      stats.protocol = 1;
      bpf_map_update_elem(&flow_map, &f, &stats, BPF_NOEXIST);
      stats_ptr = (struct flow_stats_t *)bpf_map_lookup_elem(&flow_map, &f);
      if (!stats_ptr)
        return XDP_PASS;
    }

    stats_ptr->num_pkts += 1;
    stats_ptr->hdr_len += sizeof(*tcph);
    // Welford
    stats_ptr->pkt_len_tot += pkt_len;
    if (pkt_len < stats_ptr->pkt_len_min)
      stats_ptr->pkt_len_min = pkt_len;
    if (pkt_len > stats_ptr->pkt_len_max)
      stats_ptr->pkt_len_max = pkt_len;
    if (stats_ptr->num_pkts <= 1) {
      stats_ptr->pkt_len_mean = pkt_len;
      stats_ptr->pkt_len_M2 = 0;
    } else {
      __s64 delta = (__s64)pkt_len - (__s64)stats_ptr->pkt_len_mean;
      __s64 delta_n = sdiv64(delta, stats_ptr->num_pkts);
      __u64 mean_new = stats_ptr->pkt_len_mean + delta_n;
      __s64 delta2 = (__s64)pkt_len - (__s64)mean_new;
      __s64 m2_add = delta * delta2;
      stats_ptr->pkt_len_M2 += m2_add;
      stats_ptr->pkt_len_mean = stats_ptr->pkt_len_tot / stats_ptr->num_pkts;
      // stats_ptr->pkt_len_mean = mean_new;
      /* bpf_printk("%ld, %ld, %ld", delta, stats_ptr->pkt_len_M2, stats_ptr->num_pkts); */
      stats_ptr->pkt_len_var = stats_ptr->pkt_len_M2 / stats_ptr->num_pkts;
    }

    if (stats_ptr->last_pkt_time > 0) {
      stats_ptr->iat_cnt++;
      __u64 iat = pkt_time - stats_ptr->last_pkt_time / 1000;
      stats_ptr->iat_tot += iat;
      if (iat < stats_ptr->iat_min)
        stats_ptr->iat_min = iat;
      if (iat > stats_ptr->iat_max)
        stats_ptr->iat_max = iat;
      // Welford
      if (stats_ptr->iat_cnt <= 1) {
        stats_ptr->iat_mean = iat;
        stats_ptr->iat_M2 = 0;
      } else {
        __s64 delta = (__s64)iat - (__s64)stats_ptr->iat_mean;
        __s64 delta_n = sdiv64(delta, stats_ptr->iat_cnt);
        __u64 mean_new = stats_ptr->iat_mean + delta_n;
        __s64 delta2 = (__s64)iat - (__s64)mean_new;
        __s64 m2_add = delta * delta2;
        stats_ptr->iat_M2 += m2_add;
        stats_ptr->iat_mean = stats_ptr->iat_tot / stats_ptr->num_pkts;
        // stats_ptr->iat_mean = mean_new;
        stats_ptr->iat_var = stats_ptr->iat_M2 / stats_ptr->iat_cnt;
      }
      stats_ptr->iat_mean = stats_ptr->iat_tot / stats_ptr->num_pkts;
    }
    stats_ptr->last_pkt_time = pkt_time;

    hdr_len += tcph->doff * 4;

    __u8 flags = ((__u8 *)tcph)[13];
    if (!stats_ptr->init_win_seen) {
      stats_ptr->init_win_bytes_fwd = bpf_ntohs(tcph->window);
      stats_ptr->init_win_seen      = 1;
    }
    if (flags & 0x10) stats_ptr->ack_cnt++; // ACK
    if (flags & 0x02) stats_ptr->syn_cnt++; // SYN
    if (flags & 0x04) stats_ptr->rst_cnt++; // RST
    if (flags & 0x01) stats_ptr->fin_cnt++; // FIN
  }
  else if (iph->protocol == IPPROTO_UDP){
    struct udphdr *udph = data + sizeof(struct ethhdr) + sizeof(struct iphdr);
    if (udph + 1 > (struct udphdr *)data_end)
      return XDP_PASS;
    __u64 pkt_time = bpf_ktime_get_ns();

    struct flow_stats_t *stats_ptr = (struct flow_stats_t *)bpf_map_lookup_elem(&flow_map, &f);

    if (!stats_ptr)
    {
      struct flow_stats_t stats = {};
      init_flow_statistics(&stats);
      stats.last_pkt_time = pkt_time;
      stats.sport = bpf_ntohs(udph->source);
      stats.dport = bpf_ntohs(udph->dest);
      stats.protocol = 1;
      bpf_map_update_elem(&flow_map, &f, &stats, BPF_NOEXIST);
      stats_ptr = (struct flow_stats_t *)bpf_map_lookup_elem(&flow_map, &f);
      if (!stats_ptr)
        return XDP_PASS;
    }

    stats_ptr->num_pkts += 1;
    stats_ptr->hdr_len += sizeof(*udph);

    // Welford
    stats_ptr->pkt_len_tot += pkt_len;
    if (pkt_len < stats_ptr->pkt_len_min)
      stats_ptr->pkt_len_min = pkt_len;
    if (pkt_len > stats_ptr->pkt_len_max)
      stats_ptr->pkt_len_max = pkt_len;
    if (stats_ptr->num_pkts <= 1) {
      stats_ptr->pkt_len_mean = pkt_len;
      stats_ptr->pkt_len_M2 = 0;
    } else {
      __s64 delta = (__s64)pkt_len - (__s64)stats_ptr->pkt_len_mean;
      __s64 delta_n = sdiv64(delta, stats_ptr->num_pkts);
      __u64 mean_new = stats_ptr->pkt_len_mean + delta_n;
      __s64 delta2 = (__s64)pkt_len - (__s64)mean_new;
      __s64 m2_add = delta * delta2;
      stats_ptr->pkt_len_M2 += m2_add;
      stats_ptr->pkt_len_mean = stats_ptr->pkt_len_tot / stats_ptr->num_pkts;
      // stats_ptr->pkt_len_mean = mean_new;
      stats_ptr->pkt_len_var = stats_ptr->pkt_len_M2 / stats_ptr->num_pkts;
    }


    if (stats_ptr->last_pkt_time > 0) {
      stats_ptr->iat_cnt++;
      __u64 iat = (pkt_time - stats_ptr->last_pkt_time) / 1000; // us
      stats_ptr->iat_tot += iat;
      if (iat < stats_ptr->iat_min)
        stats_ptr->iat_min = iat;
      if (iat > stats_ptr->iat_max)
        stats_ptr->iat_max = iat;
      // Welford
      if (stats_ptr->iat_cnt <= 1) {
        stats_ptr->iat_mean = iat;
        stats_ptr->iat_M2 = 0;
      } else {
        __s64 delta = (__s64)iat - (__s64)stats_ptr->iat_mean;
        __s64 delta_n = sdiv64(delta, stats_ptr->iat_cnt);
        __u64 mean_new = stats_ptr->iat_mean + delta_n;
        __s64 delta2 = (__s64)iat - (__s64)mean_new;
        __s64 m2_add = delta * delta2;
        stats_ptr->iat_M2 += m2_add;
        stats_ptr->iat_mean = stats_ptr->iat_tot / stats_ptr->num_pkts;
        // stats_ptr->iat_mean = mean_new;
        stats_ptr->iat_var = stats_ptr->iat_M2 / stats_ptr->iat_cnt;
      }
    }
    stats_ptr->last_pkt_time = pkt_time;
  }
  else {
    return XDP_PASS;
  }

  struct flow_stats_t *stats_ptr = (struct flow_stats_t *)bpf_map_lookup_elem(&flow_map, &f);
  if (!stats_ptr)
    return XDP_PASS;

  int32_t idx = 0;
  int32_t *idx_ptr = bpf_map_lookup_elem(&mlp_idx, &idx);

  if (idx_ptr && stats_ptr)
  {
    stats_ptr->mlp_idx = *idx_ptr;
    /* bpf_tail_call(ctx, &prog_array, 0); */
  }
  return XDP_PASS;
}

SEC("xdp")
int xdp_preprocessing(struct xdp_md *ctx) {

  struct flow_t f = {};

  if (flow_extraction(ctx, &f) < 0)
    return XDP_PASS;

  struct flow_stats_t *stats_ptr = (struct flow_stats_t *)bpf_map_lookup_elem(&flow_map, &f);
  if (!stats_ptr)
    return XDP_PASS;

  struct Net *net = bpf_map_lookup_elem(&mlp_params_map, &(stats_ptr->mlp_idx));
  if (!net)
    return XDP_PASS;

  int64_t x[N0] = {
    stats_ptr->pkt_len_max,
    stats_ptr->pkt_len_mean,
    stats_ptr->pkt_len_min,
    stats_ptr->init_win_bytes_fwd,
    stats_ptr->ack_cnt,
    stats_ptr->pkt_len_tot,
    stats_ptr->fin_cnt,
    stats_ptr->syn_cnt,
    stats_ptr->iat_min,
    stats_ptr->iat_max,
    stats_ptr->pkt_len_var,
    stats_ptr->iat_tot
  };

  /* bpf_printk("x[0]=%lld, x[1]=%lld, x[2]=%lld", x[0], x[1], x[2]); */
  /* bpf_printk("x[3]=%lld, x[4]=%lld, x[5]=%lld", x[3], x[4], x[5]); */
  /* bpf_printk("x[6]=%lld, x[7]=%lld, x[8]=%lld", x[6], x[7], x[8]); */
  /* bpf_printk("x[9]=%lld, x[10]=%lld, x[11]=%lld", x[9], x[10], x[11]); */

  standard_scaler(x, stats_ptr->hidden2, net->mean, net->scale, N0);

  /* bpf_tail_call(ctx, &prog_array, 1); */

  return XDP_PASS;
}

SEC("xdp")
int xdp_layer_operation1(struct xdp_md *ctx)
{
  struct flow_t f = {};

  if (flow_extraction(ctx, &f) < 0)
    return XDP_PASS;

  struct flow_stats_t *stats_ptr = (struct flow_stats_t *)bpf_map_lookup_elem(&flow_map, &f);
  if (!stats_ptr)
    return XDP_PASS;

  struct Net *net = bpf_map_lookup_elem(&mlp_params_map, &(stats_ptr->mlp_idx));
  if (!net)
    return XDP_PASS;

  linear_layer(net->layer_0_weight, stats_ptr->hidden2, stats_ptr->hidden1, net->layer_0_bias, N1, N0);

  /* bpf_tail_call(ctx, &prog_array, 2); */
  return XDP_PASS;
}

SEC("xdp")
int xdp_layer_operation1_relu(struct xdp_md *ctx)
{
  struct flow_t f = {};

  if (flow_extraction(ctx, &f) < 0)
    return XDP_PASS;

  struct flow_stats_t *stats_ptr = (struct flow_stats_t *)bpf_map_lookup_elem(&flow_map, &f);
  if (!stats_ptr)
    return XDP_PASS;

  relu(stats_ptr->hidden1, N1);

  /* bpf_tail_call(ctx, &prog_array, 3); */
  return XDP_PASS;
}

SEC("xdp")
int xdp_layer_operation2(struct xdp_md *ctx)
{
  struct flow_t f = {};

  if (flow_extraction(ctx, &f) < 0)
    return XDP_PASS;

  struct flow_stats_t *stats_ptr = (struct flow_stats_t *)bpf_map_lookup_elem(&flow_map, &f);
  if (!stats_ptr)
    return XDP_PASS;

  struct Net *net = bpf_map_lookup_elem(&mlp_params_map, &(stats_ptr->mlp_idx));
  if (!net)
    return XDP_PASS;

  linear_layer(net->layer_1_weight, stats_ptr->hidden1, stats_ptr->hidden2, net->layer_1_bias, N2, N1);

  /* bpf_tail_call(ctx, &prog_array, 4); */
  return XDP_PASS;
}

SEC("xdp")
int xdp_layer_operation2_relu(struct xdp_md *ctx)
{
  struct flow_t f = {};

  if (flow_extraction(ctx, &f) < 0)
    return XDP_PASS;

  struct flow_stats_t *stats_ptr = (struct flow_stats_t *)bpf_map_lookup_elem(&flow_map, &f);
  if (!stats_ptr)
    return XDP_PASS;

  relu(stats_ptr->hidden2, N2);

  /* bpf_tail_call(ctx, &prog_array, 5); */
  return XDP_PASS;
}

SEC("xdp")
int xdp_layer_operation3(struct xdp_md *ctx)
{
  struct flow_t f = {};

  if (flow_extraction(ctx, &f) < 0)
    return XDP_PASS;

  struct flow_stats_t *stats_ptr = (struct flow_stats_t *)bpf_map_lookup_elem(&flow_map, &f);
  if (!stats_ptr)
    return XDP_PASS;

  struct Net *net = bpf_map_lookup_elem(&mlp_params_map, &(stats_ptr->mlp_idx));
  if (!net)
    return XDP_PASS;

  linear_layer(net->layer_2_weight, stats_ptr->hidden2, stats_ptr->hidden1, net->layer_2_bias, N3, N2);

  int ret = (stats_ptr->hidden1[0] > stats_ptr->hidden1[1]) ? 0 : 1;
  /* bpf_printk("%d", ret); */

  /* int zero = 0; */
  /* struct xdp_cpu_stats *stats = bpf_map_lookup_elem(&xdp_stats, &zero); */
  /* if (!stats) */
  /*   return XDP_PASS; */
  /* stats->rx_npkts++; */
  /* do_l2fwd_devmap(ctx); */
  /* bpf_ringbuf_output(&ringbuf, &e, sizeof(e), 0); */
  return ret;
  return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
