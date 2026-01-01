/**
 * @author      : t-hara (t-hara@$HOSTNAME)
 * @file        : common
 * @created     : Monday Dec 01, 2025 21:08:05 JST
 */

#ifndef COMMON_H

#define COMMON_H

#define MAX_PACKET_REACORD 65535

struct xdp_cpu_stats {
  unsigned long rx_npkts;
  unsigned long tx_npkts;
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, int);
  __type(value, struct xdp_cpu_stats);
  __uint(max_entries, 1);
} xdp_stats SEC(".maps");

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
};


struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_PACKET_REACORD);
  __type(key, struct flow_t);
  __type(value, struct flow_stats_t);
} flow_map SEC(".maps");




#endif /* end of include guard COMMON_H */

