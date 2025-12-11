/**
 * @author      : t-hara (t-hara@$HOSTNAME)
 * @file        : helper
 * @created     : Monday Dec 01, 2025 21:17:59 JST
 */

#ifndef HELPER_H

#define HELPER_H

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
    bpf_printk("%ld, %ld, %ld", delta, stats_ptr->pkt_len_M2, stats_ptr->num_pkts);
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

#endif /* end of include guard HELPER_H */

