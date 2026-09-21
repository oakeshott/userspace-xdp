/**
 * @author      : t-hara (t-hara@$HOSTNAME)
 * @file        : common
 * @created     : Monday Dec 01, 2025 21:08:05 JST
 */

#ifndef COMMON_H

#define COMMON_H

struct event {
  int h1;
  int h2;
  int h3;
  int h4;
};

// struct xdp_cpu_stats {
//   unsigned long rx_npkts;
//   unsigned long tx_npkts;
// };

// struct {
//   __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
//   __type(key, int);
//   __type(value, struct xdp_cpu_stats);
//   __uint(max_entries, 1);
// } xdp_stats SEC(".maps");



#endif /* end of include guard COMMON_H */

