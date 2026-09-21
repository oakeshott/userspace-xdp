#ifndef XDPSOCK_H_
#define XDPSOCK_H_

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "statistics.h"

#define MAX_SOCKS 16

#define SOCKET_NAME "sock_cal_bpf_fd"
#define MAX_NUM_OF_CLIENTS 10

#define CLOSE_CONN  1

typedef __u64 u64;
typedef __u32 u32;


#ifdef __cplusplus
extern "C" {
#endif

#define XSKNF_MAX_INTERFACES 32
#define XSKNF_MAX_WORKERS 32

#define LATENCY_BUCKET_WIDTH_NS 100UL
#define LATENCY_BUCKET_COUNT 2048

  /* Application working modes */
#define MODE_AF_XDP 0x1
#define MODE_XDP 0x2
#define MODE_COMBINED (MODE_AF_XDP | MODE_XDP)

  /* 
   * Custom packet processing function defined by the user.
   * Returns the ifindex toward which redirect the packet or -1 to drop it
   */
  int xsknf_packet_processor(void *pkt, unsigned len, unsigned ingress_ifindex);

  struct xsknf_config {
    char *interfaces[XSKNF_MAX_INTERFACES];
    uint32_t bind_flags[XSKNF_MAX_INTERFACES];
    unsigned num_interfaces;
    unsigned workers;
    unsigned working_mode;
    uint32_t xdp_flags;
    uint32_t batch_size;
    int poll;
    int unaligned_chunks;
    int xsk_frame_size;
    int busy_poll;
    char ebpf_filename[256];
    char xdp_progname[256];
    char tc_progname[256];
  };

  struct xsknf_socket_stats {
    /* Ring level stats */
    unsigned long rx_npkts;
    unsigned long tx_npkts;
    unsigned long rx_dropped_npkts;
    unsigned long rx_invalid_npkts;
    unsigned long tx_invalid_npkts;
    unsigned long rx_full_npkts;
    unsigned long rx_fill_empty_npkts;
    unsigned long tx_empty_npkts;

    /* Application level stats */
    unsigned long rx_empty_polls;
    unsigned long fill_fail_polls;
    unsigned long tx_wakeup_sendtos;
    unsigned long tx_trigger_sendtos;
    unsigned long opt_polls;

    /* Native userspace IDS processing latency. */
    unsigned long processing_seq;
    unsigned long processing_count;
    unsigned long processing_time_ns;
    unsigned long latency_hist[LATENCY_BUCKET_COUNT];
  };


  int xsknf_parse_args(int argc, char **argv, struct xsknf_config *config);
  int xsknf_cleanup();
  int xsknf_start_workers();
  int xsknf_stop_workers();
  int xsknf_get_socket_stats(unsigned worker_idx, unsigned iface_idx,
      struct xsknf_socket_stats *stats);


#ifdef __cplusplus
}  /* extern "C" */
#endif

#endif /* XDPSOCK_H */
