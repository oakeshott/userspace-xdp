/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2016 Intel Corporation
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#include <sys/types.h>
#include <sys/queue.h>
#include <setjmp.h>
#include <stdarg.h>
#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdbool.h>

#include <rte_common.h>
#include <rte_log.h>
#include <rte_malloc.h>
#include <rte_memory.h>
#include <rte_memcpy.h>
#include <rte_eal.h>
#include <rte_launch.h>
#include <rte_cycles.h>
#include <rte_prefetch.h>
#include <rte_lcore.h>
#include <rte_per_lcore.h>
#include <rte_branch_prediction.h>
#include <rte_interrupts.h>
#include <rte_random.h>
#include <rte_debug.h>
#include <rte_ether.h>
#include <rte_ethdev.h>
#include <rte_mempool.h>
#include <rte_mbuf.h>
#include <rte_string_fns.h>
#include <rte_spinlock.h>

#include <xdp-runtime.h>

/*
 * Notes about the multicore change:
 * - Original code configured only 1 RX/TX queue per port and always used queue 0.
 * - This version configures multiple RX/TX queues per port and assigns (port,queue)
 *   pairs to lcores so that a *single port* can scale out across multiple lcores.
 * - RSS is enabled (when supported) so packets are distributed across RX queues.
 * - Per-port statistics are collected per-lcore and aggregated at print time to
 *   avoid sharing-cacheline contention.
 */

// #define EBPF_SERIALIZE_EXEC

#define DEBUG_OUTPUT 0

#define DEBUG_PRINT(fmt, args...) \
  do { if (DEBUG_OUTPUT) fprintf(stderr, fmt, ##args); } while (0)

static volatile bool force_quit;

/* MAC updating enabled by default */
static int mac_updating = 1;

/* Ports set in promiscuous mode off by default. */
static int promiscuous_on;

#define RTE_LOGTYPE_L2FWD RTE_LOGTYPE_USER1

#define MAX_PKT_BURST 32
#define BURST_TX_DRAIN_US 100 /* TX drain every ~100us */
#define MEMPOOL_CACHE_SIZE 256

#define LATENCY_BUCKET_WIDTH_NS 100ULL
#define LATENCY_BUCKET_COUNT 2048

/*
 * Configurable number of RX/TX ring descriptors
 */
#define RX_DESC_DEFAULT 1024
#define TX_DESC_DEFAULT 1024
static uint16_t nb_rxd = RX_DESC_DEFAULT;
static uint16_t nb_txd = TX_DESC_DEFAULT;

/* ethernet addresses of ports */
static struct rte_ether_addr l2fwd_ports_eth_addr[RTE_MAX_ETHPORTS];

/* mask of enabled ports */
static uint32_t l2fwd_enabled_port_mask = 0;

/* list of enabled ports */
static uint32_t l2fwd_dst_ports[RTE_MAX_ETHPORTS];

struct port_pair_params {
#define NUM_PORTS	2
  uint16_t port[NUM_PORTS];
} __rte_cache_aligned;

static struct port_pair_params port_pair_params_array[RTE_MAX_ETHPORTS / 2];
static struct port_pair_params *port_pair_params;
static uint16_t nb_port_pair_params;

/*
 * NOTE: Historically, -q meant "number of ports per lcore" in the DPDK l2fwd sample.
 * In this multicore/ multiqueue version, we interpret it as "number of RX queues
 * (port,queue pairs) per lcore".
 */
static unsigned int l2fwd_rx_queue_per_lcore = 1;

#define MAX_RX_QUEUE_PER_LCORE 16
#define MAX_TX_QUEUE_PER_PORT 16

struct lcore_rx_queue {
  uint16_t port_id;
  uint16_t queue_id;
} __rte_cache_aligned;

/* List of (port,queue) pairs to be polled for a given lcore. */
struct lcore_queue_conf {
  unsigned n_rx_queue;
  struct lcore_rx_queue rx_queue_list[MAX_RX_QUEUE_PER_LCORE];
} __rte_cache_aligned;

static struct lcore_queue_conf lcore_queue_conf[RTE_MAX_LCORE];

/* tx buffer per (port, queue) */
static struct rte_eth_dev_tx_buffer *tx_buffer[RTE_MAX_ETHPORTS][MAX_TX_QUEUE_PER_PORT];

/* Owner lcore for each TX queue, used for stats attribution */
static unsigned int tx_queue_owner[RTE_MAX_ETHPORTS][MAX_TX_QUEUE_PER_PORT];

/* RSS-capable port configuration (rss_hf is adjusted per-device). */
static struct rte_eth_conf port_conf = {
  .rxmode = {
    .mq_mode = RTE_ETH_MQ_RX_RSS,
  },
  .rx_adv_conf = {
    .rss_conf = {
      .rss_key = NULL,
      .rss_key_len = 0,
      .rss_hf = RTE_ETH_RSS_IP | RTE_ETH_RSS_UDP | RTE_ETH_RSS_TCP,
    },
  },
  .txmode = {
    .mq_mode = RTE_ETH_MQ_TX_NONE,
  },
};

static struct rte_mempool *l2fwd_pktmbuf_pool = NULL;

/* Per-port statistics struct */
struct l2fwd_port_statistics {
  uint64_t tx;
  uint64_t rx;
  uint64_t dropped;
  uint64_t xdp_pass;
  uint64_t xdp_drop;
} __rte_cache_aligned;

struct l2fwd_lcore_statistics {
  struct l2fwd_port_statistics port[RTE_MAX_ETHPORTS];
  uint64_t latency_count;
  uint64_t latency_total_cycles;
  uint64_t latency_hist[LATENCY_BUCKET_COUNT];
} __rte_cache_aligned;

static struct l2fwd_lcore_statistics lcore_statistics[RTE_MAX_LCORE];

#define MAX_TIMER_PERIOD 86400 /* 1 day max */
/* A tsc-based timer responsible for triggering statistics printout */
static uint64_t timer_period = 10; /* default period is 10 seconds */
static uint64_t latency_bucket_cycles;

static uint64_t previous_latency_count;
static uint64_t previous_latency_total_cycles;
static uint64_t previous_latency_hist[LATENCY_BUCKET_COUNT];

/* Multiqueue: number of RX/TX queues configured per enabled port */
static uint16_t nb_queues_per_port = 1;

/* Optional serialization if ebpf runtime isn't thread-safe.
 * Enable at compile time: -DEBPF_SERIALIZE_EXEC
 */
static rte_spinlock_t ebpf_exec_lock;

static inline unsigned int
l2fwd_lcore_count_enabled(void)
{
  unsigned int c = 0;
  unsigned int l;
  RTE_LCORE_FOREACH(l) {
    if (rte_lcore_is_enabled(l))
      c++;
  }
  return c;
}

static inline void
l2fwd_get_port_stats(uint16_t portid, struct l2fwd_port_statistics *out)
{
  unsigned int l;
  memset(out, 0, sizeof(*out));
  RTE_LCORE_FOREACH(l) {
    out->tx      += lcore_statistics[l].port[portid].tx;
    out->rx      += lcore_statistics[l].port[portid].rx;
    out->dropped += lcore_statistics[l].port[portid].dropped;
    out->xdp_pass+= lcore_statistics[l].port[portid].xdp_pass;
    out->xdp_drop+= lcore_statistics[l].port[portid].xdp_drop;
  }
}

static uint64_t
latency_percentile_ns(const uint64_t *hist, uint64_t count,
                      unsigned int percentile)
{
  const uint64_t rank = (count * percentile + 99) / 100;
  uint64_t cumulative = 0;

  for (unsigned int bucket = 0; bucket < LATENCY_BUCKET_COUNT; bucket++) {
    cumulative += hist[bucket];
    if (cumulative >= rank)
      return (uint64_t)(bucket + 1) * LATENCY_BUCKET_WIDTH_NS;
  }
  return LATENCY_BUCKET_COUNT * LATENCY_BUCKET_WIDTH_NS;
}

static inline void
record_processing_latency(unsigned int lcore_id, uint64_t start_tsc)
{
  const uint64_t elapsed_cycles = rte_rdtsc() - start_tsc;
  uint64_t bucket = elapsed_cycles / latency_bucket_cycles;
  struct l2fwd_lcore_statistics *stats = &lcore_statistics[lcore_id];

  if (bucket >= LATENCY_BUCKET_COUNT)
    bucket = LATENCY_BUCKET_COUNT - 1;
  stats->latency_count++;
  stats->latency_total_cycles += elapsed_cycles;
  stats->latency_hist[bucket]++;
}

/* Print out statistics on packets dropped */
static void
print_stats(void)
{
  uint64_t total_packets_dropped = 0, total_packets_tx = 0, total_packets_rx = 0;
  uint64_t total_xdp_pass = 0, total_xdp_drop = 0;
  unsigned portid;
  uint64_t latency_count = 0, latency_total_cycles = 0;
  uint64_t latency_hist[LATENCY_BUCKET_COUNT] = {0};
  uint64_t interval_hist[LATENCY_BUCKET_COUNT];
  uint64_t interval_count, interval_cycles;
  unsigned int lcore_id;

  const char clr[] = { 27, '[', '2', 'J', '\0' };
  const char topLeft[] = { 27, '[', '1', ';', '1', 'H','\0' };

  /* Clear screen and move to top left */
  printf("%s%s", clr, topLeft);

  printf("\nPort statistics ====================================");

  for (portid = 0; portid < RTE_MAX_ETHPORTS; portid++) {
    /* skip disabled ports */
    if ((l2fwd_enabled_port_mask & (1u << portid)) == 0)
      continue;

    struct l2fwd_port_statistics ps;
    l2fwd_get_port_stats((uint16_t)portid, &ps);

    printf("\nStatistics for port %u ------------------------------"
           "\nPackets sent: %24"PRIu64
           "\nPackets received: %20"PRIu64
           "\nPackets dropped: %21"PRIu64,
           portid, ps.tx, ps.rx, ps.dropped);
    printf("\nXDP pass: %30"PRIu64
           "\nXDP drop: %30"PRIu64,
           ps.xdp_pass, ps.xdp_drop);

    total_packets_dropped += ps.dropped;
    total_packets_tx      += ps.tx;
    total_packets_rx      += ps.rx;
    total_xdp_pass        += ps.xdp_pass;
    total_xdp_drop        += ps.xdp_drop;
  }

  printf("\nAggregate statistics ==============================="
         "\nTotal packets sent: %18"PRIu64
         "\nTotal packets received: %14"PRIu64
         "\nTotal packets dropped: %15"PRIu64,
         total_packets_tx, total_packets_rx, total_packets_dropped);
  printf("\nTotal XDP pass: %24"PRIu64
         "\nTotal XDP drop: %24"PRIu64,
         total_xdp_pass, total_xdp_drop);

  RTE_LCORE_FOREACH(lcore_id) {
    latency_count += lcore_statistics[lcore_id].latency_count;
    latency_total_cycles += lcore_statistics[lcore_id].latency_total_cycles;
    for (unsigned int bucket = 0; bucket < LATENCY_BUCKET_COUNT; bucket++)
      latency_hist[bucket] += lcore_statistics[lcore_id].latency_hist[bucket];
  }

  interval_count = latency_count - previous_latency_count;
  interval_cycles = latency_total_cycles - previous_latency_total_cycles;
  for (unsigned int bucket = 0; bucket < LATENCY_BUCKET_COUNT; bucket++) {
    interval_hist[bucket] = latency_hist[bucket] - previous_latency_hist[bucket];
    previous_latency_hist[bucket] = latency_hist[bucket];
  }
  if (interval_count > 0) {
    const double average_ns = (double)interval_cycles * 1e9 /
                              (double)rte_get_tsc_hz() /
                              (double)interval_count;
    printf("\nDPDK processing time (%"PRIu64" packets)"
           "\nAverage: %27.2f ns"
           "\nMedian: %24"PRIu64" ns"
           "\nP99: %27"PRIu64" ns",
           interval_count, average_ns,
           latency_percentile_ns(interval_hist, interval_count, 50),
           latency_percentile_ns(interval_hist, interval_count, 99));
  }
  previous_latency_count = latency_count;
  previous_latency_total_cycles = latency_total_cycles;
  printf("\n====================================================\n");

  fflush(stdout);
}

static void
l2fwd_mac_updating(struct rte_mbuf *m, unsigned dest_portid)
{
  struct rte_ether_hdr *eth;
  void *tmp;

  eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);

  /* 02:00:00:00:00:xx */
  tmp = &eth->dst_addr.addr_bytes[0];
  *((uint64_t *)tmp) = 0x000000000002 + ((uint64_t)dest_portid << 40);

  /* src addr */
  rte_ether_addr_copy(&l2fwd_ports_eth_addr[dest_portid], &eth->src_addr);
}

static inline void swap_src_dst_mac(void *data)
{
  unsigned short *p = data;
  unsigned short dst[3];

  dst[0] = p[0];
  dst[1] = p[1];
  dst[2] = p[2];
  p[0] = p[3];
  p[1] = p[4];
  p[2] = p[5];
  p[3] = dst[0];
  p[4] = dst[1];
  p[5] = dst[2];
}

/* Simple forward. */
static void
l2fwd_simple_forward(struct rte_mbuf *m, uint16_t portid, uint16_t queueid,
                     unsigned lcore_id)
{
  if (!m) {
    return;
  }
  const uint64_t processing_start_tsc = rte_rdtsc();

  const uint16_t dst_port = (uint16_t)l2fwd_dst_ports[portid];

  if (mac_updating)
    l2fwd_mac_updating(m, dst_port);
  else {
    struct rte_ether_hdr *eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);
    swap_src_dst_mac(eth);
  }

  unsigned char *payload = rte_pktmbuf_mtod(m, unsigned char *);

  uint64_t bpf_ret = XDP_PASS;
  struct xdp_md_userspace data;
  data.data = (uint64_t)payload;
  data.data_end = data.data + rte_pktmbuf_data_len(m);
  data.buffer_start = data.data;
  data.rx_queue_index  = (uint32_t)queueid;
  data.ingress_ifindex = (uint32_t)portid;        /* DPDK port id (not kernel ifindex) */
  data.egress_ifindex  = (uint32_t)dst_port;      /* best-effort */
  /* The end of dpdk buffer is not pkt_end, but the end of the buffer */
  data.buffer_end = (uint64_t)m->buf_addr + (uint64_t)m->buf_len;

  DEBUG_PRINT("\nreceived packet: data=%"PRIu64" len=%u (lcore=%u port=%u q=%u)\n",
              data.data, (unsigned)rte_pktmbuf_data_len(m), lcore_id,
              (unsigned)portid, (unsigned)queueid);

#ifdef EBPF_SERIALIZE_EXEC
  rte_spinlock_lock(&ebpf_exec_lock);
#endif
  ebpf_module_run_at_handler(&data, sizeof(data), &bpf_ret);
#ifdef EBPF_SERIALIZE_EXEC
  rte_spinlock_unlock(&ebpf_exec_lock);
#endif

  uint16_t out_port;
  switch (bpf_ret) {
    case XDP_DROP:
      lcore_statistics[lcore_id].port[portid].xdp_drop++;
      rte_pktmbuf_free(m);
      record_processing_latency(lcore_id, processing_start_tsc);
      return;

    case XDP_PASS:
      /* In DPDK l2fwd, treat PASS as forward to paired port. */
      lcore_statistics[lcore_id].port[portid].xdp_pass++;
      out_port = dst_port;
      break;

    case XDP_TX:
      /* XDP_TX sends back out the same interface. */
      lcore_statistics[lcore_id].port[portid].xdp_pass++;
      out_port = portid;
      break;

    case XDP_REDIRECT:
      /* Without a redirect map, treat as forward to paired port. */
      lcore_statistics[lcore_id].port[portid].xdp_pass++;
      out_port = dst_port;
      break;

    default:
      rte_pktmbuf_free(m);
      record_processing_latency(lcore_id, processing_start_tsc);
      return;
  }

  if (unlikely(queueid >= nb_queues_per_port)) {
    rte_pktmbuf_free(m);
    record_processing_latency(lcore_id, processing_start_tsc);
    return;
  }

  struct rte_eth_dev_tx_buffer *buffer = tx_buffer[out_port][queueid];
  if (unlikely(buffer == NULL)) {
    rte_pktmbuf_free(m);
    record_processing_latency(lcore_id, processing_start_tsc);
    return;
  }

  const int sent = rte_eth_tx_buffer(out_port, queueid, buffer, m);
  if (sent)
    lcore_statistics[lcore_id].port[out_port].tx += (uint64_t)sent;
  record_processing_latency(lcore_id, processing_start_tsc);
}

/* main processing loop */
static void
l2fwd_main_loop(void)
{
  struct rte_mbuf *pkts_burst[MAX_PKT_BURST];
  struct rte_mbuf *m;
  int sent;
  unsigned lcore_id;
  uint64_t prev_tsc, diff_tsc, cur_tsc, timer_tsc;
  unsigned i, j;
  struct lcore_queue_conf *qconf;

  const uint64_t drain_tsc = (rte_get_tsc_hz() + US_PER_S - 1) / US_PER_S *
                            BURST_TX_DRAIN_US;

  prev_tsc = 0;
  timer_tsc = 0;

  lcore_id = rte_lcore_id();
  qconf = &lcore_queue_conf[lcore_id];

  if (qconf->n_rx_queue == 0) {
    RTE_LOG(INFO, L2FWD, "lcore %u has nothing to do\n", lcore_id);
    return;
  }

  RTE_LOG(INFO, L2FWD, "entering main loop on lcore %u\n", lcore_id);

  for (i = 0; i < qconf->n_rx_queue; i++) {
    RTE_LOG(INFO, L2FWD, " -- lcore=%u port=%u queue=%u -> dst_port=%u\n",
            lcore_id,
            (unsigned)qconf->rx_queue_list[i].port_id,
            (unsigned)qconf->rx_queue_list[i].queue_id,
            (unsigned)l2fwd_dst_ports[qconf->rx_queue_list[i].port_id]);
  }

  while (!force_quit) {
    cur_tsc = rte_rdtsc();

    /* TX burst queue drain */
    diff_tsc = cur_tsc - prev_tsc;
    if (unlikely(diff_tsc > drain_tsc)) {
      /* Flush only (port,queue) that this lcore might have used. */
      uint32_t flush_mask[RTE_MAX_ETHPORTS];
      memset(flush_mask, 0, sizeof(flush_mask));

      for (i = 0; i < qconf->n_rx_queue; i++) {
        const uint16_t in_port = qconf->rx_queue_list[i].port_id;
        const uint16_t qid = qconf->rx_queue_list[i].queue_id;
        const uint16_t out_port = (uint16_t)l2fwd_dst_ports[in_port];

        if (qid < 32) {
          if (!(flush_mask[in_port] & (1u << qid))) {
            flush_mask[in_port] |= (1u << qid);
            if (tx_buffer[in_port][qid]) {
              sent = rte_eth_tx_buffer_flush(in_port, qid, tx_buffer[in_port][qid]);
              if (sent)
                lcore_statistics[lcore_id].port[in_port].tx += (uint64_t)sent;
            }
          }
          if (!(flush_mask[out_port] & (1u << qid))) {
            flush_mask[out_port] |= (1u << qid);
            if (tx_buffer[out_port][qid]) {
              sent = rte_eth_tx_buffer_flush(out_port, qid, tx_buffer[out_port][qid]);
              if (sent)
                lcore_statistics[lcore_id].port[out_port].tx += (uint64_t)sent;
            }
          }
        }
      }

      /* if timer is enabled */
      if (timer_period > 0) {
        /* advance the timer */
        timer_tsc += diff_tsc;

        /* if timer has reached its timeout */
        if (unlikely(timer_tsc >= timer_period)) {
          /* do this only on main core */
          if (lcore_id == rte_get_main_lcore()) {
            print_stats();
            /* reset the timer */
            timer_tsc = 0;
          }
        }
      }

      prev_tsc = cur_tsc;
    }

    /* Read packet from RX queues */
    for (i = 0; i < qconf->n_rx_queue; i++) {
      const uint16_t portid = qconf->rx_queue_list[i].port_id;
      const uint16_t qid = qconf->rx_queue_list[i].queue_id;

      const unsigned nb_rx = rte_eth_rx_burst(portid, qid, pkts_burst, MAX_PKT_BURST);
      if (unlikely(nb_rx == 0))
        continue;

      lcore_statistics[lcore_id].port[portid].rx += nb_rx;

      for (j = 0; j < nb_rx; j++) {
        m = pkts_burst[j];
        rte_prefetch0(rte_pktmbuf_mtod(m, void *));
        l2fwd_simple_forward(m, portid, qid, lcore_id);
      }
    }
  }
}

static int
l2fwd_launch_one_lcore(__rte_unused void *dummy)
{
  l2fwd_main_loop();
  return 0;
}

/* display usage */
static void
l2fwd_usage(const char *prgname)
{
  printf("%s [EAL options] -- -p PORTMASK [-P] [-q NQ]\n"
         "  -p PORTMASK: hexadecimal bitmask of ports to configure\n"
         "  -P : Enable promiscuous mode\n"
         "  -q NQ: max RX queues (port,queue pairs) per lcore (default is 1)\n"
         "  -T PERIOD: statistics will be refreshed each PERIOD seconds (0 to disable, 10 default, 86400 maximum)\n"
         "  --no-mac-updating: Disable MAC addresses updating (enabled by default)\n"
         "      When enabled:\n"
         "       - The source MAC address is replaced by the TX port MAC address\n"
         "       - The destination MAC address is replaced by 02:00:00:00:00:TX_PORT_ID\n"
         "  --portmap: Configure forwarding port pair mapping\n"
         "            Default: alternate port pairs\n\n",
         prgname);
}

static int
l2fwd_parse_portmask(const char *portmask)
{
  char *end = NULL;
  unsigned long pm;

  /* parse hexadecimal string */
  pm = strtoul(portmask, &end, 16);
  if ((portmask[0] == '\0') || (end == NULL) || (*end != '\0'))
    return 0;

  return (int)pm;
}

static int
l2fwd_parse_port_pair_config(const char *q_arg)
{
  enum fieldnames {
    FLD_PORT1 = 0,
    FLD_PORT2,
    _NUM_FLD
  };
  unsigned long int_fld[_NUM_FLD];
  const char *p, *p0 = q_arg;
  char *str_fld[_NUM_FLD];
  unsigned int size;
  char s[256];
  char *end;
  int i;

  nb_port_pair_params = 0;

  while ((p = strchr(p0, '(')) != NULL) {
    ++p;
    p0 = strchr(p, ')');
    if (p0 == NULL)
      return -1;

    size = (unsigned)(p0 - p);
    if (size >= sizeof(s))
      return -1;

    memcpy(s, p, size);
    s[size] = '\0';
    if (rte_strsplit(s, sizeof(s), str_fld, _NUM_FLD, ',') != _NUM_FLD)
      return -1;

    for (i = 0; i < _NUM_FLD; i++) {
      errno = 0;
      int_fld[i] = strtoul(str_fld[i], &end, 0);
      if (errno != 0 || end == str_fld[i] || int_fld[i] >= RTE_MAX_ETHPORTS)
        return -1;
    }

    if (nb_port_pair_params >= RTE_MAX_ETHPORTS/2) {
      printf("exceeded max number of port pair params: %hu\n", nb_port_pair_params);
      return -1;
    }

    port_pair_params_array[nb_port_pair_params].port[0] = (uint16_t)int_fld[FLD_PORT1];
    port_pair_params_array[nb_port_pair_params].port[1] = (uint16_t)int_fld[FLD_PORT2];
    ++nb_port_pair_params;
  }

  port_pair_params = port_pair_params_array;
  return 0;
}

static unsigned int
l2fwd_parse_nqueue(const char *q_arg)
{
  char *end = NULL;
  unsigned long n;

  n = strtoul(q_arg, &end, 10);
  if ((q_arg[0] == '\0') || (end == NULL) || (*end != '\0'))
    return 0;
  if (n == 0)
    return 0;
  if (n >= MAX_RX_QUEUE_PER_LCORE)
    return 0;

  return (unsigned int)n;
}

static int
l2fwd_parse_timer_period(const char *q_arg)
{
  char *end = NULL;
  int n;

  n = (int)strtol(q_arg, &end, 10);
  if ((q_arg[0] == '\0') || (end == NULL) || (*end != '\0'))
    return -1;
  if (n >= MAX_TIMER_PERIOD)
    return -1;

  return n;
}

static const char short_options[] =
"p:"  /* portmask */
"P"   /* promiscuous */
"q:"  /* max queues per lcore */
"T:"  /* timer period */
;

#define CMD_LINE_OPT_NO_MAC_UPDATING "no-mac-updating"
#define CMD_LINE_OPT_PORTMAP_CONFIG "portmap"

enum {
  CMD_LINE_OPT_NO_MAC_UPDATING_NUM = 256,
  CMD_LINE_OPT_PORTMAP_NUM,
};

static const struct option lgopts[] = {
  { CMD_LINE_OPT_NO_MAC_UPDATING, no_argument, 0, CMD_LINE_OPT_NO_MAC_UPDATING_NUM},
  { CMD_LINE_OPT_PORTMAP_CONFIG, 1, 0, CMD_LINE_OPT_PORTMAP_NUM},
  {NULL, 0, 0, 0}
};

/* Parse the argument given in the command line of the application */
static int
l2fwd_parse_args(int argc, char **argv)
{
  int opt, ret, timer_secs;
  char **argvopt;
  int option_index;
  char *prgname = argv[0];

  argvopt = argv;
  port_pair_params = NULL;

  while ((opt = getopt_long(argc, argvopt, short_options, lgopts, &option_index)) != EOF) {
    switch (opt) {
      case 'p':
        l2fwd_enabled_port_mask = (uint32_t)l2fwd_parse_portmask(optarg);
        if (l2fwd_enabled_port_mask == 0) {
          printf("invalid portmask\n");
          l2fwd_usage(prgname);
          return -1;
        }
        break;

      case 'P':
        promiscuous_on = 1;
        break;

      case 'q':
        l2fwd_rx_queue_per_lcore = l2fwd_parse_nqueue(optarg);
        if (l2fwd_rx_queue_per_lcore == 0) {
          printf("invalid queue number\n");
          l2fwd_usage(prgname);
          return -1;
        }
        break;

      case 'T':
        timer_secs = l2fwd_parse_timer_period(optarg);
        if (timer_secs < 0) {
          printf("invalid timer period\n");
          l2fwd_usage(prgname);
          return -1;
        }
        timer_period = (uint64_t)timer_secs;
        break;

      case CMD_LINE_OPT_PORTMAP_NUM:
        ret = l2fwd_parse_port_pair_config(optarg);
        if (ret) {
          fprintf(stderr, "Invalid config\n");
          l2fwd_usage(prgname);
          return -1;
        }
        break;

      case CMD_LINE_OPT_NO_MAC_UPDATING_NUM:
        mac_updating = 0;
        break;

      default:
        l2fwd_usage(prgname);
        return -1;
    }
  }

  if (optind >= 0)
    argv[optind-1] = prgname;

  ret = optind-1;
  optind = 1; /* reset getopt lib */
  return ret;
}

/*
 * Check port pair config with enabled port mask,
 * and for valid port pair combinations.
 */
static int
check_port_pair_config(void)
{
  uint32_t port_pair_config_mask = 0;
  uint32_t port_pair_mask = 0;
  uint16_t index, i, portid;

  for (index = 0; index < nb_port_pair_params; index++) {
    port_pair_mask = 0;

    for (i = 0; i < NUM_PORTS; i++) {
      portid = port_pair_params[index].port[i];
      if ((l2fwd_enabled_port_mask & (1u << portid)) == 0) {
        printf("port %u is not enabled in port mask\n", portid);
        return -1;
      }
      if (!rte_eth_dev_is_valid_port(portid)) {
        printf("port %u is not present on the board\n", portid);
        return -1;
      }
      port_pair_mask |= 1u << portid;
    }

    if (port_pair_config_mask & port_pair_mask) {
      printf("port %u is used in other port pairs\n", portid);
      return -1;
    }
    port_pair_config_mask |= port_pair_mask;
  }

  l2fwd_enabled_port_mask &= port_pair_config_mask;
  return 0;
}

/* Check the link status of all ports in up to 9s, and print them finally */
static void
check_all_ports_link_status(uint32_t port_mask)
{
#define CHECK_INTERVAL 100 /* 100ms */
#define MAX_CHECK_TIME 90  /* 9s (90 * 100ms) in total */
  uint16_t portid;
  uint8_t count, all_ports_up, print_flag = 0;
  struct rte_eth_link link;
  int ret;
  char link_status_text[RTE_ETH_LINK_MAX_STR_LEN];

  printf("\nChecking link status");
  fflush(stdout);
  for (count = 0; count <= MAX_CHECK_TIME; count++) {
    if (force_quit)
      return;

    all_ports_up = 1;

    RTE_ETH_FOREACH_DEV(portid) {
      if (force_quit)
        return;
      if ((port_mask & (1u << portid)) == 0)
        continue;

      memset(&link, 0, sizeof(link));
      ret = rte_eth_link_get_nowait(portid, &link);
      if (ret < 0) {
        all_ports_up = 0;
        if (print_flag == 1)
          printf("Port %u link get failed: %s\n", portid, rte_strerror(-ret));
        continue;
      }

      if (print_flag == 1) {
        rte_eth_link_to_str(link_status_text, sizeof(link_status_text), &link);
        printf("Port %d %s\n", portid, link_status_text);
        continue;
      }

      if (link.link_status == RTE_ETH_LINK_DOWN) {
        all_ports_up = 0;
        break;
      }
    }

    if (print_flag == 1)
      break;

    if (all_ports_up == 0) {
      printf(".");
      fflush(stdout);
      rte_delay_ms(CHECK_INTERVAL);
    }

    if (all_ports_up == 1 || count == (MAX_CHECK_TIME - 1)) {
      print_flag = 1;
      printf("done\n");
    }
  }
}

static void
signal_handler(int signum)
{
  if (signum == SIGINT || signum == SIGTERM) {
    printf("\n\nSignal %d received, preparing to exit...\n", signum);
    force_quit = true;
  }
}

int
main(int argc, char **argv)
{
  struct lcore_queue_conf *qconf;
  int ret;
  uint16_t nb_ports;
  uint16_t nb_ports_available = 0;
  uint16_t portid, last_port;
  unsigned lcore_id;
  unsigned nb_ports_in_mask = 0;
  unsigned int nb_lcores = 0;
  unsigned int nb_mbufs;

  /* Init eBPF runtime (must be done before worker threads start calling it). */
  ebpf_module_init();
  printf("init eBPF runtime success\n");

  /* Init EAL */
  ret = rte_eal_init(argc, argv);
  if (ret < 0)
    rte_exit(EXIT_FAILURE, "Invalid EAL arguments\n");
  argc -= ret;
  argv += ret;

  force_quit = false;
  signal(SIGINT, signal_handler);
  signal(SIGTERM, signal_handler);

  /* parse application arguments (after the EAL ones) */
  ret = l2fwd_parse_args(argc, argv);
  if (ret < 0)
    rte_exit(EXIT_FAILURE, "Invalid L2FWD arguments\n");

  printf("MAC updating %s\n", mac_updating ? "enabled" : "disabled");

  /* Convert each 100 ns histogram bucket to TSC cycles once at startup. */
  latency_bucket_cycles =
      (rte_get_tsc_hz() + 10000000ULL - 1) / 10000000ULL;

  /* convert to number of cycles */
  timer_period *= rte_get_timer_hz();

  /* init locks */
  rte_spinlock_init(&ebpf_exec_lock);

  nb_ports = rte_eth_dev_count_avail();
  if (nb_ports == 0)
    rte_exit(EXIT_FAILURE, "No Ethernet ports - bye\n");

  if (port_pair_params != NULL) {
    if (check_port_pair_config() < 0)
      rte_exit(EXIT_FAILURE, "Invalid port pair config\n");
  }

  /* check port mask to possible port mask */
  if (l2fwd_enabled_port_mask & ~((1u << nb_ports) - 1u))
    rte_exit(EXIT_FAILURE, "Invalid portmask; possible (0x%x)\n", (1u << nb_ports) - 1u);

  /* reset l2fwd_dst_ports */
  for (portid = 0; portid < RTE_MAX_ETHPORTS; portid++)
    l2fwd_dst_ports[portid] = 0;
  last_port = 0;

  /* populate destination port details */
  if (port_pair_params != NULL) {
    uint16_t idx, p;

    for (idx = 0; idx < (uint16_t)(nb_port_pair_params << 1); idx++) {
      p = idx & 1u;
      portid = port_pair_params[idx >> 1].port[p];
      l2fwd_dst_ports[portid] = port_pair_params[idx >> 1].port[p ^ 1u];
    }
  } else {
    RTE_ETH_FOREACH_DEV(portid) {
      if ((l2fwd_enabled_port_mask & (1u << portid)) == 0)
        continue;

      if (nb_ports_in_mask % 2) {
        l2fwd_dst_ports[portid] = last_port;
        l2fwd_dst_ports[last_port] = portid;
      } else {
        last_port = portid;
      }

      nb_ports_in_mask++;
    }

    if (nb_ports_in_mask % 2) {
      printf("Notice: odd number of ports in portmask.\n");
      l2fwd_dst_ports[last_port] = last_port;
    }
  }

  /* clear per-lcore queue config and stats */
  memset(lcore_queue_conf, 0, sizeof(lcore_queue_conf));
  memset(lcore_statistics, 0, sizeof(lcore_statistics));

  /* Decide how many queues per port.
   *
   * We support both:
   *  - Multicore: multiple lcores polling RX
   *  - Multiqueue: multiple RX/TX queues per port
   *
   * The user can control the maximum number of (port,queue) pairs per lcore
   * with -q. Total (port,queue) pairs = (#enabled ports) * (queues per port).
   * We choose queues per port so that the total fits within:
   *   (#enabled lcores) * (l2fwd_rx_queue_per_lcore)
   */
  nb_lcores = l2fwd_lcore_count_enabled();
  if (nb_lcores == 0)
    rte_exit(EXIT_FAILURE, "No enabled lcores\n");

  unsigned int nb_ports_enabled = nb_ports_in_mask;
  if (nb_ports_enabled == 0) {
    /* Fallback: count enabled ports from mask. */
    RTE_ETH_FOREACH_DEV(portid) {
      if ((l2fwd_enabled_port_mask & (1u << portid)) == 0)
        continue;
      nb_ports_enabled++;
    }
  }
  if (nb_ports_enabled == 0)
    rte_exit(EXIT_FAILURE, "No enabled ports in portmask\n");

  const unsigned int total_pairs_budget = nb_lcores * l2fwd_rx_queue_per_lcore;
  if (total_pairs_budget == 0)
    rte_exit(EXIT_FAILURE, "Invalid -q (must be >= 1)\n");

  /* queues per port is limited by budget and our static arrays. */
  nb_queues_per_port = (uint16_t)(total_pairs_budget / nb_ports_enabled);
  if (nb_queues_per_port == 0)
    nb_queues_per_port = 1;

  nb_queues_per_port = (uint16_t)RTE_MIN((unsigned)MAX_TX_QUEUE_PER_PORT,
                                         (unsigned)nb_queues_per_port);

  /* Additionally, cap nb_queues_per_port by the smallest NIC limit among enabled ports. */
  uint16_t cap_by_nic = nb_queues_per_port;
  RTE_ETH_FOREACH_DEV(portid) {
    if ((l2fwd_enabled_port_mask & (1u << portid)) == 0)
      continue;

    struct rte_eth_dev_info dev_info;
    ret = rte_eth_dev_info_get(portid, &dev_info);
    if (ret != 0)
      rte_exit(EXIT_FAILURE,
               "Error during getting device (port %u) info: %s\n",
               portid, strerror(-ret));

    const uint16_t nic_cap = (uint16_t)RTE_MIN((uint16_t)dev_info.max_rx_queues,
                                              (uint16_t)dev_info.max_tx_queues);
    if (nic_cap == 0)
      continue;

    if (nic_cap < cap_by_nic)
      cap_by_nic = nic_cap;
  }
  if (cap_by_nic == 0)
    cap_by_nic = 1;

  nb_queues_per_port = (uint16_t)RTE_MIN(nb_queues_per_port, cap_by_nic);

  printf("Enabled lcores=%u, enabled ports=%u, -q=%u -> queues per port=%u (total pairs=%u)\n",
         nb_lcores, nb_ports_enabled, l2fwd_rx_queue_per_lcore,
         (unsigned)nb_queues_per_port,
         (unsigned)(nb_ports_enabled * nb_queues_per_port));

  /* Enumerate enabled lcores */
  unsigned enabled_lcores[RTE_MAX_LCORE];
  unsigned enabled_lcores_cnt = 0;
  RTE_LCORE_FOREACH(lcore_id) {
    if (rte_lcore_is_enabled(lcore_id))
      enabled_lcores[enabled_lcores_cnt++] = lcore_id;
  }
  if (enabled_lcores_cnt == 0)
    rte_exit(EXIT_FAILURE, "No enabled lcores after enumeration\n");

  /* Init tx queue owner map for accurate dropped stats attribution.
   * tx_queue_owner[port][q] = lcore id that transmits on (port,q).
   */
  memset(tx_queue_owner, 0xFF, sizeof(tx_queue_owner));

  /* Assign (port,queue) pairs to lcores.
   * Strategy: global round-robin over enabled lcores while keeping each lcore
   * under the -q limit (l2fwd_rx_queue_per_lcore).
   */
  unsigned int pair_idx = 0;
  unsigned int per_lcore_pairs[RTE_MAX_LCORE];
  memset(per_lcore_pairs, 0, sizeof(per_lcore_pairs));

  RTE_ETH_FOREACH_DEV(portid) {
    if ((l2fwd_enabled_port_mask & (1u << portid)) == 0)
      continue;

    const uint16_t dst_port = l2fwd_dst_ports[portid];

    for (uint16_t q = 0; q < nb_queues_per_port; q++) {
      /* Pick next lcore with remaining capacity */
      unsigned int tries = 0;
      unsigned owner_lcore = enabled_lcores[pair_idx % enabled_lcores_cnt];
      while (per_lcore_pairs[owner_lcore] >= l2fwd_rx_queue_per_lcore) {
        pair_idx++;
        owner_lcore = enabled_lcores[pair_idx % enabled_lcores_cnt];
        if (++tries > enabled_lcores_cnt) {
          rte_exit(EXIT_FAILURE,
                   "Not enough lcore capacity for mapping: ports=%u queues/port=%u lcores=%u -q=%u\n",
                   nb_ports_enabled, (unsigned)nb_queues_per_port, nb_lcores,
                   l2fwd_rx_queue_per_lcore);
        }
      }

      qconf = &lcore_queue_conf[owner_lcore];

      if (qconf->n_rx_queue >= MAX_RX_QUEUE_PER_LCORE)
        rte_exit(EXIT_FAILURE, "lcore %u: exceeded MAX_RX_QUEUE_PER_LCORE\n", owner_lcore);

      qconf->rx_queue_list[qconf->n_rx_queue].port_id = portid;
      qconf->rx_queue_list[qconf->n_rx_queue].queue_id = q;
      qconf->n_rx_queue++;

      per_lcore_pairs[owner_lcore]++;

      /* This lcore will transmit to dst_port on queue q when forwarding packets from portid:q */
      if (dst_port < RTE_MAX_ETHPORTS && q < MAX_TX_QUEUE_PER_PORT) {
        if (tx_queue_owner[dst_port][q] != (unsigned)0xFFFFFFFF &&
            tx_queue_owner[dst_port][q] != owner_lcore) {
          printf("Warning: (port=%u, txq=%u) already owned by lcore %u, now also by lcore %u\n",
                 (unsigned)dst_port, (unsigned)q,
                 tx_queue_owner[dst_port][q], owner_lcore);
          /* Keep first owner to avoid churn in stats callback. */
        } else {
          tx_queue_owner[dst_port][q] = owner_lcore;
        }
      }

      printf("Lcore %u: RX (port=%u, queue=%u) -> dst_port=%u\n",
             owner_lcore, portid, q, (unsigned)dst_port);

      pair_idx++;
    }
  }

  /* Size mbuf pool based on actual number of configured RX/TX queues.
 * Each RX descriptor needs one mbuf at queue start; if multiqueue is enabled,
 * nb_ports*(nb_rxd+...) is not enough and i40e/ixgbe will fail with ENOMEM.
 */
{
  const uint32_t nb_ports_for_pool = nb_ports_enabled ? nb_ports_enabled : nb_ports;
  const uint32_t nb_rxq_total = nb_ports_for_pool * (uint32_t)nb_queues_per_port;
  const uint32_t nb_txq_total = nb_ports_for_pool * (uint32_t)nb_queues_per_port;

  const uint32_t min_rx_mbufs = nb_rxq_total * (uint32_t)nb_rxd;
  const uint32_t min_tx_mbufs = nb_txq_total * (uint32_t)nb_txd;

  nb_mbufs = min_rx_mbufs + min_tx_mbufs +
            nb_rxq_total * (uint32_t)MAX_PKT_BURST +
            (uint32_t)nb_lcores * (uint32_t)MEMPOOL_CACHE_SIZE;

  nb_mbufs = RTE_MAX(nb_mbufs, 8192U);

  printf("Mempool sizing: ports=%u, queues/port=%u, rxq_total=%u, txq_total=%u, nb_rxd=%u, nb_txd=%u => nb_mbufs=%u",
         (unsigned)nb_ports_for_pool, (unsigned)nb_queues_per_port,
         (unsigned)nb_rxq_total, (unsigned)nb_txq_total,
         (unsigned)nb_rxd, (unsigned)nb_txd, (unsigned)nb_mbufs);
}


  /* Create the mbuf pool */
  printf("Creating mbuf pool '%s' [%u mbufs] ...\n", "mbuf_pool", nb_mbufs);
  printf("mbuf_size: %u\n", RTE_MBUF_DEFAULT_BUF_SIZE);
  l2fwd_pktmbuf_pool = rte_pktmbuf_pool_create("mbuf_pool", nb_mbufs,
                                               MEMPOOL_CACHE_SIZE, 0,
                                               RTE_MBUF_DEFAULT_BUF_SIZE,
                                               rte_socket_id());
  if (l2fwd_pktmbuf_pool == NULL)
    rte_exit(EXIT_FAILURE, "Cannot init mbuf pool\n");

  /* Initialise each port */
  RTE_ETH_FOREACH_DEV(portid) {
    struct rte_eth_rxconf rxq_conf;
    struct rte_eth_txconf txq_conf;
    struct rte_eth_conf local_port_conf = port_conf;
    struct rte_eth_dev_info dev_info;

    if ((l2fwd_enabled_port_mask & (1u << portid)) == 0) {
      printf("Skipping disabled port %u\n", portid);
      continue;
    }
    nb_ports_available++;

    printf("Initializing port %u... ", portid);
    fflush(stdout);

    ret = rte_eth_dev_info_get(portid, &dev_info);
    if (ret != 0)
      rte_exit(EXIT_FAILURE,
               "Error during getting device (port %u) info: %s\n",
               portid, strerror(-ret));

    /* Adjust RSS config based on device capabilities. */
    if (nb_queues_per_port == 1 || dev_info.flow_type_rss_offloads == 0) {
      local_port_conf.rxmode.mq_mode = RTE_ETH_MQ_RX_NONE;
      local_port_conf.rx_adv_conf.rss_conf.rss_hf = 0;
    } else {
      local_port_conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
      local_port_conf.rx_adv_conf.rss_conf.rss_hf &= dev_info.flow_type_rss_offloads;
      if (local_port_conf.rx_adv_conf.rss_conf.rss_hf == 0) {
        /* Fallback: at least enable something supported, or disable RSS. */
        local_port_conf.rxmode.mq_mode = RTE_ETH_MQ_RX_NONE;
      }
    }

    if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE)
      local_port_conf.txmode.offloads |= RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE;

    /* Configure the number of queues for a port. */
    ret = rte_eth_dev_configure(portid, nb_queues_per_port, nb_queues_per_port, &local_port_conf);
    if (ret < 0)
      rte_exit(EXIT_FAILURE,
               "Cannot configure device: err=%d, port=%u\n",
               ret, portid);

    ret = rte_eth_dev_adjust_nb_rx_tx_desc(portid, &nb_rxd, &nb_txd);
    if (ret < 0)
      rte_exit(EXIT_FAILURE,
               "Cannot adjust number of descriptors: err=%d, port=%u\n",
               ret, portid);

    ret = rte_eth_macaddr_get(portid, &l2fwd_ports_eth_addr[portid]);
    if (ret < 0)
      rte_exit(EXIT_FAILURE,
               "Cannot get MAC address: err=%d, port=%u\n",
               ret, portid);

    /* Setup RX/TX queues */
    rxq_conf = dev_info.default_rxconf;
    rxq_conf.offloads = local_port_conf.rxmode.offloads;

    txq_conf = dev_info.default_txconf;
    txq_conf.offloads = local_port_conf.txmode.offloads;

    for (uint16_t q = 0; q < nb_queues_per_port; q++) {
      ret = rte_eth_rx_queue_setup(portid, q, nb_rxd,
                                   rte_eth_dev_socket_id(portid),
                                   &rxq_conf,
                                   l2fwd_pktmbuf_pool);
      if (ret < 0)
        rte_exit(EXIT_FAILURE,
                 "rte_eth_rx_queue_setup:err=%d, port=%u queue=%u\n",
                 ret, portid, q);

      ret = rte_eth_tx_queue_setup(portid, q, nb_txd,
                                   rte_eth_dev_socket_id(portid),
                                   &txq_conf);
      if (ret < 0)
        rte_exit(EXIT_FAILURE,
                 "rte_eth_tx_queue_setup:err=%d, port=%u queue=%u\n",
                 ret, portid, q);

      /* Initialize TX buffer for (port,queue). */
      char name[64];
      snprintf(name, sizeof(name), "tx_buffer_%u_%u", portid, q);

      tx_buffer[portid][q] = rte_zmalloc_socket(name,
                                                RTE_ETH_TX_BUFFER_SIZE(MAX_PKT_BURST),
                                                0,
                                                rte_eth_dev_socket_id(portid));
      if (tx_buffer[portid][q] == NULL)
        rte_exit(EXIT_FAILURE,
                 "Cannot allocate buffer for tx on port %u queue %u\n",
                 portid, q);

      rte_eth_tx_buffer_init(tx_buffer[portid][q], MAX_PKT_BURST);

      /* dropped counter pointer: use the lcore that owns this queue id */
      unsigned owner_lcore = tx_queue_owner[portid][q];
      if (owner_lcore == (unsigned)0xFFFFFFFF || !rte_lcore_is_enabled(owner_lcore)) {
        /* Avoid rte_get_master_lcore/rte_get_main_lcore version mismatch; during init we run on main lcore. */
        owner_lcore = rte_lcore_id();
      }
      ret = rte_eth_tx_buffer_set_err_callback(tx_buffer[portid][q],
                                               rte_eth_tx_buffer_count_callback,
                                               &lcore_statistics[owner_lcore].port[portid].dropped);
      if (ret < 0)
        rte_exit(EXIT_FAILURE,
                 "Cannot set error callback for tx buffer on port %u queue %u\n",
                 portid, q);
    }

    ret = rte_eth_dev_set_ptypes(portid, RTE_PTYPE_UNKNOWN, NULL, 0);
    if (ret < 0)
      printf("Port %u, Failed to disable Ptype parsing\n", portid);

    /* Start device */
    ret = rte_eth_dev_start(portid);
    if (ret < 0)
      rte_exit(EXIT_FAILURE, "rte_eth_dev_start:err=%d, port=%u\n", ret, portid);

    printf("done:\n");

    if (promiscuous_on) {
      ret = rte_eth_promiscuous_enable(portid);
      if (ret != 0)
        rte_exit(EXIT_FAILURE,
                 "rte_eth_promiscuous_enable:err=%s, port=%u\n",
                 rte_strerror(-ret), portid);
    }

    printf("Port %u, MAC address: " RTE_ETHER_ADDR_PRT_FMT "\n\n",
           portid,
           RTE_ETHER_ADDR_BYTES(&l2fwd_ports_eth_addr[portid]));
  }

  if (!nb_ports_available) {
    rte_exit(EXIT_FAILURE,
             "All available ports are disabled. Please set portmask.\n");
  }

  check_all_ports_link_status(l2fwd_enabled_port_mask);

  /* launch per-lcore loop on every lcore */
  ret = 0;
  rte_eal_mp_remote_launch(l2fwd_launch_one_lcore, NULL, CALL_MAIN);
  RTE_LCORE_FOREACH_WORKER(lcore_id) {
    if (rte_eal_wait_lcore(lcore_id) < 0) {
      ret = -1;
      break;
    }
  }

  RTE_ETH_FOREACH_DEV(portid) {
    if ((l2fwd_enabled_port_mask & (1u << portid)) == 0)
      continue;

    printf("Closing port %d...", portid);
    ret = rte_eth_dev_stop(portid);
    if (ret != 0)
      printf("rte_eth_dev_stop: err=%d, port=%d\n", ret, portid);
    rte_eth_dev_close(portid);
    printf(" Done\n");
  }

  /* clean up the EAL */
  rte_eal_cleanup();
  printf("Bye...\n");

  return ret;
}
