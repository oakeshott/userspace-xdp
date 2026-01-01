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
#include <xdp-runtime.h>
#include <rte_spinlock.h>
#include <signal.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>

volatile sig_atomic_t force_quit = 0;   /* static を外してもOK（使うなら） */
static volatile sig_atomic_t quit_msg_once = 0;

/* ---- robust Ctrl-C handling (multi-thread safe) ----
 * Block SIGINT/SIGTERM in all threads and use a dedicated sigwait thread.
 * This avoids "Ctrl-Cが効かない" issues when worker threads mask signals.
 */
static sigset_t g_sigset;
static pthread_t g_sig_thread;
/* forward decl (used by signal_wait_thread) */
static void signal_handler(int signum);
static void *signal_wait_thread(__rte_unused void *arg)
{
    int sig = 0;
    /* sigwait expects signals in the set are blocked in this thread */
    if (sigwait(&g_sigset, &sig) == 0) {
        signal_handler(sig);
    }
    return NULL;
}
/* --------------------------------------------------- */


#define DEBUG_OUTPUT 0

#ifdef DEBUG_PRINT
#undef DEBUG_PRINT
#endif
#define DEBUG_PRINT(fmt, ...) \
  do { if (DEBUG_OUTPUT) fprintf(stderr, fmt, ##__VA_ARGS__); } while (0)
/* static volatile bool force_quit; */

static rte_spinlock_t ebpf_run_lock;
/* MAC updating enabled by default */
static int mac_updating = 1;

/* Ports set in promiscuous mode off by default. */
static int promiscuous_on;

#define RTE_LOGTYPE_L2FWD RTE_LOGTYPE_USER1

#define MAX_PKT_BURST 32
#define BURST_TX_DRAIN_US 100 /* TX drain every ~100us */
#define MEMPOOL_CACHE_SIZE 256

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

/* Requested number of RX/TX queues per port (0 = auto) */
static unsigned int l2fwd_rx_queue_per_lcore = 0;

#define MAX_RX_QUEUE_PER_LCORE 16
#define MAX_TX_QUEUE_PER_PORT 16

/* (port,queue) list polled by each lcore */
struct lcore_rx_queue {
  uint16_t port_id;
  uint16_t queue_id;
  uint16_t dst_port;
  struct rte_eth_dev_tx_buffer *tx_buffer; /* per-(dst_port,queue) buffer on this lcore */
} __rte_cache_aligned;


struct lcore_queue_conf {
    uint16_t port_id;      /* 対象IF */
    uint16_t rx_queue_id;  /* このlcoreが担当するRX queue */
    uint16_t tx_port_id;   /* 送信先port */
    uint16_t tx_queue_id;  /* 通常 rx_queue_id と同じ */
    struct rte_eth_dev_tx_buffer *tx_buffer;
    int enabled;
} __rte_cache_aligned;

static struct lcore_queue_conf lcore_queue_conf[RTE_MAX_LCORE];

static struct lcore_queue_conf lcore_queue_conf[RTE_MAX_LCORE];

/* queues per port (decided in main) */
static uint16_t l2fwd_nb_queues = 1;
static struct rte_eth_conf port_conf = {
  .txmode = {
    .mq_mode = RTE_ETH_MQ_TX_NONE,
  },
};

struct rte_mempool * l2fwd_pktmbuf_pool = NULL;

/* Per-port statistics struct */
struct l2fwd_port_statistics {
  uint64_t tx;
  uint64_t rx;
  uint64_t dropped;
  uint64_t xdp_pass;
  uint64_t xdp_drop;
} __rte_cache_aligned;
struct l2fwd_port_statistics port_statistics[RTE_MAX_ETHPORTS];

static void
l2fwd_init_lcore_tx_buffers(void)
{
    unsigned lcore_id;

    RTE_LCORE_FOREACH(lcore_id) {
        struct lcore_queue_conf *qconf = &lcore_queue_conf[lcore_id];
        if (!qconf->enabled)
            continue;

        uint16_t dst_port = qconf->tx_port_id;

        qconf->tx_buffer = rte_zmalloc_socket("tx_buffer",
            RTE_ETH_TX_BUFFER_SIZE(MAX_PKT_BURST), 0,
            rte_eth_dev_socket_id(dst_port));
        if (qconf->tx_buffer == NULL)
            rte_exit(EXIT_FAILURE,
                     "Cannot allocate tx buffer (lcore=%u dst_port=%u q=%u)\n",
                     lcore_id, dst_port, qconf->tx_queue_id);

        rte_eth_tx_buffer_init(qconf->tx_buffer, MAX_PKT_BURST);
        rte_eth_tx_buffer_set_err_callback(qconf->tx_buffer,
            rte_eth_tx_buffer_count_callback,
            &port_statistics[dst_port].dropped);
    }
}

#define MAX_TIMER_PERIOD 86400 /* 1 day max */
/* A tsc-based timer responsible for triggering statistics printout */
static uint64_t timer_period = 10; /* default period is 10 seconds */

/* Print out statistics on packets dropped */
  static void
print_stats(void)
{
  uint64_t total_packets_dropped, total_packets_tx, total_packets_rx;
  uint64_t total_xdp_pass, total_xdp_drop;
  unsigned portid;

  total_packets_dropped = 0;
  total_packets_tx = 0;
  total_packets_rx = 0;
  total_xdp_pass = 0;
  total_xdp_drop = 0;

  const char clr[] = { 27, '[', '2', 'J', '\0' };
  const char topLeft[] = { 27, '[', '1', ';', '1', 'H','\0' };

  /* Clear screen and move to top left */
  printf("%s%s", clr, topLeft);

  printf("\nPort statistics ====================================");

  for (portid = 0; portid < RTE_MAX_ETHPORTS; portid++) {
    /* skip disabled ports */
    if ((l2fwd_enabled_port_mask & (1 << portid)) == 0)
      continue;
    printf("\nStatistics for port %u ------------------------------"
        "\nPackets sent: %24"PRIu64
        "\nPackets received: %20"PRIu64
        "\nPackets dropped: %21"PRIu64,
        portid,
        port_statistics[portid].tx,
        port_statistics[portid].rx,
        port_statistics[portid].dropped);
    printf("\nXDP pass: %30"PRIu64
        "\nXDP drop: %30"PRIu64,
        port_statistics[portid].xdp_pass,
        port_statistics[portid].xdp_drop);

    total_packets_dropped += port_statistics[portid].dropped;
    total_packets_tx += port_statistics[portid].tx;
    total_packets_rx += port_statistics[portid].rx;
    total_xdp_pass += port_statistics[portid].xdp_pass;
    total_xdp_drop += port_statistics[portid].xdp_drop;
  }
  printf("\nAggregate statistics ==============================="
      "\nTotal packets sent: %18"PRIu64
      "\nTotal packets received: %14"PRIu64
      "\nTotal packets dropped: %15"PRIu64,
      total_packets_tx,
      total_packets_rx,
      total_packets_dropped);
  printf("\nTotal XDP pass: %24"PRIu64
      "\nTotal XDP drop: %24"PRIu64,
      total_xdp_pass,
      total_xdp_drop);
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

/* Simple forward. 8< */
  static void
l2fwd_simple_forward(struct rte_mbuf *m, unsigned portid, uint16_t rx_queue_id)
{
  unsigned dst_port = l2fwd_dst_ports[portid];
  int sent;
  struct rte_eth_dev_tx_buffer *buffer;

  // dst_port = l2fwd_dst_ports[portid];

  // if (mac_updating)
  // 	l2fwd_mac_updating(m, dst_port);
  if (!m)
  {
    printf("skip empty packet\\n");
    return;
  }

  /* eBPF/XDP programs expect a contiguous packet buffer */
  if (unlikely(!rte_pktmbuf_is_contiguous(m))) {
    if (rte_pktmbuf_linearize(m) < 0) {
      __atomic_fetch_add(&port_statistics[portid].dropped, 1, __ATOMIC_RELAXED);
      rte_pktmbuf_free(m);
      return;
    }
  }

  unsigned char *payload = rte_pktmbuf_mtod(m, unsigned char *);
  struct rte_ether_hdr *hdr = (struct rte_ether_hdr *)payload;

  // swap_src_dst_mac(payload);
  uint64_t bpf_ret = 0;
  struct xdp_md_userspace data = {0};
  /* XDP context in userspace expects these fields to be valid */
  data.data = (uint64_t)(uintptr_t)payload;
  data.data_end = data.data + rte_pktmbuf_pkt_len(m);
  data.buffer_start = (uint64_t)(uintptr_t)m->buf_addr;
  data.buffer_end = (uint64_t)(uintptr_t)((char *)m->buf_addr + m->buf_len);
  data.ingress_ifindex = (uint32_t)portid;        /* DPDK port id (not kernel ifindex) */
  data.egress_ifindex  = (uint32_t)dst_port;      /* best-effort */
  data.rx_queue_index  = (uint32_t)rx_queue_id;
  DEBUG_PRINT("\n\nreceived packet, send data to eBPF module %"PRIu64" len: %d ifindex: %u rx_queue=%u\n", (uint64_t)data.data, m->data_len, portid, rx_queue_id);

  /* FIXME: Start your logic from here */
  /* rte_spinlock_lock(&ebpf_run_lock); */
  ebpf_module_run_at_handler(&data, sizeof(data), &bpf_ret);
  /* rte_spinlock_unlock(&ebpf_run_lock); */
  switch (bpf_ret)
  {
    case XDP_DROP:
      // drop and unhandle the packet
      /* port_statistics[dst_port].xdp_drop++; */
      rte_pktmbuf_free(m);
      __atomic_fetch_add(&port_statistics[portid].xdp_drop, 1, __ATOMIC_RELAXED);
      return;
    case XDP_TX:
      DEBUG_PRINT("send packet to dpdk_out\n");
      // give them for tx
      rte_pktmbuf_free(m);
      break;
    case XDP_PASS:
      // drop and unhandle the packet
      /* port_statistics[dst_port].xdp_pass++; */
      __atomic_fetch_add(&port_statistics[portid].xdp_pass, 1, __ATOMIC_RELAXED);
      rte_pktmbuf_free(m);
      return;
    case XDP_REDIRECT:
      // give them for redirect
      rte_pktmbuf_free(m);
      break;
    default:
      rte_pktmbuf_free(m);
      return;
  }

  /* buffer = tx_buffer[dst_port]; */
  /* sent = rte_eth_tx_buffer(dst_port, 0, buffer, m); */
  /* if (sent) */
  /* 	port_statistics[dst_port].tx += sent; */
}
/* >8 End of simple forward. */

static void
assign_workers_per_rx_queue(uint16_t target_port,
                            uint16_t tx_port,
                            uint16_t nb_queues)
{
    unsigned lc;
    unsigned workers[RTE_MAX_LCORE];
    unsigned nw = 0;

    /* worker一覧 */
    RTE_LCORE_FOREACH_WORKER(lc) {
        workers[nw++] = lc;
        lcore_queue_conf[lc].enabled = 0;   /* ←ここが lcore_queue_conf */
    }
    if (nw == 0)
        rte_exit(EXIT_FAILURE, "No worker lcores enabled. Use -l/-c.\n");

    if (nb_queues > nw)
        rte_exit(EXIT_FAILURE,
                 "Need >= %u worker lcores for %u RX queues\n",
                 nb_queues, nb_queues);

    /* 1 queue -> 1 worker */
    for (uint16_t q = 0; q < nb_queues; q++) {
        unsigned lcore_id = workers[q];
        struct lcore_queue_conf *c = &lcore_queue_conf[lcore_id];

        c->port_id     = target_port;
        c->rx_queue_id = q;
        c->tx_port_id  = tx_port;
        c->tx_queue_id = q;
        c->enabled     = 1;
        c->tx_buffer   = NULL;
    }
}

static void
l2fwd_main_loop_worker(void)
{
    struct rte_mbuf *pkts_burst[MAX_PKT_BURST];
    struct rte_mbuf *m;
    int sent;
    unsigned lcore_id;

    uint64_t prev_tsc = 0, diff_tsc, cur_tsc, timer_tsc = 0;
    const uint64_t drain_tsc =
        (rte_get_tsc_hz() + US_PER_S - 1) / US_PER_S * BURST_TX_DRAIN_US;

    lcore_id = rte_lcore_id();
    struct lcore_queue_conf *qconf = &lcore_queue_conf[lcore_id];

    if (!qconf->enabled) {
        RTE_LOG(INFO, L2FWD, "worker lcore %u has nothing to do\n", lcore_id);
        return;
    }

    RTE_LOG(INFO, L2FWD,
            "enter worker loop: lcore=%u port=%u rxq=%u -> txport=%u txq=%u\n",
            lcore_id, qconf->port_id, qconf->rx_queue_id,
            qconf->tx_port_id, qconf->tx_queue_id);

    while (!force_quit) {
        cur_tsc  = rte_rdtsc();
        diff_tsc = cur_tsc - prev_tsc;

        if (unlikely(diff_tsc > drain_tsc)) {
            if (qconf->tx_buffer) {
                sent = rte_eth_tx_buffer_flush(qconf->tx_port_id,
                                               qconf->tx_queue_id,
                                               qconf->tx_buffer);
                if (sent)
                    port_statistics[qconf->tx_port_id].tx += sent;
            }

            if (timer_period > 0) {
                timer_tsc += diff_tsc;
                if (unlikely(timer_tsc >= timer_period)) {
                    if (lcore_id == rte_get_main_lcore())
                        print_stats();
                    timer_tsc = 0;
                }
            }
            prev_tsc = cur_tsc;
        }

        unsigned nb_rx = rte_eth_rx_burst(qconf->port_id, qconf->rx_queue_id,
                                          pkts_burst, MAX_PKT_BURST);
        if (unlikely(nb_rx == 0))
            continue;

        /* port_statistics[qconf->port_id].rx += nb_rx; */
        __atomic_fetch_add(&port_statistics[qconf->port_id].rx, nb_rx, __ATOMIC_RELAXED);

#ifdef PROCESS_BATCH_PACKET
        for (unsigned j = 0; j < nb_rx; j++) {
            m = pkts_burst[j];
            struct rte_ether_hdr *eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);
            swap_src_dst_mac(eth);
        }
        for (unsigned j = 0; j < nb_rx; j++) {
            m = pkts_burst[j];
            sent = rte_eth_tx_buffer(qconf->tx_port_id, qconf->tx_queue_id,
                                     qconf->tx_buffer, m);
            /* port_statistics[qconf->tx_port_id].tx += sent; */
            __atomic_fetch_add(&port_statistics[qconf->tx_port_id].tx, sent, __ATOMIC_RELAXED);
        }
#else
        for (unsigned j = 0; j < nb_rx; j++) {
            m = pkts_burst[j];
            rte_prefetch0(rte_pktmbuf_mtod(m, void *));
            l2fwd_simple_forward(m, qconf->port_id, qconf->rx_queue_id);
        }
#endif
    }

    if (qconf->tx_buffer) {
        sent = rte_eth_tx_buffer_flush(qconf->tx_port_id,
                                       qconf->tx_queue_id,
                                       qconf->tx_buffer);
        if (sent)
            __atomic_fetch_add(&port_statistics[qconf->tx_port_id].tx, sent, __ATOMIC_RELAXED);
            /* port_statistics[qconf->tx_port_id].tx += sent; */
    }
}

/* main processing loop */
static void
l2fwd_main_loop(void)
{
  l2fwd_main_loop_worker();
/*   struct rte_mbuf *pkts_burst[MAX_PKT_BURST]; */
/*   struct rte_mbuf *m; */
/*   int sent; */
/*   unsigned lcore_id; */
/*   uint64_t prev_tsc = 0, diff_tsc, cur_tsc, timer_tsc = 0; */
/*   const uint64_t drain_tsc = */
/*     (rte_get_tsc_hz() + US_PER_S - 1) / US_PER_S * BURST_TX_DRAIN_US; */
/*  */
/*   lcore_id = rte_lcore_id(); */
/*   struct lcore_queue_conf *qconf = &lcore_queue_conf[lcore_id]; */
/*  */
/*   if (qconf->n_rx_queue == 0) { */
/*     RTE_LOG(INFO, L2FWD, "lcore %u has nothing to do\n", lcore_id); */
/*     return; */
/*   } */
/*  */
/*   RTE_LOG(INFO, L2FWD, "entering main loop on lcore %u\n", lcore_id); */
/*   for (unsigned i = 0; i < qconf->n_rx_queue; i++) { */
/*     struct lcore_rx_queue *rq = &qconf->rx_queues[i]; */
/*     RTE_LOG(INFO, L2FWD, " -- lcoreid=%u port=%u rxq=%u -> txport=%u txq=%u\n", */
/*         lcore_id, rq->port_id, rq->queue_id, rq->dst_port, rq->queue_id); */
/*   } */
/*  */
/*   while (!force_quit) { */
/*     cur_tsc = rte_rdtsc(); */
/*     diff_tsc = cur_tsc - prev_tsc; */
/*  */
/*     if (unlikely(diff_tsc > drain_tsc)) { */
/*       for (unsigned i = 0; i < qconf->n_rx_queue; i++) { */
/*         struct lcore_rx_queue *rq = &qconf->rx_queues[i]; */
/*         if (!rq->tx_buffer) */
/*           continue; */
/*         sent = rte_eth_tx_buffer_flush(rq->dst_port, rq->queue_id, rq->tx_buffer); */
/*         if (sent) */
/*           port_statistics[rq->dst_port].tx += sent; */
/*       } */
/*  */
/*       if (timer_period > 0) { */
/*         timer_tsc += diff_tsc; */
/*         if (unlikely(timer_tsc >= timer_period)) { */
/*           if (lcore_id == rte_get_main_lcore()) { */
/*             print_stats(); */
/*             timer_tsc = 0; */
/*           } */
/*         } */
/*       } */
/*       prev_tsc = cur_tsc; */
/*     } */
/*     for (unsigned i = 0; i < qconf->n_rx_queue; i++) { */
/*       struct lcore_rx_queue *rq = &qconf->rx_queues[i]; */
/*       unsigned nb_rx = rte_eth_rx_burst(rq->port_id, rq->queue_id,pkts_burst, MAX_PKT_BURST); */
/*  */
/*       port_statistics[rq->port_id].rx += nb_rx; */
/*       #<{(| printf("%d\t%lu\n", rq->queue_id, port_statistics[rq->port_id].rx); |)}># */
/*  */
/*  */
/* #ifdef PROCESS_BATCH_PACKET */
/*       for (unsigned j = 0; j < nb_rx; j++) { */
/*         m = pkts_burst[j]; */
/*         struct rte_ether_hdr *eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr *); */
/*         swap_src_dst_mac(eth); */
/*       } */
/*       for (unsigned j = 0; j < nb_rx; j++) { */
/*         m = pkts_burst[j]; */
/*         sent = rte_eth_tx_buffer(rq->dst_port, rq->queue_id, rq->tx_buffer, m); */
/*         port_statistics[rq->dst_port].tx += sent; */
/*       } */
/* #else */
/*       for (unsigned j = 0; j < nb_rx; j++) { */
/*         m = pkts_burst[j]; */
/*         rte_prefetch0(rte_pktmbuf_mtod(m, void *)); */
/*         l2fwd_simple_forward(m, rq->port_id); */
/*       } */
/* #endif */
/*     } */
/*   } */
}

static int l2fwd_launch_one_lcore(__rte_unused void *dummy)
{
  printf("enter main loop on lcore=%u (main=%u)\n",
      rte_lcore_id(), rte_get_main_lcore());

  l2fwd_main_loop_worker();
  return 0;
}

static int worker_entry(__rte_unused void *arg)
{
    l2fwd_main_loop_worker();
    return 0;
}

/* display usage */
  static void
l2fwd_usage(const char *prgname)
{
  printf("%s [EAL options] -- -p PORTMASK [-P] [-q NQ]\n"
      "  -p PORTMASK: hexadecimal bitmask of ports to configure\n"
      "  -P : Enable promiscuous mode\n"
      "  -q NQ: number of queue (=ports) per lcore (default is 1)\n"
      "  -T PERIOD: statistics will be refreshed each PERIOD seconds (0 to disable, 10 default, 86400 maximum)\n"
      "  --no-mac-updating: Disable MAC addresses updating (enabled by default)\n"
      "      When enabled:\n"
      "       - The source MAC address is replaced by the TX port MAC address\n"
      "       - The destination MAC address is replaced by 02:00:00:00:00:TX_PORT_ID\n"
      "  --portmap: Configure forwarding port pair mapping\n"
      "	      Default: alternate port pairs\n\n",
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

  return pm;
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

    size = p0 - p;
    if (size >= sizeof(s))
      return -1;

    memcpy(s, p, size);
    s[size] = '\0';
    if (rte_strsplit(s, sizeof(s), str_fld,
          _NUM_FLD, ',') != _NUM_FLD)
      return -1;
    for (i = 0; i < _NUM_FLD; i++) {
      errno = 0;
      int_fld[i] = strtoul(str_fld[i], &end, 0);
      if (errno != 0 || end == str_fld[i] ||
          int_fld[i] >= RTE_MAX_ETHPORTS)
        return -1;
    }
    if (nb_port_pair_params >= RTE_MAX_ETHPORTS/2) {
      printf("exceeded max number of port pair params: %hu\n",
          nb_port_pair_params);
      return -1;
    }
    port_pair_params_array[nb_port_pair_params].port[0] =
      (uint16_t)int_fld[FLD_PORT1];
    port_pair_params_array[nb_port_pair_params].port[1] =
      (uint16_t)int_fld[FLD_PORT2];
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

  /* parse hexadecimal string */
  n = strtoul(q_arg, &end, 10);
  if ((q_arg[0] == '\0') || (end == NULL) || (*end != '\0'))
    return 0;
  if (n == 0)
    return 0;
  if (n > MAX_TX_QUEUE_PER_PORT)
    return 0;

  return n;
}

  static int
l2fwd_parse_timer_period(const char *q_arg)
{
  char *end = NULL;
  int n;

  /* parse number string */
  n = strtol(q_arg, &end, 10);
  if ((q_arg[0] == '\0') || (end == NULL) || (*end != '\0'))
    return -1;
  if (n >= MAX_TIMER_PERIOD)
    return -1;

  return n;
}

/* getopt short options: -p <mask>, -P, -q <queues>, -T <sec> */
static const char short_options[] = "p:Pq:T:";

#define CMD_LINE_OPT_NO_MAC_UPDATING "no-mac-updating"
#define CMD_LINE_OPT_PORTMAP_CONFIG "portmap"

enum {
  /* long options mapped to a short option */

  /* first long only option value must be >= 256, so that we won't
   * conflict with short options */
  CMD_LINE_OPT_NO_MAC_UPDATING_NUM = 256,
  CMD_LINE_OPT_PORTMAP_NUM,
};

static const struct option lgopts[] = {
  { CMD_LINE_OPT_NO_MAC_UPDATING, no_argument, 0,
    CMD_LINE_OPT_NO_MAC_UPDATING_NUM},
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

  while ((opt = getopt_long(argc, argvopt, short_options,
          lgopts, &option_index)) != EOF) {

    switch (opt) {
      /* portmask */
      case 'p':
        l2fwd_enabled_port_mask = l2fwd_parse_portmask(optarg);
        if (l2fwd_enabled_port_mask == 0) {
          printf("invalid portmask\n");
          l2fwd_usage(prgname);
          return -1;
        }
        break;
      case 'P':
        promiscuous_on = 1;
        break;

        /* nqueue */
      case 'q':
        l2fwd_rx_queue_per_lcore = l2fwd_parse_nqueue(optarg);
        if (l2fwd_rx_queue_per_lcore == 0) {
          printf("invalid queue number\n");
          l2fwd_usage(prgname);
          return -1;
        }
        break;

        /* timer period */
      case 'T':
        timer_secs = l2fwd_parse_timer_period(optarg);
        if (timer_secs < 0) {
          printf("invalid timer period\n");
          l2fwd_usage(prgname);
          return -1;
        }
        timer_period = timer_secs;
        break;

        /* long options */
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

    for (i = 0; i < NUM_PORTS; i++)  {
      portid = port_pair_params[index].port[i];
      if ((l2fwd_enabled_port_mask & (1 << portid)) == 0) {
        printf("port %u is not enabled in port mask\n",
            portid);
        return -1;
      }
      if (!rte_eth_dev_is_valid_port(portid)) {
        printf("port %u is not present on the board\n",
            portid);
        return -1;
      }

      port_pair_mask |= 1 << portid;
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
#define MAX_CHECK_TIME 90 /* 9s (90 * 100ms) in total */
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
      if ((port_mask & (1 << portid)) == 0)
        continue;
      memset(&link, 0, sizeof(link));
      ret = rte_eth_link_get_nowait(portid, &link);
      if (ret < 0) {
        all_ports_up = 0;
        if (print_flag == 1)
          printf("Port %u link get failed: %s\n",
              portid, rte_strerror(-ret));
        continue;
      }
      /* print link status if flag set */
      if (print_flag == 1) {
        rte_eth_link_to_str(link_status_text,
            sizeof(link_status_text), &link);
        printf("Port %d %s\n", portid,
            link_status_text);
        continue;
      }
      /* clear all_ports_up flag if any link down */
      if (link.link_status == RTE_ETH_LINK_DOWN) {
        all_ports_up = 0;
        break;
      }
    }
    /* after finally printing all link status, get out */
    if (print_flag == 1)
      break;

    if (all_ports_up == 0) {
      printf(".");
      fflush(stdout);
      rte_delay_ms(CHECK_INTERVAL);
    }

    /* set the print_flag if all ports up or timeout */
    if (all_ports_up == 1 || count == (MAX_CHECK_TIME - 1)) {
      print_flag = 1;
      printf("done\n");
    }
  }
}

/*   static void */
/* signal_handler(int signum) */
/* { */
/*   if (signum == SIGINT || signum == SIGTERM) { */
/*     printf("\n\nSignal %d received, preparing to exit...\n", */
/*         signum); */
/*     force_quit = true; */
/*   } */
/* } */
/*  */
static void
signal_handler(int signum)
{
    (void)signum;
    force_quit = 1;

    /* 何回も出ないように1回だけ（writeはsignal-safe） */
    if (!quit_msg_once) {
        quit_msg_once = 1;
        const char msg[] = "Signal received, preparing to exit...\n";
        write(STDERR_FILENO, msg, sizeof(msg) - 1);
    }
}
static int
any_enabled_worker_running(void)
{
    unsigned lc;
    RTE_LCORE_FOREACH_WORKER(lc) {
        /* enabled な worker だけ監視 */
        if (!lcore_queue_conf[lc].enabled)
            continue;

        /* RUNNING ならまだ動作中 */
        if (rte_eal_get_lcore_state(lc) == RUNNING)
            return 1;
    }
    return 0;
}

static void
l2fwd_stats_loop_main(void)
{
    /* -T 0 なら stats 無効（既存仕様に合わせる） */
    if (timer_period == 0)
        return;

    /* 最初に1回表示したいなら */
    print_stats();

    uint64_t last = rte_rdtsc();

    while (!force_quit) {
        /* worker が全員終わったら抜ける（異常終了含む） */
        if (!any_enabled_worker_running())
            break;

        uint64_t now = rte_rdtsc();
        if (now - last >= timer_period) {   /* timer_period は “cycles” */
            print_stats();
            last = now;
        }

        /* 忙ループ防止（好みで調整） */
        rte_delay_ms(100);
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
  unsigned lcore_id, rx_lcore_id;
  unsigned nb_ports_in_mask = 0;
  unsigned int nb_lcores = 0;
  unsigned int nb_mbufs;

  /* rte_spinlock_init(&ebpf_run_lock); */

  ebpf_module_init();
  printf("init eBPF runtime success\n");

  /* setup signal mask + sigwait thread BEFORE EAL init so lcore threads inherit the mask */
  sigemptyset(&g_sigset);
  sigaddset(&g_sigset, SIGINT);
  sigaddset(&g_sigset, SIGTERM);
  pthread_sigmask(SIG_BLOCK, &g_sigset, NULL);
  pthread_create(&g_sig_thread, NULL, (void *(*)(void *))signal_wait_thread, NULL);
  pthread_detach(g_sig_thread);

  /* Init EAL. 8< */
  ret = rte_eal_init(argc, argv);
  if (ret < 0)
    rte_exit(EXIT_FAILURE, "Invalid EAL arguments\n");
  argc -= ret;
  argv += ret;

  force_quit = false;

  /* parse application arguments (after the EAL ones) */
  ret = l2fwd_parse_args(argc, argv);
  if (ret < 0)
    rte_exit(EXIT_FAILURE, "Invalid L2FWD arguments\n");
  /* >8 End of init EAL. */

  printf("MAC updating %s\n", mac_updating ? "enabled" : "disabled");

  /* convert to number of cycles */
  timer_period *= rte_get_timer_hz();

  nb_ports = rte_eth_dev_count_avail();
  if (nb_ports == 0)
    rte_exit(EXIT_FAILURE, "No Ethernet ports - bye\n");

  if (port_pair_params != NULL) {
    if (check_port_pair_config() < 0)
      rte_exit(EXIT_FAILURE, "Invalid port pair config\n");
  }

  /* check port mask to possible port mask */
  if (l2fwd_enabled_port_mask & ~((1 << nb_ports) - 1))
    rte_exit(EXIT_FAILURE, "Invalid portmask; possible (0x%x)\n",
        (1 << nb_ports) - 1);

  /* Initialization of the driver. 8< */

  /* reset l2fwd_dst_ports */
  for (portid = 0; portid < RTE_MAX_ETHPORTS; portid++)
    l2fwd_dst_ports[portid] = 0;
  last_port = 0;

  /* populate destination port details */
  if (port_pair_params != NULL) {
    uint16_t idx, p;

    for (idx = 0; idx < (nb_port_pair_params << 1); idx++) {
      p = idx & 1;
      portid = port_pair_params[idx >> 1].port[p];
      l2fwd_dst_ports[portid] =
        port_pair_params[idx >> 1].port[p ^ 1];
    }
  } else {
    RTE_ETH_FOREACH_DEV(portid) {
      /* skip ports that are not enabled */
      if ((l2fwd_enabled_port_mask & (1 << portid)) == 0)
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
  /* >8 End of initialization of the driver. */

  /* Build enabled port list */
  uint16_t enabled_ports[RTE_MAX_ETHPORTS];
  uint16_t nb_enabled_ports = 0;

  RTE_ETH_FOREACH_DEV(portid) {
    if ((l2fwd_enabled_port_mask & (1 << portid)) == 0)
      continue;
    enabled_ports[nb_enabled_ports++] = portid;
  }
  if (nb_enabled_ports == 0)
    rte_exit(EXIT_FAILURE, "No ports enabled (check -p PORTMASK)\n");
  if (nb_enabled_ports > MAX_RX_QUEUE_PER_LCORE)
    rte_exit(EXIT_FAILURE, "Too many enabled ports (%u) for MAX_RX_QUEUE_PER_LCORE=%u\n",
        nb_enabled_ports, MAX_RX_QUEUE_PER_LCORE);

  /* Enumerate enabled lcores and clear their configs */
  unsigned lcore_ids[RTE_MAX_LCORE];
  unsigned nb_lcores_enabled = 0;

  RTE_LCORE_FOREACH(lcore_id) {
    /* lcore_queue_conf[lcore_id].n_rx_queue = 0; */
    lcore_ids[nb_lcores_enabled++] = lcore_id; /* include main lcore */
    lcore_queue_conf[lcore_id].enabled = 0;
    lcore_queue_conf[lcore_id].tx_buffer = NULL;
  }
  if (nb_lcores_enabled == 0)
    rte_exit(EXIT_FAILURE, "No available lcores\n");

  /* Decide number of RX/TX queues per port.
   * We use ONE lcore per queue-id (worker per RX queue). */
  uint16_t want_queues = (l2fwd_rx_queue_per_lcore == 0) ?
    (uint16_t)nb_lcores_enabled : (uint16_t)l2fwd_rx_queue_per_lcore;

  if (want_queues > nb_lcores_enabled)
    want_queues = (uint16_t)nb_lcores_enabled;

  /* Clamp by device capabilities across all enabled ports */
  uint16_t min_rxq = UINT16_MAX, min_txq = UINT16_MAX;
  struct rte_eth_dev_info di;

  for (uint16_t pi = 0; pi < nb_enabled_ports; pi++) {
    uint16_t p = enabled_ports[pi];
    ret = rte_eth_dev_info_get(p, &di);
    if (ret != 0)
      rte_exit(EXIT_FAILURE,
          "Error during getting device (port %u) info: %s\n",
          p, strerror(-ret));
    if (di.max_rx_queues < min_rxq) min_rxq = di.max_rx_queues;
    if (di.max_tx_queues < min_txq) min_txq = di.max_tx_queues;
  }

  l2fwd_nb_queues = want_queues;
  if (l2fwd_nb_queues > min_rxq) l2fwd_nb_queues = min_rxq;
  if (l2fwd_nb_queues > min_txq) l2fwd_nb_queues = min_txq;
  if (l2fwd_nb_queues > MAX_TX_QUEUE_PER_PORT) l2fwd_nb_queues = MAX_TX_QUEUE_PER_PORT;

  if (l2fwd_nb_queues == 0)
    rte_exit(EXIT_FAILURE, "Failed to choose a valid number of queues\n");

  nb_lcores = l2fwd_nb_queues;

  /* Map: queue-id -> one lcore, and that lcore polls (port,queue-id) for all ports */
  /* for (uint16_t qid = 0; qid < l2fwd_nb_queues; qid++) { */
  /*   unsigned target_lcore = lcore_ids[qid]; */
  /*   struct lcore_queue_conf *lc = &lcore_queue_conf[target_lcore]; */
  /*  */
  /*   for (uint16_t pi = 0; pi < nb_enabled_ports; pi++) { */
  /*     uint16_t p = enabled_ports[pi]; */
  /*     struct lcore_rx_queue *rq = &lc->rx_queues[lc->n_rx_queue++]; */
  /*  */
  /*     rq->port_id = p; */
  /*     rq->queue_id = qid; */
  /*     rq->dst_port = l2fwd_dst_ports[p]; */
  /*     rq->tx_buffer = NULL; */
  /*  */
  /*     printf("Lcore %u: RX (port=%u,q=%u) -> TX (port=%u,q=%u)\n", */
  /*         target_lcore, p, qid, rq->dst_port, qid); */
  /*   } */
  /* } */

  /* portmask内の先頭ポートを “特定IF” として使う（最小） */
  uint16_t target_port = RTE_MAX_ETHPORTS;
  RTE_ETH_FOREACH_DEV(portid) {
    if ((l2fwd_enabled_port_mask & (1ULL << portid)) == 0)
      continue;
    target_port = portid;
    break;
  }
  if (target_port == RTE_MAX_ETHPORTS)
    rte_exit(EXIT_FAILURE, "No port in portmask\n");

  uint16_t tx_port = l2fwd_dst_ports[target_port];


  nb_mbufs = RTE_MAX(nb_ports * (nb_rxd + nb_txd + MAX_PKT_BURST +
        nb_lcores * MEMPOOL_CACHE_SIZE), 8192U);

  /* Create the mbuf pool. 8< */
  printf("Creating mbuf pool '%s' [%u mbufs] ...\n",
      "mbuf_pool", nb_mbufs);
  printf("mbuf_size: %u\n", RTE_MBUF_DEFAULT_BUF_SIZE);
  l2fwd_pktmbuf_pool = rte_pktmbuf_pool_create("mbuf_pool", nb_mbufs,
      MEMPOOL_CACHE_SIZE, 0, RTE_MBUF_DEFAULT_BUF_SIZE,
      rte_socket_id());
  if (l2fwd_pktmbuf_pool == NULL)
    rte_exit(EXIT_FAILURE, "Cannot init mbuf pool\n");
  /* >8 End of create the mbuf pool. */

  /* initialize port stats */
  memset(&port_statistics, 0, sizeof(port_statistics));

  /* Initialise each port */
  RTE_ETH_FOREACH_DEV(portid) {
    struct rte_eth_rxconf rxq_conf;
    struct rte_eth_txconf txq_conf;
    struct rte_eth_conf local_port_conf = port_conf;
    struct rte_eth_dev_info dev_info;

    /* skip ports that are not enabled */
    if ((l2fwd_enabled_port_mask & (1 << portid)) == 0) {
      printf("Skipping disabled port %u\n", portid);
      continue;
    }
    nb_ports_available++;

    /* init port */
    printf("Initializing port %u... ", portid);
    fflush(stdout);

    ret = rte_eth_dev_info_get(portid, &dev_info);
    if (ret != 0)
      rte_exit(EXIT_FAILURE,
          "Error during getting device (port %u) info: %s\n",
          portid, strerror(-ret));

    if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE)
      local_port_conf.txmode.offloads |=
        RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE;
    /* Configure the number of queues for a port. */
    if (l2fwd_nb_queues > 1) {
      local_port_conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
      local_port_conf.rx_adv_conf.rss_conf.rss_key = NULL;
      local_port_conf.rx_adv_conf.rss_conf.rss_hf = dev_info.flow_type_rss_offloads;
      if (local_port_conf.rx_adv_conf.rss_conf.rss_hf == 0) {
        printf("Port %u: RSS not supported; traffic may not be distributed across queues.\n", portid);
        local_port_conf.rxmode.mq_mode = RTE_ETH_MQ_RX_NONE;
      }
    } else {
      local_port_conf.rxmode.mq_mode = RTE_ETH_MQ_RX_NONE;
    }

    ret = rte_eth_dev_configure(portid, l2fwd_nb_queues, l2fwd_nb_queues, &local_port_conf);
    if (ret < 0)
      rte_exit(EXIT_FAILURE, "Cannot configure device: err=%d, port=%u\n",
          ret, portid);
    /* >8 End of configuration of the number of queues for a port. */

    ret = rte_eth_dev_adjust_nb_rx_tx_desc(portid, &nb_rxd,
        &nb_txd);
    if (ret < 0)
      rte_exit(EXIT_FAILURE,
          "Cannot adjust number of descriptors: err=%d, port=%u\n",
          ret, portid);

    ret = rte_eth_macaddr_get(portid,
        &l2fwd_ports_eth_addr[portid]);
    if (ret < 0)
      rte_exit(EXIT_FAILURE,
          "Cannot get MAC address: err=%d, port=%u\n",
          ret, portid);

    /* init RX queues */
    fflush(stdout);
    rxq_conf = dev_info.default_rxconf;
    rxq_conf.offloads = local_port_conf.rxmode.offloads;
    for (uint16_t q = 0; q < l2fwd_nb_queues; q++) {
      /* RX queue setup. 8< */
      ret = rte_eth_rx_queue_setup(portid, q, nb_rxd,
          rte_eth_dev_socket_id(portid),
          &rxq_conf,
          l2fwd_pktmbuf_pool);
      if (ret < 0)
        rte_exit(EXIT_FAILURE, "rte_eth_rx_queue_setup:err=%d, port=%u q=%u\n",
            ret, portid, q);
      /* >8 End of RX queue setup. */
    }

    /* Init TX queues on each port. 8< */
    fflush(stdout);
    txq_conf = dev_info.default_txconf;
    txq_conf.offloads = local_port_conf.txmode.offloads;
    for (uint16_t q = 0; q < l2fwd_nb_queues; q++) {
      ret = rte_eth_tx_queue_setup(portid, q, nb_txd,
          rte_eth_dev_socket_id(portid),
          &txq_conf);
      if (ret < 0)
        rte_exit(EXIT_FAILURE, "rte_eth_tx_queue_setup:err=%d, port=%u q=%u\n",
            ret, portid, q);
    }
    /* >8 End of init TX queues on each port. */

    ret = rte_eth_dev_set_ptypes(portid, RTE_PTYPE_UNKNOWN, NULL,
        0);
    if (ret < 0)
      printf("Port %u, Failed to disable Ptype parsing\n",
          portid);
    /* Start device */
    ret = rte_eth_dev_start(portid);
    if (ret < 0)
      rte_exit(EXIT_FAILURE, "rte_eth_dev_start:err=%d, port=%u\n",
          ret, portid);

    printf("done: \n");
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

  /* Allocate per-lcore TX buffers after ports are started */
  unsigned lc;
  RTE_LCORE_FOREACH(lc) {
    lcore_queue_conf[lc].enabled = 0;
  }

  /* 例：portid=target_port の RX queue を worker に割当 */
  assign_workers_per_rx_queue(target_port, tx_port, l2fwd_nb_queues);

  /* tx_buffer を workerごとに確保 */
  l2fwd_init_lcore_tx_buffers();
  /* l2fwd_init_lcore_tx_buffers(); */

  ret = 0;
  /* launch per-lcore init on every lcore */
  /* rte_eal_mp_remote_launch(l2fwd_launch_one_lcore, NULL, CALL_MAIN); */
  /* RTE_LCORE_FOREACH_WORKER(lcore_id) { */
  /*   if (rte_eal_wait_lcore(lcore_id) < 0) { */
  /*     ret = -1; */
  /*     break; */
  /*   } */
  /* } */

  /* worker起動（enabledなlcoreだけ） */
  RTE_LCORE_FOREACH_WORKER(lc) {
    if (lcore_queue_conf[lc].enabled)
      rte_eal_remote_launch(l2fwd_launch_one_lcore, NULL, lc);
  }

  /* ★ main lcore で stats を定期実行 */
  l2fwd_stats_loop_main();

  /* worker を待つ */
  RTE_LCORE_FOREACH_WORKER(lc) {
    if (lcore_queue_conf[lc].enabled) {
      if (rte_eal_wait_lcore(lc) < 0)
        rte_exit(EXIT_FAILURE, "lcore %u exited with error\n", lc);
    }
  }

  /* RTE_LCORE_FOREACH_WORKER(lc) { */
  /*   if (lcore_queue_conf[lc].enabled) */
  /*     rte_eal_remote_launch(worker_entry, NULL, lc); */
  /* } */
  /*  */
  /* RTE_LCORE_FOREACH_WORKER(lc) { */
  /*   if (lcore_queue_conf[lc].enabled) */
  /*     if (rte_eal_wait_lcore(lc) < 0) { */
  /*       rte_exit(EXIT_FAILURE, "lcore %u exited with error\n", lc); */
  /*     } */
  /*     #<{(| rte_eal_wait_lcore(lc); |)}># */
  /* } */

  RTE_ETH_FOREACH_DEV(portid) {
    if ((l2fwd_enabled_port_mask & (1 << portid)) == 0)
      continue;
    printf("Closing port %d...", portid);
    ret = rte_eth_dev_stop(portid);
    if (ret != 0)
      printf("rte_eth_dev_stop: err=%d, port=%d\n",
          ret, portid);
    rte_eth_dev_close(portid);
    printf(" Done\n");
  }

  /* clean up the EAL */
  rte_eal_cleanup();
  printf("Bye...\n");

  return ret;
}


