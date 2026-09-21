#define _GNU_SOURCE

#include <libgen.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <locale.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <signal.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <errno.h>
#include <getopt.h>
#include <libmnl/libmnl.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/pkt_cls.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <xdp/xsk.h>
#include <bpf/libbpf.h>
#include <xdp/libxdp.h>
#include <time.h>
#include "xdpsock.h"

#include <xdp-runtime.h>
#ifndef SOL_XDP
#define SOL_XDP 283
#endif

/*
 * The number of frames per socket and the size of the frame shall always be a
 * power of two. This allows to quickly identify the owner (socket) of the frame
 * when frames are put back into the fill ring.
 * Every address in the UMEM area can be structured as follows:
 * | owner-id | frame-id | in-frame-offset |
 */
#define DEBUG_OUTPUT 0
#define FRAMES_PER_SOCKET_SHIFT 12
#define FRAMES_PER_SOCKET (1 << FRAMES_PER_SOCKET_SHIFT)  // 4096

#define DEFAULT_BIND_FLAGS (XDP_USE_NEED_WAKEUP)

#define POLL_TIMEOUT_MS 1000

static int benchmark_done;
static int opt_quiet;
static int opt_extra_stats;
static int opt_app_stats;
static char *opt_acl_path = "./acl.txt";

struct xsknf_config config;

#define IP_STRLEN 16
#define ACTION_STRLEN 5
#define PROTO_STRLEN 4

#define NSTATS 13
#define IS_EOP_DESC(options) (!((options) & XDP_PKT_CONTD))

static void __exit_with_error(int error, const char *file, const char *func,
    int line)
{
  fprintf(stderr, "%s:%s:%i: errno: %d/\"%s\"\n", file, func,
      line, error, strerror(error));

  xsknf_cleanup();

  exit(EXIT_FAILURE);
}

#define exit_with_error(error) __exit_with_error(error, __FILE__, __func__, __LINE__)

struct socket_stats_ps {
  /* Ring level stats */
  double rx_npkts;
  double tx_npkts;
  double rx_dropped_npkts;
  double rx_invalid_npkts;
  double tx_invalid_npkts;
  double rx_full_npkts;
  double rx_fill_empty_npkts;
  double tx_empty_npkts;

  /* Application level stats */
  double rx_empty_polls;
  double fill_fail_polls;
  double tx_wakeup_sendtos;
  double tx_trigger_sendtos;
  double opt_polls;
};

static unsigned long start_time;
static unsigned long prev_time;
struct xsknf_socket_stats
old_socket_stats[XSKNF_MAX_WORKERS][XSKNF_MAX_WORKERS];
static struct xdp_cpu_stats *old_xdp_stats;
static unsigned int old_xdp_stats_count;
unsigned long old_total_xdp = 0;

static inline unsigned long counter_delta(unsigned long current,
    unsigned long previous)
{
  /* Counters can restart when a socket/program is recreated. */
  return current >= previous ? current - previous : current;
}

static void compute_stats_per_second(struct xsknf_socket_stats *current,
    struct xsknf_socket_stats *prev, long dt,
    struct socket_stats_ps *stats_ps)
{
  unsigned long *curr_arr = (unsigned long *)current;
  unsigned long *prev_arr = (unsigned long *)prev;
  double *stats_ps_arr = (double *)stats_ps;

  if (dt <= 0) {
    memset(stats_ps, 0, sizeof(*stats_ps));
    return;
  }
  for (int i = 0; i < NSTATS; i++) {
    stats_ps_arr[i] = counter_delta(curr_arr[i], prev_arr[i]) *
      1000000000. / (double)dt;
  }
}

static void acc_stats(struct xsknf_socket_stats *acc,
    struct xsknf_socket_stats *stats)
{
  unsigned long *acc_arr = (unsigned long*)acc,
                *stats_arr = (unsigned long*)stats;

  for (int i = 0; i < NSTATS; i++) {
    acc_arr[i] += stats_arr[i];
  }
}

static void acc_stats_per_second(struct socket_stats_ps *acc,
    struct socket_stats_ps *stats)
{
  double *acc_arr = (double *)acc, *stats_arr = (double *)stats;

  for (int i = 0; i < NSTATS; i++) {
    acc_arr[i] += stats_arr[i];
  }
}

static unsigned long get_nsecs(void)
{
  struct timespec ts;

  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec * 1000000000UL + ts.tv_nsec;
}

static void print_socket_stats(struct xsknf_socket_stats *stats,
    struct socket_stats_ps *stats_ps, unsigned long dt,
    int extra_stats, int app_stats)
{
  char *fmt = "%-18s %'-14.0f %'-14lu\n";

  printf("%-14s %-14s %-14.2f\n", "pps", "pkts", dt / 1000000000.);
  printf(fmt, "rx", stats_ps->rx_npkts, stats->rx_npkts);
  printf(fmt, "tx", stats_ps->tx_npkts, stats->tx_npkts);

  if (extra_stats) {
    printf(fmt, "rx dropped", stats_ps->rx_dropped_npkts,
        stats->rx_dropped_npkts);
    printf(fmt, "rx invalid", stats_ps->rx_invalid_npkts,
        stats->rx_invalid_npkts);
    printf(fmt, "tx invalid", stats_ps->tx_invalid_npkts,
        stats->tx_invalid_npkts);
    printf(fmt, "rx queue full", stats_ps->rx_full_npkts,
        stats->rx_full_npkts);
    printf(fmt, "fill ring empty", stats_ps->rx_fill_empty_npkts,
        stats->rx_fill_empty_npkts);
    printf(fmt, "tx ring empty", stats_ps->tx_empty_npkts,
        stats->tx_empty_npkts);
  }

  if (app_stats) {
    printf("%-18s %-14s %-14s\n", "", "calls/s", "count");
    printf(fmt, "rx empty polls", stats_ps->rx_empty_polls,
        stats->rx_empty_polls);
    printf(fmt, "fill fail polls", stats_ps->fill_fail_polls,
        stats->fill_fail_polls);
    printf(fmt, "tx wakeup sendtos", stats_ps->tx_wakeup_sendtos,
        stats->tx_wakeup_sendtos);
    printf(fmt, "tx trigger sendtos", stats_ps->tx_trigger_sendtos,
        stats->tx_trigger_sendtos);
    printf(fmt, "opt polls", stats_ps->opt_polls,
        stats->opt_polls);
  }
}

void init_stats()
{
  start_time = get_nsecs();
  prev_time = start_time;
}

void dump_stats(struct xsknf_config config, struct bpf_object *obj, int extra_stats, int app_stats)
{
  unsigned long now = get_nsecs();
  long dt = now - prev_time;
  struct xsknf_socket_stats stats, total = {0};
  struct socket_stats_ps stats_ps, total_ps = {0};
  char buff[256];
  unsigned long processing_count = 0;
  unsigned long processing_time_ns = 0;
  unsigned long latency_hist[LATENCY_BUCKET_COUNT] = {0};

  prev_time = now;

  if (config.working_mode & MODE_AF_XDP) {
    for (int i = 0; i < config.workers; i++) {
      for (int j = 0; j < config.num_interfaces; j++) {
        xsknf_get_socket_stats(i, j, &stats);
        compute_stats_per_second(&stats, &old_socket_stats[i][j],
            dt, &stats_ps);

        snprintf(buff, 256, " %s@wrk%d", config.interfaces[j], i);
        printf("\n%-19s", buff);

        print_socket_stats(&stats, &stats_ps, dt, extra_stats,
            app_stats);

        processing_count += counter_delta(stats.processing_count,
          old_socket_stats[i][j].processing_count);
        processing_time_ns += counter_delta(stats.processing_time_ns,
          old_socket_stats[i][j].processing_time_ns);
        for (int bucket = 0; bucket < LATENCY_BUCKET_COUNT; bucket++) {
          latency_hist[bucket] += counter_delta(stats.latency_hist[bucket],
            old_socket_stats[i][j].latency_hist[bucket]);
        }

        memcpy(&old_socket_stats[i][j], &stats,
            sizeof(struct xsknf_socket_stats));

        acc_stats(&total, &stats);
        acc_stats_per_second(&total_ps, &stats_ps);
      }
    }

    printf("\n%-19s", " TOTAL");
    print_socket_stats(&total, &total_ps, dt, extra_stats, app_stats);

    if (processing_count > 0) {
      unsigned long median_rank = (processing_count + 1) / 2;
      unsigned long p99_rank = (processing_count * 99 + 99) / 100;
      unsigned long cumulative = 0;
      unsigned long median_ns = 0;
      unsigned long p99_ns = 0;

      for (int bucket = 0; bucket < LATENCY_BUCKET_COUNT; bucket++) {
        cumulative += latency_hist[bucket];
        if (!median_ns && cumulative >= median_rank)
          median_ns = (unsigned long)(bucket + 1) * LATENCY_BUCKET_WIDTH_NS;
        if (cumulative >= p99_rank) {
          p99_ns = (unsigned long)(bucket + 1) * LATENCY_BUCKET_WIDTH_NS;
          break;
        }
      }
      printf("\n AF_XDP processing time (%lu packets)"
             "\n Average: %.2f ns"
             "\n Median: <=%lu ns"
             "\n P99: <=%lu ns\n",
             processing_count,
             (double)processing_time_ns / (double)processing_count,
             median_ns, p99_ns);
    }
  }

  if (config.working_mode & MODE_XDP) {
    int nr_cpus = libbpf_num_possible_cpus();
    unsigned long total_xdp = 0;
    double total_xdp_pps = 0;
    struct xdp_cpu_stats *values;
    uint64_t lookup_time;
    int i, map_fd, zero = 0;
    struct bpf_map *map;

    if (nr_cpus <= 0) {
      fprintf(stderr, "ERROR: cannot determine possible CPU count: %d\n",
          nr_cpus);
      return;
    }
    if (old_xdp_stats_count != (unsigned int)nr_cpus) {
      struct xdp_cpu_stats *new_stats = calloc((size_t)nr_cpus,
          sizeof(*new_stats));
      if (!new_stats) {
        fprintf(stderr, "ERROR: cannot allocate XDP CPU statistics\n");
        return;
      }
      free(old_xdp_stats);
      old_xdp_stats = new_stats;
      old_xdp_stats_count = (unsigned int)nr_cpus;
    }
    values = calloc((size_t)nr_cpus, sizeof(*values));
    if (!values) {
      fprintf(stderr, "ERROR: cannot allocate XDP lookup buffer\n");
      return;
    }

    if (!obj) {
      fprintf(stderr, "ERROR: no loaded XDP object\n");
      free(values);
      return;
    }
    map = bpf_object__find_map_by_name(obj, "xdp_stats");
    if (!map) {
      fprintf(stderr, "ERROR: no xdp_stats map found\n");
      free(values);
      return;
    }
    map_fd = bpf_map__fd(map);
    if (map_fd < 0) {
      fprintf(stderr, "ERROR: no xdp_stats map found: %s\n",
          strerror(map_fd));
      free(values);
      return;
    }

    if ((bpf_map_lookup_elem(map_fd, &zero, values)) != 0) {
      fprintf(stderr,
          "ERR: bpf_map_lookup_elem failed key:0x%X\n", zero);
      free(values);
      return;
    }

    /* Record and sum values from each CPU */
    for (int i = 0; i < nr_cpus; i++) {
      unsigned long rx_delta = counter_delta(values[i].rx_npkts,
          old_xdp_stats[i].rx_npkts);
      unsigned long tx_delta = counter_delta(values[i].tx_npkts,
          old_xdp_stats[i].tx_npkts);
      if (rx_delta > 0 || tx_delta > 0) {
        double rx_pps, tx_pps;

        rx_pps = rx_delta * 1000000000. / dt;
        total_xdp_pps += rx_pps;
        tx_pps = tx_delta * 1000000000. / dt;
        total_xdp += values[i].rx_npkts;

        snprintf(buff, 256, "\n XDP cpu%d", i);
        printf("%-18s %-14s %-14s %-14.2f\n", buff, "pps", "pkts",
            dt / 1000000000.);
        char *fmt = "%-18s %'-14.0f %'-14lu\n";
        printf(fmt, "rx", rx_pps, values[i].rx_npkts);
        printf(fmt, "tx", tx_pps, values[i].tx_npkts);

        old_xdp_stats[i] = values[i];
      }
    }

    /* printf("\n%-18s %-14s %-14s %-14.2f\n", " TOTAL XDP", "pps", "pkts", */
    /*     dt / 1000000000.); */
    /* char *fmt = "%-18s %'-14.0f %'-14lu\n"; */
    /* printf(fmt, "rx", total_xdp_pps, */
    /*     total_xdp > 0 ? total_xdp : old_total_xdp); */
    /* printf(fmt, "tx", 0.0, 0); */

    if (total_xdp > 0) {
      old_total_xdp = total_xdp;
    }
    free(values);
  }
}

void print_stats(struct xsknf_config *config, struct bpf_object *obj)
{
  unsigned long total_rx = 0;
  FILE *statsf = fopen("./stats.txt", "w");
  if (!statsf)
    exit_with_error(errno);

  if (config->working_mode == MODE_AF_XDP) {
    struct xsknf_socket_stats stats;

    for (int i = 0; i < config->workers; i++) {
      for (int j = 0; j < config->num_interfaces; j++) {
        xsknf_get_socket_stats(i, j, &stats);
        total_rx += stats.rx_npkts;
      }
    }

  } else if (config->working_mode & MODE_XDP) {
    int nr_cpus = libbpf_num_possible_cpus();
    struct xdp_cpu_stats *values;
    int i, xdp_stats, zero = 0;
    struct bpf_map *map;

    if (nr_cpus <= 0) {
      fclose(statsf);
      return;
    }
    values = calloc((size_t)nr_cpus, sizeof(*values));
    if (!values) {
      fclose(statsf);
      return;
    }
    if (!obj) {
      fprintf(stderr, "ERROR: no loaded XDP object\n");
      free(values);
      fclose(statsf);
      return;
    }
    map = bpf_object__find_map_by_name(obj, "xdp_stats");
    if (!map) {
      fprintf(stderr, "ERROR: no xdp_stats map found\n");
      free(values);
      fclose(statsf);
      return;
    }
    xdp_stats = bpf_map__fd(map);
    if (xdp_stats < 0) {
      fprintf(stderr, "ERROR: no xdp_stats map found: %s\n",
          strerror(xdp_stats));
      free(values);
      fclose(statsf);
      return;
    }

    if ((bpf_map_lookup_elem(xdp_stats, &zero, values)) != 0) {
      fprintf(stderr,
          "ERR: bpf_map_lookup_elem failed key:0x%X\n", zero);
      free(values);
      fclose(statsf);
      return;
    }

    for (int i = 0; i < nr_cpus; i++) {
      total_rx += values[i].rx_npkts;
    }
    free(values);
  }

  fprintf(statsf, "%lu\n", total_rx);

  fclose(statsf);
}

void hex_dump(void *pkt, size_t length)
{
  const unsigned char *address = (unsigned char *)pkt;
  const unsigned char *line = address;
  size_t line_size = 32;
  unsigned char c;
  char buf[32];
  int i = 0;

  printf("length = %zu\n", length);
  printf("%s | ", buf);
  while (length-- > 0) {
    printf("%02X ", *address++);
    if (!(++i % line_size) || (length == 0 && i % line_size)) {
      if (length == 0) {
        while (i++ % line_size)
          printf("__ ");
      }
      printf(" | ");	/* right close */
      while (line < address) {
        c = *line++;
        printf("%c", (c < 33 || c == 255) ? 0x2E : c);
      }
      printf("\n");
      if (length > 0)
        printf("%s | ", buf);
    }
  }
  printf("\n");
}

static size_t umem_bufsize;
static int stop_workers = 0;
static struct xsknf_config conf;
static struct xsknf_config default_conf = {
  .working_mode = MODE_AF_XDP,
  .xsk_frame_size = XSK_UMEM__DEFAULT_FRAME_SIZE,
  .batch_size = 64,
  .workers = 1,
  .xdp_flags = XDP_FLAGS_UPDATE_IF_NOEXIST
};

struct xsk_socket_info {
  struct worker *worker;
  struct xsk_socket *xsk;
  uint32_t bind_flags;
  void *buffer;
  struct xsk_ring_cons rx;
  struct xsk_ring_prod tx;
  struct xsk_ring_prod fq;
  struct xsk_ring_cons cq;
  struct xsknf_socket_stats stats;
  unsigned outstanding_tx;
};

struct worker {
  unsigned id;
  pthread_t thread;
  struct xsk_socket_info *xsks;
  struct xsk_umem *umem;
  void *buffer;
  struct xsk_umem *copy_umem;
  void *copy_buffer;
} __attribute__((aligned(64)));

static unsigned num_sockets;
static int *ifindexes;
static struct worker *workers;
static struct bpf_object *obj;
static int egress_ebpf_program = 0;
static int owner_shift;
pthread_mutex_t ebpf_mutex;

static int ebpf_process_packet(void *pkt, uint32_t len, int worker_idx,
    struct xsknf_socket_stats *stats)
{

	DEBUG_PRINT("\nreceived packet %p, len %d\n", pkt, len);
	/* printf("\nreceived packet %p, len %d, wrk_idx %d\n", pkt, len, worker_idx); */

	uint64_t bpf_ret = 0;
	unsigned long processing_start_ns = get_nsecs();
	struct xdp_md_userspace data;
	data.data = (uintptr_t)pkt;
	data.data_end = data.data + len;
	data.buffer_start = data.data;
	data.buffer_end = data.data_end;
  data.rx_queue_index = worker_idx;
	// /* FIXME: Start your logic from here */
  ebpf_module_run_at_handler(&data, sizeof(data), &bpf_ret);
	unsigned long processing_time_ns = get_nsecs() - processing_start_ns;
	unsigned long bucket = processing_time_ns / LATENCY_BUCKET_WIDTH_NS;
	if (bucket >= LATENCY_BUCKET_COUNT)
		bucket = LATENCY_BUCKET_COUNT - 1;
	__atomic_add_fetch(&stats->processing_seq, 1, __ATOMIC_ACQ_REL);
	stats->processing_count++;
	stats->processing_time_ns += processing_time_ns;
	stats->latency_hist[bucket]++;
	__atomic_add_fetch(&stats->processing_seq, 1, __ATOMIC_RELEASE);
	// printf("bpf_ret: %lu rx_queue_id=%lu\n", bpf_ret, worker_idx);
	DEBUG_PRINT("bpf_ret: %lu\n", bpf_ret);
	switch (bpf_ret)
	{
	case XDP_DROP:
		// TODO
		return false;
	case XDP_PASS:
		// TODO
		return true;
	case XDP_TX:
		// continue sending packet out
		return true;
	case XDP_REDIRECT:
		// TODO
		return true;
	default:
		return false;
	}
}

static int xsk_get_xdp_stats(int fd, struct xsknf_socket_stats *stats)
{
  struct xdp_statistics xdp_stats;
  socklen_t optlen;
  int err;

  optlen = sizeof(stats);
  err = getsockopt(fd, SOL_XDP, XDP_STATISTICS, &xdp_stats, &optlen);
  if (err)
    return err;

  if (optlen == sizeof(struct xdp_statistics)) {
    stats->rx_dropped_npkts = xdp_stats.rx_dropped;
    stats->rx_invalid_npkts = xdp_stats.rx_invalid_descs;
    stats->tx_invalid_npkts = xdp_stats.tx_invalid_descs;
    stats->rx_full_npkts = xdp_stats.rx_ring_full;
    stats->rx_fill_empty_npkts = xdp_stats.rx_fill_ring_empty_descs;
    stats->tx_empty_npkts = xdp_stats.tx_ring_empty_descs;
    return 0;
  }

  return -EINVAL;
}

static void xsk_configure_socket(char *iface, unsigned queue,
    struct xsk_socket_info *xsk, unsigned umem_offset)
{
  struct xsk_socket_config cfg;
  int ret, sock_opt;
  uint32_t idx;

  cfg.rx_size = XSK_RING_CONS__DEFAULT_NUM_DESCS;
  cfg.tx_size = XSK_RING_PROD__DEFAULT_NUM_DESCS;
  if (conf.working_mode & MODE_XDP) {
    cfg.libbpf_flags = XSK_LIBBPF_FLAGS__INHIBIT_PROG_LOAD;
  } else {
    cfg.libbpf_flags = 0;
  }
  cfg.xdp_flags = conf.xdp_flags;
  cfg.bind_flags = xsk->bind_flags;

  struct xsk_umem *umem = xsk->bind_flags & XDP_COPY ?
    xsk->worker->copy_umem : xsk->worker->umem;

  ret = xsk_socket__create_shared(&xsk->xsk, iface, queue, umem, &xsk->rx,
      &xsk->tx, &xsk->fq, &xsk->cq, &cfg);
  if (ret)
    exit_with_error(-ret);

  /* Enable and configure busy poll */
  if (conf.busy_poll && !(xsk->bind_flags & XDP_COPY)) {
    sock_opt = 1;
    if (setsockopt(xsk_socket__fd(xsk->xsk), SOL_SOCKET, SO_PREFER_BUSY_POLL, (void *)&sock_opt, sizeof(sock_opt)) < 0)
      exit_with_error(errno);

    sock_opt = 20;
    if (setsockopt(xsk_socket__fd(xsk->xsk), SOL_SOCKET, SO_BUSY_POLL, (void *)&sock_opt, sizeof(sock_opt)) < 0)
      exit_with_error(errno);

    sock_opt = conf.batch_size;
    if (setsockopt(xsk_socket__fd(xsk->xsk), SOL_SOCKET, SO_BUSY_POLL_BUDGET, (void *)&sock_opt, sizeof(sock_opt)) < 0)
      exit_with_error(errno);
    printf("setup SO_PREFER_BUSY_POLL\n");
  }

  /* Populate the fill ring */
  ret = xsk_ring_prod__reserve(&xsk->fq, FRAMES_PER_SOCKET, &idx);
  if (ret != FRAMES_PER_SOCKET)
    exit_with_error(-ret);
  for (int i = 0; i < FRAMES_PER_SOCKET; i++) {
    *xsk_ring_prod__fill_addr(&xsk->fq, idx++) =
      (umem_offset + i) * conf.xsk_frame_size;
  }
  xsk_ring_prod__submit(&xsk->fq, FRAMES_PER_SOCKET);
}

static void enter_xsks_into_map(struct bpf_object *obj)
{
  struct bpf_map *map;
  int xsks_map;

  map = bpf_object__find_map_by_name(obj, "xsks_map");
  xsks_map = bpf_map__fd(map);
  if (xsks_map < 0) {
    fprintf(stderr, "WARNING: no xsks map found: %s\n", strerror(xsks_map));
    return;
  }

  for (int if_idx = 0; if_idx < conf.num_interfaces; if_idx++) {
    for (int wrk_idx = 0; wrk_idx < conf.workers; wrk_idx++) {
      int fd = xsk_socket__fd(workers[wrk_idx].xsks[if_idx].xsk);
      /* TODO: support multiple workers with multiple iterfaces */
      int key = wrk_idx;
      /* printf("map=%d, key=%d, fd=%d\n", xsks_map, key, fd); */

      if (bpf_map_update_elem(xsks_map, &key, &fd, 0)) {
        fprintf(stderr, "ERROR: bpf_map_update_elem %d\n", key);
        exit(EXIT_FAILURE);
      }
    }
  }
}

static void load_tc_programs(int fd)
{
  struct mnl_socket *nl;
  char buf[MNL_SOCKET_BUFFER_SIZE];
  struct nlmsghdr *nlh;
  struct tcmsg *tcm;
  int ret;
  uint32_t seq, portid;

  nl = mnl_socket_open(NETLINK_ROUTE);
  if (nl == NULL) {
    perror("mnl_socket_open");
    exit(EXIT_FAILURE);
  }

  if (mnl_socket_bind(nl, 0, MNL_SOCKET_AUTOPID) < 0) {
    perror("mnl_socket_bind");
    exit(EXIT_FAILURE);
  }
  portid = mnl_socket_get_portid(nl);

  for (int i = 0; i < conf.num_interfaces; i++) {
    /* Add (or replace) the clsact qdisc */
    nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type	= RTM_NEWQDISC;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE
      | NLM_F_ACK;
    nlh->nlmsg_seq = seq = time(NULL);

    tcm = mnl_nlmsg_put_extra_header(nlh, sizeof(struct tcmsg));
    tcm->tcm_family = AF_UNSPEC;
    tcm->tcm_ifindex = ifindexes[i];
    tcm->tcm_handle = TC_H_MAKE(TC_H_CLSACT, 0);
    tcm->tcm_parent = TC_H_CLSACT;
    mnl_attr_put(nlh, TCA_KIND, sizeof("clsact"), "clsact");

    if (mnl_socket_sendto(nl, nlh, nlh->nlmsg_len) < 0) {
      perror("mnl_socket_sendto");
      exit(EXIT_FAILURE);
    }

    ret = mnl_socket_recvfrom(nl, buf, sizeof(buf));
    if (ret < 0) {
      perror("mnl_socket_recvfrom");
      exit(EXIT_FAILURE);
    }

    ret = mnl_cb_run(buf, ret, seq, portid, NULL, NULL);
    if (ret < 0) {
      fprintf(stderr, "ERROR: failed to add clsact qdisc on %s: ",
          conf.interfaces[i]);
      perror(NULL);
      exit(EXIT_FAILURE);
    }

    /* Add (or replace) the eBPF filter on egress side of clsact qdisc */
    nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type	= RTM_NEWTFILTER;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE
      | NLM_F_ACK;
    nlh->nlmsg_seq = time(NULL);

    tcm = mnl_nlmsg_put_extra_header(nlh, sizeof(struct tcmsg));
    tcm->tcm_family = AF_UNSPEC;
    tcm->tcm_ifindex = ifindexes[i];
    tcm->tcm_handle = 1;
    tcm->tcm_parent = TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_EGRESS);
    uint32_t protocol = htons(ETH_P_ALL);
    uint32_t prio = 1;
    tcm->tcm_info = TC_H_MAKE(prio << 16, protocol);
    mnl_attr_put(nlh, TCA_KIND, sizeof("bpf"), "bpf");
    struct nlattr *opts = mnl_attr_nest_start(nlh, TCA_OPTIONS);
    mnl_attr_put_u32(nlh, TCA_BPF_FD, fd);
    mnl_attr_put_u32(nlh, TCA_BPF_FLAGS, TCA_BPF_FLAG_ACT_DIRECT);
    mnl_attr_nest_end(nlh, opts);

    if (mnl_socket_sendto(nl, nlh, nlh->nlmsg_len) < 0) {
      perror("mnl_socket_sendto");
      exit(EXIT_FAILURE);
    }

    ret = mnl_socket_recvfrom(nl, buf, sizeof(buf));
    if (ret < 0) {
      perror("mnl_socket_recvfrom");
      exit(EXIT_FAILURE);
    }

    ret = mnl_cb_run(buf, ret, seq, portid, NULL, NULL);
    if (ret < 0) {
      fprintf(stderr, "ERROR: failed to add egress eBPF filter on %s: ",
          conf.interfaces[i]);
      perror(NULL);
      exit(EXIT_FAILURE);
    }
  }

  mnl_socket_close(nl);
}

static void del_clsact_qdiscs()
{
  struct mnl_socket *nl;
  char buf[MNL_SOCKET_BUFFER_SIZE];
  struct nlmsghdr *nlh;
  struct tcmsg *tcm;
  int ret;
  uint32_t seq, portid;

  nl = mnl_socket_open(NETLINK_ROUTE);
  if (nl == NULL) {
    perror("mnl_socket_open");
    return;
  }

  if (mnl_socket_bind(nl, 0, MNL_SOCKET_AUTOPID) < 0) {
    perror("mnl_socket_bind");
    mnl_socket_close(nl);
    return;
  }
  portid = mnl_socket_get_portid(nl);

  for (int i = 0; i < conf.num_interfaces; i++) {
    nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type	= RTM_DELQDISC;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = seq = time(NULL);

    tcm = mnl_nlmsg_put_extra_header(nlh, sizeof(struct tcmsg));
    tcm->tcm_family = AF_UNSPEC;
    tcm->tcm_ifindex = ifindexes[i];
    tcm->tcm_handle = TC_H_MAKE(TC_H_CLSACT, 0);
    tcm->tcm_parent = TC_H_CLSACT;
    mnl_attr_put(nlh, TCA_KIND, sizeof("clsact"), "clsact");

    if (mnl_socket_sendto(nl, nlh, nlh->nlmsg_len) < 0) {
      perror("mnl_socket_sendto");
      continue;
    }

    ret = mnl_socket_recvfrom(nl, buf, sizeof(buf));
    if (ret < 0) {
      perror("mnl_socket_recvfrom");
      continue;
    }

    ret = mnl_cb_run(buf, ret, seq, portid, NULL, NULL);
    if (ret < 0) {
      fprintf(stderr, "ERROR: failed to remove clsact qdisc on %s: ",
          conf.interfaces[i]);
      perror(NULL);
      continue;
    }
  }

  mnl_socket_close(nl);
}


static void load_ebpf_programs(char *path, struct bpf_object **obj,
    char *xdp_progname, char *tc_progname)
{
  struct bpf_program *xdp_prog;
  int err;

  (void)tc_progname; /* 今は未使用なら黙らせる */

  *obj = bpf_object__open_file(path, NULL);
  if (libbpf_get_error(*obj)) {
    err = -libbpf_get_error(*obj);
    fprintf(stderr, "ERROR: bpf_object__open_file(%s): %s\n",
        path, strerror(-err));
    exit(EXIT_FAILURE);
  }

  err = bpf_object__load(*obj);
  if (err) {
    fprintf(stderr, "ERROR: bpf_object__load: %s\n", strerror(-err));
    exit(EXIT_FAILURE);
  }

  xdp_prog = bpf_object__find_program_by_name(*obj, xdp_progname);
  if (!xdp_prog) {
    fprintf(stderr, "ERROR: no '%s' xdp program found\n", xdp_progname);
    exit(EXIT_FAILURE);
  }

  for (int i = 0; i < conf.num_interfaces; i++) {
    err = bpf_xdp_attach(ifindexes[i], bpf_program__fd(xdp_prog),
        conf.xdp_flags, NULL);
    if (err) {
      fprintf(stderr, "ERROR: failed attaching xdp program on %s: %s\n",
          conf.interfaces[i], strerror(-err));
      exit(EXIT_FAILURE);
    }
  }
}

static void kick_tx(struct xsk_socket_info *xsk)
{
  int ret;

  ret = sendto(xsk_socket__fd(xsk->xsk), NULL, 0, MSG_DONTWAIT, NULL, 0);
  if (ret >= 0 || errno == ENOBUFS || errno == EAGAIN ||
      errno == EBUSY || errno == ENETDOWN)
    return;
  exit_with_error(errno);
}

struct pkt_info {
  uint64_t addr;
  uint32_t len;
};

static inline void complete_tx(struct xsk_socket_info *xsks,
    unsigned ifindex)
{
  struct xsk_socket_info *tx_xsk = &xsks[ifindex];
  uint32_t idx;
  unsigned int sent, ret;
  uint64_t to_fill[conf.num_interfaces][conf.batch_size];
  /* This counters support a max batch size of 511 packets */
  uint8_t nfill[XSKNF_MAX_INTERFACES] = {0};
  size_t ndescs;
  int i, j, owner;
  uint64_t addr;

  if (!tx_xsk->outstanding_tx)
    return;

  /* 
   * Tx must be manually triggered for COPY mode sockets and when busy polling
   * is disabled and the NEED_WAKEUP flag of the tx queue is set
   */
  if (tx_xsk->bind_flags & XDP_COPY || (!conf.poll && !conf.busy_poll
        && xsk_ring_prod__needs_wakeup(&tx_xsk->tx))) {
    tx_xsk->stats.tx_trigger_sendtos++;
    kick_tx(tx_xsk);
  }

  ndescs = (tx_xsk->outstanding_tx > conf.batch_size) ? conf.batch_size :
    tx_xsk->outstanding_tx;

  /* Recycle completed tx frames */
  sent = xsk_ring_cons__peek(&tx_xsk->cq, ndescs, &idx);
  if (sent > 0) {
    /* Map every frame to its owner */
    for (i = 0; i < sent; i++) {
      addr = *xsk_ring_cons__comp_addr(&tx_xsk->cq, idx++);
      owner = addr >> owner_shift;
      to_fill[owner][nfill[owner]++] = addr;
    }

    xsk_ring_cons__release(&tx_xsk->cq, sent);
    tx_xsk->stats.tx_npkts += sent;

    /* Put frames in their owner's fill queue */
    for (i = 0; i < conf.num_interfaces; i++) {
      if (nfill[i]) {
        ret = xsk_ring_prod__reserve(&xsks[i].fq, nfill[i], &idx);
        if (ret != nfill[i]) {
          /* (0 < ret < nfill[i]) should never happen */
          exit_with_error(-ret);
        }

        for (int j = 0; j < nfill[i]; j++) {
          *xsk_ring_prod__fill_addr(&xsks[i].fq, idx++) =
            to_fill[i][j];
        }

        xsk_ring_prod__submit(&xsks[i].fq, nfill[i]);
      }
    }

    tx_xsk->outstanding_tx -= sent;
  }
}

static void process_batch(struct xsk_socket_info *xsks, unsigned ifindex, int worker_idx)
{
  struct xsk_socket_info *rx_xsk = &xsks[ifindex];
  struct pkt_info to_drop[conf.batch_size],
  to_tx[conf.num_interfaces][conf.batch_size];
  /* These counters support a max batch size of 511 packets */
  uint8_t ndrop = 0, ntx[XSKNF_MAX_INTERFACES] = {0};
  unsigned int rcvd, i, j;
  uint32_t idx;
  int ret;

  complete_tx(xsks, ifindex);

  /* Check if there are rx packets */
  rcvd = xsk_ring_cons__peek(&rx_xsk->rx, conf.batch_size, &idx);
  if (!rcvd) {
    if (!(rx_xsk->bind_flags & XDP_COPY) && (conf.busy_poll
          || xsk_ring_prod__needs_wakeup(&rx_xsk->fq))) {
      rx_xsk->stats.rx_empty_polls++;
      recvfrom(xsk_socket__fd(rx_xsk->xsk), NULL, 0, MSG_DONTWAIT, NULL,
          NULL);
    }
    return;
  }

  /* Process packets and store destination queue */
  for (i = 0; i < rcvd; i++) {
    uint64_t addr = xsk_ring_cons__rx_desc(&rx_xsk->rx, idx)->addr;
    uint32_t len = xsk_ring_cons__rx_desc(&rx_xsk->rx, idx++)->len;
    uint64_t orig = addr;

    addr = xsk_umem__add_offset_to_addr(addr);
    void *pkt = xsk_umem__get_data(rx_xsk->buffer, addr);

    // pthread_mutex_lock(&ebpf_mutex);
    ret = ebpf_process_packet(pkt, len, worker_idx, &rx_xsk->stats);
    // pthread_mutex_unlock(&ebpf_mutex);
    /* ret = xsknf_packet_processor(pkt, len, ifindex); */
    if (ret == 2) {
      /* Enqueue to drop queue */
      to_drop[ndrop].addr = orig;
      to_drop[ndrop++].len = len;
    } else {
      /* Enqueue to TX queue of the target dev */
      to_tx[ret][ntx[ret]].addr = orig;
      to_tx[ret][ntx[ret]++].len = len;
    }
  }

  xsk_ring_cons__release(&rx_xsk->rx, rcvd);
  rx_xsk->stats.rx_npkts += rcvd;

  /*
   * Put frames of dropped packets back in the fill queue of the receiving
   * interface
   */
  if (ndrop) {
    ret = xsk_ring_prod__reserve(&rx_xsk->fq, ndrop, &idx);
    if (ret != ndrop) {
      /* (0 < ret < ndrop) should never happen */
      exit_with_error(-ret);
    }

    for (i = 0; i < ndrop; i++) {
      *xsk_ring_prod__fill_addr(&rx_xsk->fq, idx++) = to_drop[i].addr;
    }

    xsk_ring_prod__submit(&rx_xsk->fq, ndrop);
  }

  /*
   * Put frames of redirected packets in the tx queue of the target interface
   */
  for (i = 0; i < conf.num_interfaces; i++) {
    if (ntx[i]) {
      ret = xsk_ring_prod__reserve(&xsks[i].tx, ntx[i], &idx);
      while (ret != ntx[i]) {
        if (ret < 0)
          exit_with_error(-ret);
        complete_tx(xsks, ifindex);
        if (conf.busy_poll || xsk_ring_prod__needs_wakeup(&xsks[i].tx)) {
          xsks[i].stats.tx_wakeup_sendtos++;
          kick_tx(&xsks[i]);
        }
        ret = xsk_ring_prod__reserve(&xsks[i].tx, ntx[i], &idx);
      }

      if (rx_xsk->buffer != xsks[i].buffer) {
        for (int j = 0; j < ntx[i]; j++) {
          __builtin_memcpy(xsks[i].buffer + to_tx[i][j].addr,
              rx_xsk->buffer + to_tx[i][j].addr, to_tx[i][j].len);
          xsk_ring_prod__tx_desc(&xsks[i].tx, idx)->addr
            = to_tx[i][j].addr;
          xsk_ring_prod__tx_desc(&xsks[i].tx, idx++)->len
            = to_tx[i][j].len;
        }
      } else {
        for (int j = 0; j < ntx[i]; j++) {
          xsk_ring_prod__tx_desc(&xsks[i].tx, idx)->addr
            = to_tx[i][j].addr;
          xsk_ring_prod__tx_desc(&xsks[i].tx, idx++)->len
          = to_tx[i][j].len;
        }
      }

      xsk_ring_prod__submit(&xsks[i].tx, ntx[i]);
      xsks[i].outstanding_tx += ntx[i];
    }
  }
}

static inline void complete_tx_1if(struct xsk_socket_info *xsk)
{
  uint32_t idx_cq, idx_fq;
  unsigned int sent, ret, i;
  size_t ndescs;

  if (!xsk->outstanding_tx)
    return;

  /* 
   * Tx must be manually triggered for COPY mode sockets and when busy polling
   * is disabled and the NEED_WAKEUP flag of the tx queue is set
   */
  /* if (xsk->bind_flags & XDP_COPY || (!conf.busy_poll && xsk_ring_prod__needs_wakeup(&xsk->tx))) { */
  if (xsk->bind_flags & XDP_COPY || (!conf.poll && !conf.busy_poll && xsk_ring_prod__needs_wakeup(&xsk->tx))) {
    xsk->stats.tx_trigger_sendtos++;
    kick_tx(xsk);
  }

  ndescs = (xsk->outstanding_tx > conf.batch_size) ? conf.batch_size :
    xsk->outstanding_tx;

  /* Recycle completed tx frames */
  sent = xsk_ring_cons__peek(&xsk->cq, ndescs, &idx_cq);
  if (sent > 0) {
    xsk->stats.tx_npkts += sent;

    ret = xsk_ring_prod__reserve(&xsk->fq, sent, &idx_fq);
    if (ret != sent) {
      /* (0 < ret < sent) should never happen */
      exit_with_error(-ret);
    }

    for (int i = 0; i < sent; i++)
      *xsk_ring_prod__fill_addr(&xsk->fq, idx_fq++) =
        *xsk_ring_cons__comp_addr(&xsk->cq, idx_cq++);

    xsk_ring_prod__submit(&xsk->fq, sent);
    xsk_ring_cons__release(&xsk->cq, sent);
    xsk->outstanding_tx -= sent;
  }
}

/* static void process_batch_1if(struct xsk_socket_info *xsk, int worker_idx) */
/* { */
/* 	u32 idx_rx = 0, idx_tx = 0, frags_done = 0; */
/* 	unsigned int rcvd, i, eop_cnt = 0; */
/* 	static u32 nb_frags; */
/* 	int ret; */
/*  */
/* 	complete_tx_1if(xsk); */
/*  */
/* 	rcvd = xsk_ring_cons__peek(&xsk->rx, conf.batch_size, &idx_rx); */
/* 	if (!rcvd) { */
/* 		if (conf.busy_poll || xsk_ring_prod__needs_wakeup(&xsk->fq)) { */
/* 			recvfrom(xsk_socket__fd(xsk->xsk), NULL, 0, MSG_DONTWAIT, NULL, NULL); */
/* 		} */
/* 		return; */
/* 	} */
/*  */
/*   #<{(| printf("rcvd=%d\n", rcvd); |)}># */
/*  */
/* 	ret = xsk_ring_prod__reserve(&xsk->tx, rcvd, &idx_tx); */
/* 	while (ret != rcvd) { */
/* 		if (ret < 0) */
/* 			exit_with_error(-ret); */
/* 		complete_tx_1if(xsk); */
/* 		if (conf.busy_poll || xsk_ring_prod__needs_wakeup(&xsk->tx)) { */
/* 			kick_tx(xsk); */
/* 		} */
/* 		ret = xsk_ring_prod__reserve(&xsk->tx, rcvd, &idx_tx); */
/* 	} */
/*  */
/* 	for (i = 0; i < rcvd; i++) { */
/* 		const struct xdp_desc *desc = xsk_ring_cons__rx_desc(&xsk->rx, idx_rx++); */
/* 		bool eop = IS_EOP_DESC(desc->options); */
/* 		u64 addr = desc->addr; */
/* 		u32 len = desc->len; */
/* 		u64 orig = addr; */
/*  */
/* 		addr = xsk_umem__add_offset_to_addr(addr); */
/*     char *pkt = xsk_umem__get_data(xsk->buffer, addr); */
/*  */
/*     if (!nb_frags++) { */
/*       // swap_mac_addresses(pkt); */
/*       ebpf_process_packet(pkt, len, worker_idx); */
/*     } */
/*  */
/*     struct xdp_desc *tx_desc = xsk_ring_prod__tx_desc(&xsk->tx, idx_tx++); */
/*  */
/*     tx_desc->options = eop ? 0 : XDP_PKT_CONTD; */
/*     tx_desc->addr = orig; */
/*     tx_desc->len = len; */
/*  */
/*     if (eop) { */
/*       frags_done += nb_frags; */
/*       nb_frags = 0; */
/*       eop_cnt++; */
/*     } */
/*   } */
/*  */
/*   xsk_ring_prod__submit(&xsk->tx, frags_done); */
/*   xsk_ring_cons__release(&xsk->rx, frags_done); */
/*  */
/*   xsk->stats.rx_npkts += rcvd; */
/*   xsk->outstanding_tx += frags_done; */
/* } */

static void process_batch_1if(struct xsk_socket_info *xsk, int worker_idx)
{
  struct pkt_info to_drop[conf.batch_size], to_tx[conf.batch_size];
  /* These counters support a max batch size of 511 packets */
  uint8_t ndrop = 0, ntx = 0;
  unsigned int rcvd, i;
  uint32_t idx, idx_tx;
  int ret;

  complete_tx_1if(xsk);

  /* Check if there are rx packets */
  rcvd = xsk_ring_cons__peek(&xsk->rx, conf.batch_size, &idx);
  if (!rcvd) {
    if (!(xsk->bind_flags & XDP_COPY) && (conf.busy_poll
          || xsk_ring_prod__needs_wakeup(&xsk->fq))) {
      xsk->stats.rx_empty_polls++;
      recvfrom(xsk_socket__fd(xsk->xsk), NULL, 0, MSG_DONTWAIT, NULL,
          NULL);
    }
    return;
  }

  /* printf("rcvd=%d\n", rcvd); */

  /* Process packets and store destination queue */
  for (i = 0; i < rcvd; i++) {
    const struct xdp_desc *desc = xsk_ring_cons__rx_desc(&xsk->rx, idx);
    uint64_t addr = desc->addr;
    uint32_t len = desc->len;
    uint64_t orig = addr;

    addr = xsk_umem__add_offset_to_addr(addr);
    void *pkt = xsk_umem__get_data(xsk->buffer, addr);

    /* ret = xsknf_packet_processor(pkt, len, 0); */
    ret = ebpf_process_packet(pkt, len, worker_idx, &xsk->stats);
    /* rx_queue_id */
    if (ret == 2) {
      /* Enqueue to drop queue */
      to_drop[ndrop].addr = orig;
      to_drop[ndrop++].len = len;
    } else {
      /* Enqueue to TX queue of the dev */
      // to_drop[ndrop].addr = orig;
      // to_drop[ndrop++].len = len;
      to_tx[ntx].addr = orig;
      to_tx[ntx++].len = len;
    }
  }

  xsk_ring_cons__release(&xsk->rx, rcvd);
  xsk->stats.rx_npkts += rcvd;

  /* Put frames of dropped packets back in the fill queue */
  if (ndrop) {
    ret = xsk_ring_prod__reserve(&xsk->fq, ndrop, &idx);
    if (ret != ndrop) {
      /* (0 < ret < ndrop) should never happen */
      exit_with_error(-ret);
    }

    for (i = 0; i < ndrop; i++) {
      *xsk_ring_prod__fill_addr(&xsk->fq, idx++) = to_drop[i].addr;
    }

    xsk_ring_prod__submit(&xsk->fq, ndrop);
  }

  /* Put frames of redirected packets in the tx queue */
  if (ntx) {
    ret = xsk_ring_prod__reserve(&xsk->tx, ntx, &idx);
    while (ret != ntx) {
      if (ret < 0)
        exit_with_error(-ret);
      complete_tx_1if(xsk);
      if (conf.busy_poll || xsk_ring_prod__needs_wakeup(&xsk->tx)) {
        xsk->stats.tx_wakeup_sendtos++;
        kick_tx(xsk);
      }
      ret = xsk_ring_prod__reserve(&xsk->tx, ntx, &idx);
    }

    for (int i = 0; i < ntx; i++) {
      xsk_ring_prod__tx_desc(&xsk->tx, idx)->addr = to_tx[i].addr;
      xsk_ring_prod__tx_desc(&xsk->tx, idx++)->len = to_tx[i].len;
    }

    xsk_ring_prod__submit(&xsk->tx, ntx);
    xsk->outstanding_tx += ntx;
  }
}

static void *worker_loop(void *arg)
{

  struct worker *worker = (struct worker *)arg;
  struct pollfd fds[XSKNF_MAX_INTERFACES] = {};
  int i, ret;

  while (!stop_workers) {
    if (conf.poll) {
      for (i = 0; i < conf.num_interfaces; i++) {
        fds[i].fd = xsk_socket__fd(worker->xsks[i].xsk);
        /* fds[i].events = POLLIN; */
        fds[i].events = POLLOUT | POLLIN;
        worker->xsks[i].stats.opt_polls++;
      }
      ret = poll(fds, conf.num_interfaces, POLL_TIMEOUT_MS);
      if (ret <= 0)
        continue;
    }

    if (conf.num_interfaces > 1) {
      for (i = 0; i < conf.num_interfaces; i++) {
        process_batch(worker->xsks, i, worker->id);
      }
    } else {
      process_batch_1if(&worker->xsks[0], worker->id);
    }
  }
}

static struct option long_options[] = {
  {"iface", required_argument, 0, 'i'},
  {"poll", no_argument, 0, 'p'},
  {"xdp-skb", no_argument, 0, 'S'},
  {"frame-size", required_argument, 0, 'f'},
  {"unaligned", no_argument, 0, 'u'},
  {"batch-size", required_argument, 0, 'b'},
  {"busy-poll", no_argument, 0, 'B'},
  {"mode", required_argument, 0, 'M'},
  {"workers", required_argument, 0, 'w'},
  {0, 0, 0, 0}
};

static void usage()
{
  const char *str =
    "	xsknf options:\n"
    "	-i, --iface=n[:m]	Interface to operate on (a copy mode between copy (c) or zero-copy (z)\n"
    "				can optionally be specified). Can be repeated multiple times\n"
    "	-p, --poll		Use poll syscall\n"
    "	-S, --xdp-skb=n		Use XDP skb-mode\n"
    "	-f, --frame-size=n	Set the frame size (must be a power of two in aligned mode, default is %d)\n"
    "	-u, --unaligned		Enable unaligned chunk placement\n"
    "	-b, --batch-size=n	Batch size for sending or receiving packets. Default is %d\n"
    "	-B, --busy-poll		Busy poll\n"
    "	-M  --mode		Working mode (AF_XDP, XDP, COMBINED)\n"
    "	-w  --workers=n		Number of packet processing workers\n"
    "\n";
  fprintf(stderr, str, XSK_UMEM__DEFAULT_FRAME_SIZE, default_conf.batch_size);

  exit(EXIT_FAILURE);
}

static void parse_command_line(int argc, char **argv, char *app_path)
{
  int option_index, c;

  for (;;) {
    c = getopt_long(argc, argv, "qxaf:", long_options, &option_index);
    if (c == -1)
      break;

    switch (c) {
      case 'f':
        opt_acl_path = optarg;
        break;
      case 'q':
        opt_quiet = 1;
        break;
      case 'x':
        opt_extra_stats = 1;
        break;
      case 'a':
        opt_app_stats = 1;
        break;
      default:
        usage(basename(app_path));
    }
  }
}

int xsknf_parse_args(int argc, char **argv, struct xsknf_config *config)
{
  int option_index, c;

  memcpy(config, &default_conf, sizeof(struct xsknf_config));
  sprintf(config->ebpf_filename, "%s_kern.o", argv[0]);
  sprintf(config->xdp_progname, "xdp_sock_prog");
  config->tc_progname[0] = 0;

  for (;;) {
    c = getopt_long(argc, argv, "i:pSf:ub:BM:w:", long_options,
        &option_index);
    if (c == -1)
      break;

    switch (c) {
      case 'i':;
               int i;
               config->bind_flags[config->num_interfaces] = DEFAULT_BIND_FLAGS;
               for (i = 0; optarg[i] != 0 && optarg[i] != ':'; i++);
               if (optarg[i] == ':') {
                 switch (optarg[i + 1]) {
                   case 'c':
                     config->bind_flags[config->num_interfaces] |= XDP_COPY;
                     break;
                   case 'z':
                     config->bind_flags[config->num_interfaces] |= XDP_ZEROCOPY;
                     break;
                   default:
                     fprintf(stderr, "ERROR: unknown copy mode '%c'\n",
                         optarg[i + 1]);
                     usage();
                 }
                 optarg[i] = 0;
               }
               config->interfaces[config->num_interfaces++] = optarg;
               break;
      case 'p':
               config->poll = 1;
               break;
      case 'S':
               config->xdp_flags |= XDP_FLAGS_SKB_MODE;
               break;
      case 'u':
               config->unaligned_chunks = 1;
               break;
      case 'f':
               config->xsk_frame_size = atoi(optarg);
               break;
      case 'b':
               config->batch_size = atoi(optarg);
               break;
      case 'B':
               config->busy_poll = 1;
               break;
      case 'M':
               if (strcmp(optarg, "AF_XDP") == 0) {
                 config->working_mode = MODE_AF_XDP;
               } else if (strcmp(optarg, "XDP") == 0) {
                 config->working_mode = MODE_XDP;
               } else if (strcmp(optarg, "COMBINED") == 0) {
                 config->working_mode = MODE_COMBINED;
               } else {
                 fprintf(stderr, "ERROR: unknown working mode %s\n", optarg);
                 usage();
               }
               break;
      case 'w':
               config->workers = atoi(optarg);
               if (config->workers < 1) {
                 fprintf(stderr, "ERROR: Invalid number of workers %u",
                     config->workers);
                 usage();
               }
               break;
      default:
               usage();
    }
  }

  if (config->num_interfaces == 0) {
    fprintf(stderr, "ERROR: at least one interface in required\n");
    usage();
  }

  if (!(config->xdp_flags & XDP_FLAGS_SKB_MODE)) {
    config->xdp_flags |= XDP_FLAGS_DRV_MODE;
  }

  if ((config->xsk_frame_size & (config->xsk_frame_size - 1)) &&
      !config->unaligned_chunks) {
    fprintf(stderr, "--frame-size=%d is not a power of two\n",
        config->xsk_frame_size);
    usage();
  }

  return 0;
}

int xsknf_init(struct xsknf_config *config, struct bpf_object **bpf_obj)
{
  int ret;

  memcpy(&conf, config, sizeof(struct xsknf_config));

  ifindexes = malloc(conf.num_interfaces * sizeof(int));
  if (!ifindexes) {
    exit_with_error(errno);
  }

  for (int i = 0; i < conf.num_interfaces; i++) {
    ifindexes[i] = if_nametoindex(conf.interfaces[i]);
    if (!ifindexes[i]) {
      fprintf(stderr, "ERROR: interface \"%s\" does not exist\n",
          conf.interfaces[i]);
      exit(EXIT_FAILURE);
    }
  }

  num_sockets = conf.workers * conf.num_interfaces;

  if (conf.working_mode & MODE_AF_XDP) {
    owner_shift = FRAMES_PER_SOCKET_SHIFT
      + __builtin_ffs(conf.xsk_frame_size) - 1;

    /* Set bind flags for sockets */
    for (int if_idx = 0; if_idx < conf.num_interfaces; if_idx++) {
      if (conf.xdp_flags & XDP_FLAGS_SKB_MODE) {
        /* All sockets need to work in copy mode */
        conf.bind_flags[if_idx] &= ~XDP_ZEROCOPY;
        conf.bind_flags[if_idx] |= XDP_COPY;
      }

      if (!(conf.bind_flags[if_idx] & (XDP_COPY | XDP_ZEROCOPY))) {
        /* 
         * If no copy mode was explicitly defined try to force
         * zero-copy. Libxdp allows to avoid specifying a copy mode and
         * automatically chooses the best available one, but how can I
         * understand which UMEM to use in this case?
         */
        conf.bind_flags[if_idx] |= XDP_ZEROCOPY;
      }
    }

    /* Allocate workers */
    workers = calloc(conf.workers, sizeof(struct worker));
    if (!workers) {
      exit_with_error(errno);
    }

    /* Configure the UMEM */
    umem_bufsize = FRAMES_PER_SOCKET * conf.num_interfaces
      * conf.xsk_frame_size;
    int umem_buf_flags = MAP_PRIVATE | MAP_ANONYMOUS
      | (conf.unaligned_chunks ? MAP_HUGETLB : 0);
    struct xsk_umem_config umem_cfg = {
      .fill_size = XSK_RING_PROD__DEFAULT_NUM_DESCS * 2,
      .comp_size = XSK_RING_CONS__DEFAULT_NUM_DESCS,
      .frame_size = conf.xsk_frame_size,
      .frame_headroom = XSK_UMEM__DEFAULT_FRAME_HEADROOM,
      .flags = conf.unaligned_chunks ?
        XDP_UMEM_UNALIGNED_CHUNK_FLAG : 0
    };

    for (int wrk_idx = 0; wrk_idx < conf.workers; wrk_idx++) {
      struct worker *worker = &workers[wrk_idx];
      worker->id = wrk_idx;

      worker->xsks = calloc(conf.num_interfaces,
          sizeof(struct xsk_socket_info));
      if (!worker->xsks) {
        exit_with_error(errno);
      }

      /* Create sockets */
      for (int if_idx = 0; if_idx < conf.num_interfaces; if_idx++) {
        struct xsk_socket_info *xsk = &worker->xsks[if_idx];
        xsk->worker = worker;

        if (conf.bind_flags[if_idx] & XDP_COPY) {
          if (worker->copy_buffer == NULL) {
            worker->copy_buffer = mmap(NULL, umem_bufsize,
                PROT_READ | PROT_WRITE, umem_buf_flags, -1, 0);
            if (worker->copy_buffer == MAP_FAILED) {
              exit_with_error(errno);
            }
            ret = xsk_umem__create(&worker->copy_umem,
                worker->copy_buffer, umem_bufsize, &xsk->fq,
                &xsk->cq, &umem_cfg);
            if (ret) {
              exit_with_error(-ret);
            }
          }

          xsk->buffer = worker->copy_buffer;

        } else {
          if (worker->buffer == NULL) {
            worker->buffer = mmap(NULL, umem_bufsize,
                PROT_READ | PROT_WRITE, umem_buf_flags, -1, 0);
            if (worker->buffer == MAP_FAILED) {
              exit_with_error(errno);
            }
            ret = xsk_umem__create(&worker->umem, 
                worker->buffer, umem_bufsize,
                &xsk->fq, &xsk->cq, &umem_cfg);
            if (ret) {
              exit_with_error(-ret);
            }
          }

          xsk->buffer = worker->buffer;
        }

        xsk->bind_flags = conf.bind_flags[if_idx];
        xsk_configure_socket(conf.interfaces[if_idx], wrk_idx,
            xsk, if_idx * FRAMES_PER_SOCKET);
      }
    }
  }

  if (conf.working_mode & MODE_XDP) {
    printf("Loading custom eBPF programs...\n");

    load_ebpf_programs(conf.ebpf_filename, &obj, conf.xdp_progname,
        conf.tc_progname);
    *bpf_obj = obj;

    if (conf.working_mode & MODE_AF_XDP) {
      enter_xsks_into_map(obj);
    }

    printf("Programs loaded\n");
  } else {
    *bpf_obj = NULL;
  }

  memcpy(config, &conf, sizeof(struct xsknf_config));

  return 0;
}

int xsknf_cleanup()
{
  xsknf_stop_workers();

  if (conf.working_mode & MODE_AF_XDP) {
    for (int wrk_idx = 0; wrk_idx < conf.workers; wrk_idx++) {
      for (int if_idx = 0; if_idx < conf.num_interfaces; if_idx++) {
        xsk_socket__delete(workers[wrk_idx].xsks[if_idx].xsk);
      }
      xsk_umem__delete(workers[wrk_idx].umem);
      munmap(workers[wrk_idx].buffer, umem_bufsize);
      xsk_umem__delete(workers[wrk_idx].copy_umem);
      munmap(workers[wrk_idx].copy_buffer, umem_bufsize);
      free(workers[wrk_idx].xsks);
    }
    free(workers);
  }

  for (int i = 0; i < conf.num_interfaces; i++) {
    int err = bpf_xdp_detach(ifindexes[i], conf.xdp_flags, NULL);
    if (err) {
      fprintf(stderr, "WARN: failed detaching xdp from %s: %s\n",
          conf.interfaces[i], strerror(-err));
    }
  }
  /* for (int i = 0; i < conf.num_interfaces; i++) { */
  /* 	bpf_set_link_xdp_fd(ifindexes[i], -1, conf.xdp_flags); */
  /* } */
  /* if (egress_ebpf_program) { */
  /* 	del_clsact_qdiscs(); */
  /* } */

  free(ifindexes);
  free(old_xdp_stats);
  old_xdp_stats = NULL;
  old_xdp_stats_count = 0;
}

int xsknf_start_workers()
{
  stop_workers = 0;

  if (conf.working_mode & MODE_AF_XDP) {
    /* Get available CPUs */
    pthread_t main_t = pthread_self();
    cpu_set_t cpu_set;
    int ret = pthread_getaffinity_np(main_t, sizeof(cpu_set_t), &cpu_set);
    if (ret) {
      exit_with_error(ret);
    }

    int num_cpus = CPU_COUNT(&cpu_set), curr_cpu = 0;
    int cpus[num_cpus];

    if (num_cpus < conf.workers) {
      fprintf(stderr, "ERROR: not enough CPUs to host all workers\n");
      xsknf_cleanup();
      exit(EXIT_FAILURE);
    }

    for (int i = 0; curr_cpu < num_cpus; i++) {
      if (CPU_ISSET(i, &cpu_set)) {
        cpus[curr_cpu++] = i;
      }
    }

    curr_cpu = 0;
    for (int i = 0; i < conf.workers; i++) {
      ret = pthread_create(&workers[i].thread, NULL, worker_loop,
          &workers[i]);
      if (ret) {
        exit_with_error(ret);
      }

      /*
       * Set worker affinity to the corresponding CPU (worker N is bound
       * to the Nth CPU assigned to the application).
       * It is up to the user to guarantee that NIC interrupts land on the
       * correct CPU through irq_affinity
       * (i.e., queue N -> Nth CPU -> worker N).
       */
      CPU_ZERO(&cpu_set);
      CPU_SET(cpus[curr_cpu++], &cpu_set);
      ret = pthread_setaffinity_np(workers[i].thread, sizeof(cpu_set_t),
          &cpu_set);
      if (ret) {
        exit_with_error(ret);
      }
    }
  }

  return 0;
}

int xsknf_stop_workers()
{
  stop_workers = 1;

  if (conf.working_mode & MODE_AF_XDP) {
    for (int i = 0; i < conf.workers; i++)
      pthread_join(workers[i].thread, NULL);
  }

  return 0;
}

int xsknf_get_socket_stats(unsigned worker_idx, unsigned iface_idx,
    struct xsknf_socket_stats *stats)
{
  struct xsknf_socket_stats *source =
    &workers[worker_idx].xsks[iface_idx].stats;
  unsigned long seq_before, seq_after;

  xsk_get_xdp_stats(xsk_socket__fd(workers[worker_idx].xsks[iface_idx].xsk),
      source);

  for (;;) {
    seq_before = __atomic_load_n(&source->processing_seq, __ATOMIC_ACQUIRE);
    if (seq_before & 1)
      continue;
    memcpy(stats, source, sizeof(struct xsknf_socket_stats));
    seq_after = __atomic_load_n(&source->processing_seq, __ATOMIC_ACQUIRE);
    if (seq_before == seq_after && !(seq_after & 1))
      break;
  }

  return 0;
}

static void int_exit(int sig)
{
  benchmark_done = 1;
}

static void int_usr(int sig)
{
  print_stats(&config, obj);
}

int main(int argc, char **argv) {
  signal(SIGINT, int_exit);
  signal(SIGTERM, int_exit);
  signal(SIGABRT, int_exit);
  signal(SIGUSR1, int_usr);

  ebpf_module_init();
  xsknf_parse_args(argc, argv, &config);
  xsknf_init(&config, &obj);

  parse_command_line(argc, argv, argv[0]);

  setlocale(LC_ALL, "");

  xsknf_start_workers();

  init_stats();

  while (!benchmark_done) {
    sleep(1);
    if (!opt_quiet) {
      dump_stats(config, obj, opt_extra_stats, opt_app_stats);
    }
  }

  xsknf_cleanup();
  return 0;
}
