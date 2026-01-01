// SPDX-License-Identifier: GPL-2.0
/*
 * Multi-core / multi-queue AF_XDP l2fwd with per-CPU & total stats (1s interval + final summary).
 * - One AF_XDP socket per RX queue (0..Q-1)
 * - Queues distributed across worker threads
 * - Packet decision via ebpf_process_packet() (bpftime/userspace eBPF runtime)
 * - Kernel redirect program (xdpsock_kern.c) must use SEC("xdp") and redirect by rx_queue_index
 *
 * XDP attach: uses libxdp xdp_program__attach() with robust mode fallback.
 */

#include <errno.h>
#include <getopt.h>
#include <linux/if_link.h>
#include <linux/if_xdp.h>
#include <linux/if_ether.h>
#include <net/if.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/poll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <sched.h>
#include <inttypes.h>

#include <xdp/xsk.h>
#include <xdp/libxdp.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include "xdpsock.h"
#include <xdp-runtime.h> /* your environment provides this */

/* -------------------- globals / signal -------------------- */

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int signo)
{
    (void)signo;
    g_stop = 1;
}

static inline void die_sys(const char *where)
{
    int e = errno;
    fprintf(stderr, "ERROR: %s: %s (%d)\n", where, strerror(e), e);
    exit(EXIT_FAILURE);
}

static inline void die_ret(int neg_ret, const char *where)
{
    /* libbpf/libxdp often returns negative errno */
    int e = -neg_ret;
    fprintf(stderr, "ERROR: %s: %s (%d)\n", where, strerror(e), e);
    exit(EXIT_FAILURE);
}

/* -------------------- stats -------------------- */

struct stats_snapshot {
    uint64_t pass, drop, tx, redirect, other, total;
};

struct worker_stats {
    uint64_t pass, drop, tx, redirect, other, total;
};

static inline void stats_add(struct worker_stats *s, uint32_t xdp_rc)
{
    /* Single-writer (worker) / multi-reader (stats thread) => use relaxed atomics */
    switch (xdp_rc) {
    case XDP_PASS:
        __atomic_fetch_add(&s->pass, 1, __ATOMIC_RELAXED);
        break;
    case XDP_DROP:
        __atomic_fetch_add(&s->drop, 1, __ATOMIC_RELAXED);
        break;
    case XDP_TX:
        __atomic_fetch_add(&s->tx, 1, __ATOMIC_RELAXED);
        break;
    case XDP_REDIRECT:
        __atomic_fetch_add(&s->redirect, 1, __ATOMIC_RELAXED);
        break;
    default:
        __atomic_fetch_add(&s->other, 1, __ATOMIC_RELAXED);
        break;
    }
    __atomic_fetch_add(&s->total, 1, __ATOMIC_RELAXED);
}

static inline int64_t nsec_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

struct stats_thread_ctx {
    struct worker_ctx *workers;
    uint32_t nworkers;
    int64_t start_ns;
};

/* forward decl */
struct worker_ctx;

/* -------------------- userspace eBPF decision -------------------- */

static inline uint32_t ebpf_run_xdp_code(void *pkt, uint32_t len)
{
    uint64_t bpf_ret = 0;
    struct xdp_md_userspace data;

    data.data = (uintptr_t)pkt;
    data.data_end = data.data + len;
    data.buffer_start = data.data;
    data.buffer_end = data.data_end;

    ebpf_module_run_at_handler(&data, sizeof(data), &bpf_ret);
    return (uint32_t)bpf_ret;
}

static inline bool ebpf_should_forward(uint32_t xdp_rc)
{
    return (xdp_rc == XDP_PASS || xdp_rc == XDP_TX || xdp_rc == XDP_REDIRECT);
}

/* -------------------- AF_XDP structures -------------------- */

struct xsk_umem_info {
    struct xsk_ring_prod fq;
    struct xsk_ring_cons cq;
    struct xsk_umem *umem;
    void *buffer;
    uint32_t frame_size;
    uint32_t num_frames;
    uint32_t fq_size;
};

struct xsk_socket_info {
    struct xsk_ring_cons rx;
    struct xsk_ring_prod tx;
    struct xsk_socket *xsk;
    struct xsk_umem_info *umem;
    int ifindex;
    int queue_id;
    uint32_t outstanding_tx;
};

static inline void *umem_get_data(struct xsk_umem_info *umem, uint64_t addr)
{
    return xsk_umem__get_data(umem->buffer, addr);
}

static void kick_tx(struct xsk_socket_info *xsk)
{
    int ret = sendto(xsk_socket__fd(xsk->xsk), NULL, 0, MSG_DONTWAIT, NULL, 0);
    if (ret >= 0)
        return;

    if (errno == ENOBUFS || errno == EAGAIN || errno == EBUSY || errno == ENETDOWN)
        return;

    die_sys("sendto(kick_tx)");
}

static void complete_tx(struct xsk_socket_info *xsk)
{
    uint32_t idx_cq = 0;
    unsigned int rcvd = xsk_ring_cons__peek(&xsk->umem->cq, DEFAULT_BATCH_SIZE, &idx_cq);
    if (!rcvd)
        return;

    uint32_t idx_fq = 0;
    int ret = xsk_ring_prod__reserve(&xsk->umem->fq, rcvd, &idx_fq);
    if (ret != (int)rcvd) {
        xsk_ring_cons__release(&xsk->umem->cq, rcvd);
        return;
    }

    for (unsigned int i = 0; i < rcvd; i++) {
        uint64_t addr = *xsk_ring_cons__comp_addr(&xsk->umem->cq, idx_cq + i);
        *xsk_ring_prod__fill_addr(&xsk->umem->fq, idx_fq + i) = addr;
    }

    xsk_ring_prod__submit(&xsk->umem->fq, rcvd);
    xsk_ring_cons__release(&xsk->umem->cq, rcvd);

    if (xsk->outstanding_tx >= rcvd)
        xsk->outstanding_tx -= rcvd;
    else
        xsk->outstanding_tx = 0;
}

static void recycle_addrs(struct xsk_socket_info *xsk, const uint64_t *addrs, uint32_t cnt)
{
    if (!cnt)
        return;

    uint32_t idx_fq = 0;
    int ret = xsk_ring_prod__reserve(&xsk->umem->fq, cnt, &idx_fq);
    while (ret != (int)cnt && !g_stop) {
        complete_tx(xsk);
        ret = xsk_ring_prod__reserve(&xsk->umem->fq, cnt, &idx_fq);
    }
    if (g_stop)
        return;

    for (uint32_t i = 0; i < cnt; i++)
        *xsk_ring_prod__fill_addr(&xsk->umem->fq, idx_fq + i) = addrs[i];

    xsk_ring_prod__submit(&xsk->umem->fq, cnt);
}

static inline unsigned l2fwd_once(struct xsk_socket_info *xsk, struct worker_stats *st, uint32_t batch)
{
    uint32_t idx_rx = 0;
    unsigned int rcvd = xsk_ring_cons__peek(&xsk->rx, batch, &idx_rx);
    if (!rcvd)
        return 0;

    /* We classify first, then reserve TX only for forwarded frames (no cancel API needed). */
    uint64_t fwd_addrs[DEFAULT_BATCH_SIZE];
    uint32_t fwd_lens[DEFAULT_BATCH_SIZE];
    uint32_t fwd_cnt = 0;

    uint64_t drop_addrs[DEFAULT_BATCH_SIZE];
    uint32_t drop_cnt = 0;

    for (unsigned int i = 0; i < rcvd; i++) {
        const struct xdp_desc *desc = xsk_ring_cons__rx_desc(&xsk->rx, idx_rx + i);
        uint64_t addr = xsk_umem__extract_addr(desc->addr);
        uint32_t len = desc->len;
        void *pkt = umem_get_data(xsk->umem, addr);

        uint32_t rc = ebpf_run_xdp_code(pkt, len);
        stats_add(st, rc);

        if (ebpf_should_forward(rc)) {
            fwd_addrs[fwd_cnt] = addr;
            fwd_lens[fwd_cnt] = len;
            fwd_cnt++;
        } else {
            drop_addrs[drop_cnt++] = addr;
        }
    }

    xsk_ring_cons__release(&xsk->rx, rcvd);

    /* Forward */
    if (fwd_cnt) {
        uint32_t idx_tx = 0;
        int ret = xsk_ring_prod__reserve(&xsk->tx, fwd_cnt, &idx_tx);
        while (ret != (int)fwd_cnt && !g_stop) {
            complete_tx(xsk);
            if (xsk_ring_prod__needs_wakeup(&xsk->tx))
                kick_tx(xsk);
            ret = xsk_ring_prod__reserve(&xsk->tx, fwd_cnt, &idx_tx);
        }
        if (!g_stop) {
            for (uint32_t i = 0; i < fwd_cnt; i++) {
                struct xdp_desc *txd = xsk_ring_prod__tx_desc(&xsk->tx, idx_tx + i);
                txd->addr = fwd_addrs[i];
                txd->len = fwd_lens[i];
            }
            xsk_ring_prod__submit(&xsk->tx, fwd_cnt);
            xsk->outstanding_tx += fwd_cnt;

            if (xsk_ring_prod__needs_wakeup(&xsk->tx))
                kick_tx(xsk);
        }
    }

    /* Recycle drops */
    if (drop_cnt)
        recycle_addrs(xsk, drop_addrs, drop_cnt);

    complete_tx(xsk);
    return rcvd;
}

static uint32_t pow2_le(uint32_t v)
{
    if (v < 2)
        return 1;
    uint32_t p = 1;
    while ((p << 1) <= v)
        p <<= 1;
    return p;
}

static struct xsk_umem_info *umem_configure(void *buffer, uint32_t frame_size, uint32_t num_frames)
{
    struct xsk_umem_info *umem = calloc(1, sizeof(*umem));
    if (!umem)
        die_sys("calloc(umem)");

    umem->buffer = buffer;
    umem->frame_size = frame_size;
    umem->num_frames = num_frames;

    /* Keep fq/cq sizes power-of-two and not exceeding num_frames. */
    umem->fq_size = pow2_le(num_frames);
    if (umem->fq_size > 4096)
        umem->fq_size = 4096; /* sane cap */

    struct xsk_umem_config cfg = {
        .fill_size = umem->fq_size,
        .comp_size = umem->fq_size,
        .frame_size = frame_size,
        .frame_headroom = 0,
        .flags = 0,
    };

    int ret = xsk_umem__create(&umem->umem, umem->buffer,
                              (uint64_t)num_frames * frame_size,
                              &umem->fq, &umem->cq, &cfg);
    if (ret)
        die_ret(ret, "xsk_umem__create");

    /* Populate Fill Ring with fq_size frames */
    uint32_t idx_fq = 0;
    ret = xsk_ring_prod__reserve(&umem->fq, umem->fq_size, &idx_fq);
    if (ret != (int)umem->fq_size)
        die_ret(-ENOSPC, "xsk_ring_prod__reserve(fq init)");

    for (uint32_t i = 0; i < umem->fq_size; i++)
        *xsk_ring_prod__fill_addr(&umem->fq, idx_fq + i) = (uint64_t)i * frame_size;

    xsk_ring_prod__submit(&umem->fq, umem->fq_size);
    return umem;
}

static struct xsk_socket_info *xsk_configure_socket(struct xsk_umem_info *umem,
                                                    const char *ifname, int ifindex,
                                                    int queue_id, uint32_t xdp_flags,
                                                    uint32_t bind_flags)
{
    struct xsk_socket_info *xsk = calloc(1, sizeof(*xsk));
    if (!xsk)
        die_sys("calloc(xsk)");

    xsk->umem = umem;
    xsk->ifindex = ifindex;
    xsk->queue_id = queue_id;

    uint32_t rx_sz = 2048;
    uint32_t tx_sz = 2048;

    struct xsk_socket_config cfg = {
        .rx_size = rx_sz,
        .tx_size = tx_sz,
        .libbpf_flags = 0,
        .xdp_flags = xdp_flags,
        .bind_flags = bind_flags,
    };

    int ret = xsk_socket__create(&xsk->xsk, ifname, queue_id, umem->umem,
                                 &xsk->rx, &xsk->tx, &cfg);
    if (ret)
        die_ret(ret, "xsk_socket__create");

    return xsk;
}

/* -------------------- workers -------------------- */

struct worker_ctx {
    int worker_id;
    int cpu; /* -1 for no pin */
    unsigned num_socks;
    struct xsk_socket_info **socks;
    bool use_poll;
    uint32_t batch_size;
    struct worker_stats stats;
};

static void pin_to_cpu(int cpu)
{
    if (cpu < 0)
        return;

    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    int err = pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
    if (err) {
        errno = err;
        die_sys("pthread_setaffinity_np");
    }
}

static void *worker_main(void *arg)
{
    struct worker_ctx *w = (struct worker_ctx *)arg;
    pin_to_cpu(w->cpu);

    struct pollfd fds[MAX_SOCKS];
    memset(fds, 0, sizeof(fds));
    for (unsigned i = 0; i < w->num_socks; i++) {
        fds[i].fd = xsk_socket__fd(w->socks[i]->xsk);
        fds[i].events = POLLIN;
    }

    while (!g_stop) {
        if (w->use_poll) {
            int ret = poll(fds, w->num_socks, 1000);
            if (ret < 0) {
                if (errno == EINTR)
                    continue;
                die_sys("poll");
            }
            if (ret == 0)
                continue;
        }

        for (unsigned i = 0; i < w->num_socks; i++)
            (void)l2fwd_once(w->socks[i], &w->stats, w->batch_size);
    }

    for (unsigned i = 0; i < w->num_socks; i++)
        complete_tx(w->socks[i]);

    return NULL;
}

/* -------------------- stats thread -------------------- */

static void snapshot_worker(const struct worker_ctx *w, struct stats_snapshot *out)
{
    out->pass     = __atomic_load_n(&w->stats.pass, __ATOMIC_RELAXED);
    out->drop     = __atomic_load_n(&w->stats.drop, __ATOMIC_RELAXED);
    out->tx       = __atomic_load_n(&w->stats.tx, __ATOMIC_RELAXED);
    out->redirect = __atomic_load_n(&w->stats.redirect, __ATOMIC_RELAXED);
    out->other    = __atomic_load_n(&w->stats.other, __ATOMIC_RELAXED);
    out->total    = __atomic_load_n(&w->stats.total, __ATOMIC_RELAXED);
}

static void snapshot_sum(const struct stats_snapshot *arr, uint32_t n, struct stats_snapshot *sum)
{
    memset(sum, 0, sizeof(*sum));
    for (uint32_t i = 0; i < n; i++) {
        sum->pass     += arr[i].pass;
        sum->drop     += arr[i].drop;
        sum->tx       += arr[i].tx;
        sum->redirect += arr[i].redirect;
        sum->other    += arr[i].other;
        sum->total    += arr[i].total;
    }
}

static void print_interval(uint32_t nworkers,
                           const struct stats_snapshot *prev,
                           const struct stats_snapshot *cur,
                           double elapsed_sec)
{
    fprintf(stdout, "\n=== t=%.1fs (last 1s delta / cumulative) ===\n", elapsed_sec);

    struct stats_snapshot d, sum_prev, sum_cur, sum_delta;
    snapshot_sum(prev, nworkers, &sum_prev);
    snapshot_sum(cur, nworkers, &sum_cur);

    sum_delta.pass     = sum_cur.pass     - sum_prev.pass;
    sum_delta.drop     = sum_cur.drop     - sum_prev.drop;
    sum_delta.tx       = sum_cur.tx       - sum_prev.tx;
    sum_delta.redirect = sum_cur.redirect - sum_prev.redirect;
    sum_delta.other    = sum_cur.other    - sum_prev.other;
    sum_delta.total    = sum_cur.total    - sum_prev.total;

    fprintf(stdout, "TOTAL  delta: pass=%" PRIu64 " drop=%" PRIu64 " tx=%" PRIu64 " redir=%" PRIu64 " other=%" PRIu64 " total=%" PRIu64 "\n",
            sum_delta.pass, sum_delta.drop, sum_delta.tx, sum_delta.redirect, sum_delta.other, sum_delta.total);
    fprintf(stdout, "TOTAL  cumul: pass=%" PRIu64 " drop=%" PRIu64 " tx=%" PRIu64 " redir=%" PRIu64 " other=%" PRIu64 " total=%" PRIu64 "\n",
            sum_cur.pass, sum_cur.drop, sum_cur.tx, sum_cur.redirect, sum_cur.other, sum_cur.total);

    for (uint32_t i = 0; i < nworkers; i++) {
        d.pass     = cur[i].pass     - prev[i].pass;
        d.drop     = cur[i].drop     - prev[i].drop;
        d.tx       = cur[i].tx       - prev[i].tx;
        d.redirect = cur[i].redirect - prev[i].redirect;
        d.other    = cur[i].other    - prev[i].other;
        d.total    = cur[i].total    - prev[i].total;

        fprintf(stdout, "CPU%-2u delta: pass=%" PRIu64 " drop=%" PRIu64 " tx=%" PRIu64 " redir=%" PRIu64 " other=%" PRIu64 " total=%" PRIu64 "\n",
                i, d.pass, d.drop, d.tx, d.redirect, d.other, d.total);
        fprintf(stdout, "CPU%-2u cumul: pass=%" PRIu64 " drop=%" PRIu64 " tx=%" PRIu64 " redir=%" PRIu64 " other=%" PRIu64 " total=%" PRIu64 "\n",
                i, cur[i].pass, cur[i].drop, cur[i].tx, cur[i].redirect, cur[i].other, cur[i].total);
    }
    fflush(stdout);
}

static void print_final(uint32_t nworkers, const struct stats_snapshot *cur, double dur_sec)
{
    struct stats_snapshot sum;
    snapshot_sum(cur, nworkers, &sum);
    fprintf(stdout, "\n=== Summary (entire run: %.3fs) ===\n", dur_sec);
    fprintf(stdout, "TOTAL pass=%" PRIu64 " drop=%" PRIu64 " tx=%" PRIu64 " redir=%" PRIu64 " other=%" PRIu64 " total=%" PRIu64 "\n",
            sum.pass, sum.drop, sum.tx, sum.redirect, sum.other, sum.total);
    fflush(stdout);
}

static void *stats_main(void *arg)
{
    struct stats_thread_ctx *ctx = (struct stats_thread_ctx *)arg;
    uint32_t n = ctx->nworkers;

    struct stats_snapshot *prev = calloc(n, sizeof(*prev));
    struct stats_snapshot *cur  = calloc(n, sizeof(*cur));
    if (!prev || !cur)
        die_sys("calloc(stats snapshots)");

    ctx->start_ns = nsec_now();

    while (!g_stop) {
        /* sleep ~1s */
        struct timespec ts = { .tv_sec = 1, .tv_nsec = 0 };
        nanosleep(&ts, NULL);

        for (uint32_t i = 0; i < n; i++)
            snapshot_worker(&ctx->workers[i], &cur[i]);

        double elapsed = (double)(nsec_now() - ctx->start_ns) / 1e9;
        print_interval(n, prev, cur, elapsed);

        /* swap */
        struct stats_snapshot *tmp = prev;
        prev = cur;
        cur = tmp;
    }

    /* capture last and print summary */
    for (uint32_t i = 0; i < n; i++)
        snapshot_worker(&ctx->workers[i], &cur[i]);

    double dur = (double)(nsec_now() - ctx->start_ns) / 1e9;
    print_final(n, cur, dur);

    free(prev);
    free(cur);
    return NULL;
}

/* -------------------- XDP load/attach (libxdp) -------------------- */

struct xdp_state {
    int ifindex;
    char ifname[IF_NAMESIZE];
    uint32_t xdp_flags; /* used for AF_XDP socket config; not passed to libxdp attach as-is */
    struct bpf_object *obj;
    struct xdp_program *prog;
    enum xdp_attach_mode attached_mode;
    int xsks_map_fd;
};

static void xdp_state_cleanup(struct xdp_state *st)
{
    if (!st)
        return;

    if (st->prog) {
        /* best effort detach */
        (void)xdp_program__detach(st->prog, st->ifindex, st->attached_mode, 0);
        xdp_program__close(st->prog);
        st->prog = NULL;
    }
    if (st->obj) {
        bpf_object__close(st->obj);
        st->obj = NULL;
    }
}

static int xdp_attach_try(struct xdp_state *st, enum xdp_attach_mode mode)
{
    int err = xdp_program__attach(st->prog, st->ifindex, mode, 0);
    if (!err) {
        st->attached_mode = mode;
        return 0;
    }
    return err;
}
static enum xdp_attach_mode xdp_flags_to_mode(uint32_t xdp_flags)
{
	if (xdp_flags & XDP_FLAGS_SKB_MODE)
		return XDP_MODE_SKB;
#ifdef XDP_FLAGS_HW_MODE
	if (xdp_flags & XDP_FLAGS_HW_MODE)
		return XDP_MODE_HW;
#endif
	return XDP_MODE_NATIVE;
}

static int xdp_load_and_attach(struct xdp_state *st,
			       const char *bpf_obj_path,
			       const char *prog_section)
{
	int err;

	st->attached_mode = xdp_flags_to_mode(st->xdp_flags);

	/* IMPORTANT: libbpf requires opts->sz to be set when opts is non-NULL */
	struct bpf_object_open_opts open_opts;
	memset(&open_opts, 0, sizeof(open_opts));
	open_opts.sz = sizeof(open_opts);

	st->obj = bpf_object__open_file(bpf_obj_path, &open_opts);
	if (!st->obj) {
		err = errno ? -errno : -1;
		fprintf(stderr, "ERROR: bpf_object__open_file(%s) failed: %s", bpf_obj_path, strerror(errno));
		return err;
	}
	err = libbpf_get_error(st->obj);
	if (err) {
		fprintf(stderr, "ERROR: bpf_object__open_file(%s) error: %d", bpf_obj_path, -err);
    st->obj = NULL;
		return err;
	}

	st->prog = xdp_program__from_bpf_obj(st->obj, prog_section);
	err = libbpf_get_error(st->prog);
	if (err) {
		fprintf(stderr, "ERROR: xdp_program__from_bpf_obj(section=%s) error: %d", prog_section, -err);
		st->prog = NULL;
		return err;
	}

	err = xdp_program__attach(st->prog, st->ifindex, st->attached_mode, 0);
	if (err) {
		fprintf(stderr, "ERROR: xdp_program__attach(%s, if=%s, mode=%d) failed: %d", prog_section, st->ifname, st->attached_mode, err);
		return err;
	}
	/* st->attached = true; */

	/* After attach, the object has been loaded, so map fds are valid */
	struct bpf_map *map = bpf_object__find_map_by_name(st->obj, XSKMAP_NAME);
	if (!map) {
		fprintf(stderr, "ERROR: map '%s' not found in %s", XSKMAP_NAME, bpf_obj_path);
		return -ENOENT;
	}

	st->xsks_map_fd = bpf_map__fd(map);
	if (st->xsks_map_fd < 0) {
		fprintf(stderr, "ERROR: bpf_map__fd(%s) failed", XSKMAP_NAME);
		return -EINVAL;
	}

	return 0;
}

static void xskmap_update(int xsks_map_fd, int key, int xsk_fd)
{
    if (bpf_map_update_elem(xsks_map_fd, &key, &xsk_fd, 0) < 0)
        die_sys("bpf_map_update_elem(xsks_map)");
}

/* -------------------- CLI -------------------- */

struct opts {
    char ifname[IF_NAMESIZE];
    int ifindex;
    uint32_t queues;
    uint32_t cores;
    int cpu_base;
    uint32_t batch_size;
    uint32_t frame_size;
    uint32_t num_frames;
    bool use_poll;
    uint32_t xdp_flags;   /* for xsk_socket__create */
    uint32_t bind_flags;  /* for xsk_socket__create */
    char xdp_obj[PATH_MAX];
    char xdp_section[128];
    enum xdp_attach_mode prefer_mode;
};

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s -i <ifname> [options]\n"
        "Options:\n"
        "  -i, --interface <ifname>\n"
        "  -Q, --queues <N>          (default 1)\n"
        "  -C, --cores <N>           (default = queues)\n"
        "  -a, --cpu-base <N>        pin worker k to CPU (cpu-base + k)\n"
        "  -b, --batch <N>           (default %d)\n"
        "  -f, --frame-size <N>      (default %d)\n"
        "  -n, --num-frames <N>      (default %d)\n"
        "  -p, --poll                use poll()\n"
        "  -z, --zero-copy           request zero-copy (default)\n"
        "  -c, --copy                force copy\n"
        "  -N, --xdp-native          prefer native attach\n"
        "  -S, --xdp-skb             prefer skb attach\n"
        "      --xdp-obj <path>      (default ./xdpsock_kern.o)\n"
        "      --xdp-section <sec>   (default xdp)\n",
        prog, DEFAULT_BATCH_SIZE, DEFAULT_FRAME_SIZE, DEFAULT_NUM_FRAMES);
}

static void parse_args(int argc, char **argv, struct opts *o)
{
    memset(o, 0, sizeof(*o));
    o->queues = 1;
    o->cores = 0;
    o->cpu_base = -1;
    o->batch_size = DEFAULT_BATCH_SIZE;
    o->frame_size = DEFAULT_FRAME_SIZE;
    o->num_frames = DEFAULT_NUM_FRAMES;
    o->use_poll = false;

    /* AF_XDP / socket xdp flags */
    o->xdp_flags = XDP_FLAGS_UPDATE_IF_NOEXIST | XDP_FLAGS_DRV_MODE;
    o->bind_flags = XDP_USE_NEED_WAKEUP;

    snprintf(o->xdp_obj, sizeof(o->xdp_obj), "%s", "./xdpsock_kern.o");
    snprintf(o->xdp_section, sizeof(o->xdp_section), "%s", "xdp");
    o->prefer_mode = XDP_MODE_NATIVE;

    static const struct option long_opts[] = {
        {"interface", required_argument, 0, 'i'},
        {"queues", required_argument, 0, 'Q'},
        {"cores", required_argument, 0, 'C'},
        {"cpu-base", required_argument, 0, 'a'},
        {"batch", required_argument, 0, 'b'},
        {"frame-size", required_argument, 0, 'f'},
        {"num-frames", required_argument, 0, 'n'},
        {"poll", no_argument, 0, 'p'},
        {"zero-copy", no_argument, 0, 'z'},
        {"copy", no_argument, 0, 'c'},
        {"xdp-native", no_argument, 0, 'N'},
        {"xdp-skb", no_argument, 0, 'S'},
        {"xdp-obj", required_argument, 0, 1000},
        {"xdp-section", required_argument, 0, 1001},
        {0, 0, 0, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "i:Q:C:a:b:f:n:pzcNS", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'i':
            snprintf(o->ifname, sizeof(o->ifname), "%s", optarg);
            break;
        case 'Q':
            o->queues = (uint32_t)atoi(optarg);
            break;
        case 'C':
            o->cores = (uint32_t)atoi(optarg);
            break;
        case 'a':
            o->cpu_base = atoi(optarg);
            break;
        case 'b':
            o->batch_size = (uint32_t)atoi(optarg);
            break;
        case 'f':
            o->frame_size = (uint32_t)atoi(optarg);
            break;
        case 'n':
            o->num_frames = (uint32_t)atoi(optarg);
            break;
        case 'p':
            o->use_poll = true;
            break;
        case 'z':
            o->bind_flags &= ~XDP_COPY;
            break;
        case 'c':
            o->bind_flags |= XDP_COPY;
            break;
        case 'N':
            o->prefer_mode = XDP_MODE_NATIVE;
            o->xdp_flags &= ~XDP_FLAGS_SKB_MODE;
            o->xdp_flags |= XDP_FLAGS_DRV_MODE;
            break;
        case 'S':
            o->prefer_mode = XDP_MODE_SKB;
            o->xdp_flags &= ~XDP_FLAGS_DRV_MODE;
            o->xdp_flags |= XDP_FLAGS_SKB_MODE;
            break;
        case 1000:
            snprintf(o->xdp_obj, sizeof(o->xdp_obj), "%s", optarg);
            break;
        case 1001:
            snprintf(o->xdp_section, sizeof(o->xdp_section), "%s", optarg);
            break;
        default:
            usage(argv[0]);
            exit(EXIT_FAILURE);
        }
    }

    if (o->ifname[0] == '\0') {
        usage(argv[0]);
        exit(EXIT_FAILURE);
    }
    if (o->queues == 0 || o->queues > MAX_SOCKS) {
        fprintf(stderr, "ERROR: queues must be 1..%d\n", MAX_SOCKS);
        exit(EXIT_FAILURE);
    }
    if (o->cores == 0)
        o->cores = o->queues;
    if (o->cores > o->queues)
        o->cores = o->queues;
}

/* -------------------- main -------------------- */

int main(int argc, char **argv)
{
    struct opts o;
    parse_args(argc, argv, &o);

    /* init userspace eBPF runtime */
    ebpf_module_init();

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    o.ifindex = if_nametoindex(o.ifname);
    if (!o.ifindex)
        die_sys("if_nametoindex");

    struct rlimit r = {RLIM_INFINITY, RLIM_INFINITY};
    if (setrlimit(RLIMIT_MEMLOCK, &r))
        die_sys("setrlimit(RLIMIT_MEMLOCK)");

    if (mlockall(MCL_CURRENT | MCL_FUTURE) != 0)
        fprintf(stderr, "WARNING: mlockall failed: %s\n", strerror(errno));

    struct xdp_state st;
    memset(&st, 0, sizeof(st));
    st.ifindex = o.ifindex;
    snprintf(st.ifname, sizeof(st.ifname), "%s", o.ifname);
    st.xdp_flags = o.xdp_flags;

    int ret = xdp_load_and_attach(&st, o.xdp_obj, o.xdp_section);
    if (ret)
        die_ret(ret, "xdp_load_and_attach");

    fprintf(stderr, "Attached XDP redirect program to %s (ifindex=%d), queues=%u, workers=%u, attached_mode=%d\n",
            o.ifname, o.ifindex, o.queues, o.cores, (int)st.attached_mode);

    struct xsk_socket_info *socks[MAX_SOCKS] = {0};

    for (uint32_t q = 0; q < o.queues; q++) {
        size_t buf_sz = (size_t)o.num_frames * o.frame_size;
        void *buf = mmap(NULL, buf_sz, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
        if (buf == MAP_FAILED)
            die_sys("mmap(umem)");

        struct xsk_umem_info *umem = umem_configure(buf, o.frame_size, o.num_frames);
        socks[q] = xsk_configure_socket(umem, o.ifname, o.ifindex, (int)q, o.xdp_flags, o.bind_flags);

        xskmap_update(st.xsks_map_fd, (int)q, xsk_socket__fd(socks[q]->xsk));
    }

    struct worker_ctx *workers = calloc(o.cores, sizeof(*workers));
    pthread_t *threads = calloc(o.cores, sizeof(*threads));
    if (!workers || !threads)
        die_sys("calloc(workers/threads)");

    uint32_t *cnt = calloc(o.cores, sizeof(*cnt));
    if (!cnt)
        die_sys("calloc(cnt)");

    for (uint32_t q = 0; q < o.queues; q++)
        cnt[q % o.cores]++;

    for (uint32_t w = 0; w < o.cores; w++) {
        workers[w].worker_id = (int)w;
        workers[w].cpu = (o.cpu_base >= 0) ? (o.cpu_base + (int)w) : -1;
        workers[w].num_socks = cnt[w];
        workers[w].use_poll = o.use_poll;
        workers[w].batch_size = o.batch_size;
        workers[w].socks = calloc(cnt[w], sizeof(struct xsk_socket_info *));
        if (!workers[w].socks)
            die_sys("calloc(worker socks)");
        memset(&workers[w].stats, 0, sizeof(workers[w].stats));
    }

    memset(cnt, 0, o.cores * sizeof(*cnt));
    for (uint32_t q = 0; q < o.queues; q++) {
        uint32_t w = q % o.cores;
        workers[w].socks[cnt[w]++] = socks[q];
    }
    free(cnt);

    /* stats thread */
    pthread_t stats_th;
    struct stats_thread_ctx stats_ctx = {
        .workers = workers,
        .nworkers = o.cores,
        .start_ns = 0,
    };
    int err = pthread_create(&stats_th, NULL, stats_main, &stats_ctx);
    if (err) {
        errno = err;
        die_sys("pthread_create(stats)");
    }

    for (uint32_t w = 0; w < o.cores; w++) {
        err = pthread_create(&threads[w], NULL, worker_main, &workers[w]);
        if (err) {
            errno = err;
            die_sys("pthread_create(worker)");
        }
    }

    for (uint32_t w = 0; w < o.cores; w++)
        pthread_join(threads[w], NULL);

    g_stop = 1;
    pthread_join(stats_th, NULL);

    xdp_state_cleanup(&st);
    return 0;
}

