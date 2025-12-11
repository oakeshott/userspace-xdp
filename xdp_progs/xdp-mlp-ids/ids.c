// examples/c/ids.c
// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)

#include <errno.h>
#include <net/if.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <linux/if_link.h>
#include "ids.skel.h"
#include "mlp.h"

static volatile sig_atomic_t exiting;

static void sig_handler(int signo)
{
    exiting = 1;
}

struct bpf_progs_desc
{
    char name[256];
    enum bpf_prog_type type;
    int map_prog_idx;
    struct bpf_program *prog;
};

static int libbpf_print_fn(enum libbpf_print_level level,
                           const char *format, va_list args)
{
    if (level == LIBBPF_DEBUG)
        return 0;

    return vfprintf(stderr, format, args);
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s -i <ifname> [-S]\n"
            "  -i <ifname> : interface to attach XDP program\n"
            "  -S          : use generic XDP (skb)\n",
            prog);
}

static int setup_devmap(struct ids_bpf *skel,
                        int ifindex_a, int ifindex_b)
{
    int map_fd = bpf_map__fd(skel->maps.tx_port_map);
    if (map_fd < 0)
        return -1;

    __u32 key, val;
    int err;

    /* ifindex_a に来たパケットを ifindex_b に送る */
    key = ifindex_a;
    val = ifindex_b;
    err = bpf_map_update_elem(map_fd, &key, &val, 0);
    if (err) {
        fprintf(stderr, "update devmap (%d->%d) failed: %s\n",
                ifindex_a, ifindex_b, strerror(errno));
        return err;
    }

    /* ifindex_b に来たパケットを ifindex_a に送る（双方向） */
    key = ifindex_b;
    val = ifindex_a;
    err = bpf_map_update_elem(map_fd, &key, &val, 0);
    if (err) {
        fprintf(stderr, "update devmap (%d->%d) failed: %s\n",
                ifindex_b, ifindex_a, strerror(errno));
        return err;
    }

    return 0;
}

void update_mlp_params()
{
    const char *nn_parameters_path = "/sys/fs/bpf/mlp_params_map";
    const char *nn_idx_path = "/sys/fs/bpf/mlp_idx";

    int nn_parameters_fd = bpf_obj_get(nn_parameters_path);
    int nn_idx_fd = bpf_obj_get(nn_idx_path);

    int zero_idx = 0;
    int nn_idx = 0;

    int err = bpf_map_lookup_elem(nn_idx_fd, &zero_idx, &nn_idx);
    printf("load nn index error: %s\n", strerror(err));
    printf("NN index: %d\n", nn_idx);

    int new_nn_idx = (nn_idx + 1) % 2;
    struct Net net;

    /* err = bpf_map_lookup_elem(nn_parameters_fd, &new_nn_idx, &net); */
    /* printf("load ready nn error: %s\n", strerror(err)); */


    // mean
    memcpy(net.mean, mean, sizeof(int64_t) * N0);
    // scale
    memcpy(net.scale, scale, sizeof(int64_t) * N0);
    // layer 0
    memcpy(net.layer_0_weight, layer_0_weight, sizeof(int32_t) * N1 * N0);
    // layer 1
    memcpy(net.layer_1_weight, layer_1_weight, sizeof(int32_t) * N2 * N1);
    // layer 2
    memcpy(net.layer_2_weight, layer_2_weight, sizeof(int32_t) * N3 * N2);
    // layer 0
    memcpy(net.layer_0_bias, layer_0_bias, sizeof(int32_t) * N1);
    // layer 1
    memcpy(net.layer_1_bias, layer_1_bias, sizeof(int32_t) * N2);
    // layer 2
    memcpy(net.layer_2_bias, layer_2_bias, sizeof(int32_t) * N3);

    printf("new NN index: %d\n", new_nn_idx);

    err = bpf_map_update_elem(nn_parameters_fd, &new_nn_idx, &net, BPF_ANY);
    printf("update nn error: %s\n", strerror(err));
    if (err)
      fprintf(stderr, "Failed to open and load BPF skeleton\n");

    err = bpf_map_update_elem(nn_idx_fd, &zero_idx, &new_nn_idx, BPF_ANY);
    printf("update nn idx error: %s\n", strerror(err));
}

static struct bpf_progs_desc progs[] = {
    {"xdp_preprocessing", BPF_PROG_TYPE_XDP, 0, NULL},
    {"xdp_layer_operation1", BPF_PROG_TYPE_XDP, 1, NULL},
    {"xdp_layer_operation1_relu", BPF_PROG_TYPE_XDP, 2, NULL},
    {"xdp_layer_operation2", BPF_PROG_TYPE_XDP, 3, NULL},
    {"xdp_layer_operation2_relu", BPF_PROG_TYPE_XDP, 4, NULL},
    {"xdp_layer_operation3", BPF_PROG_TYPE_XDP, 5, NULL},
};

int main(int argc, char **argv) {
    const char *ifname = NULL;
    const char *ifname_out = NULL;
    int ifindex;
    bool use_skb = false;
    int opt, err = 0;

    struct ids_bpf *skel = NULL;
    int map_progs_fd, prog_count;
    int prog_fd = -1;
    __u32 xdp_flags = 0;

    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
    libbpf_set_print(libbpf_print_fn);

    while ((opt = getopt(argc, argv, "i:e:S")) != -1) {
        switch (opt) {
        case 'i':
            ifname = optarg;
            break;
        case 'e':
            ifname_out = optarg;
            break;
        case 'S':
            use_skb = true;
            break;
        default:
            usage(argv[0]);
            return 1;
        }
    }

    if (!ifname) {
        usage(argv[0]);
        return 1;
    }
    if (!ifname_out) {
        usage(argv[0]);
        return 1;
    }

    ifindex = if_nametoindex(ifname);
    if (!ifindex) {
        fprintf(stderr, "ERROR: if_nametoindex(%s) failed: %s\n",
                ifname, strerror(errno));
        return 1;
    }

    if (use_skb)
        xdp_flags = XDP_FLAGS_SKB_MODE;
    else
        xdp_flags = XDP_FLAGS_DRV_MODE;

    printf("Loading BPF CO-RE XDP program (if=%s, mode=%s)...\n",
           ifname, use_skb ? "skb(generic)" : "drv(native)");

    skel = ids_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "Failed to open and load BPF skeleton\n");
        return 1;
    }

    prog_fd = bpf_program__fd(skel->progs.xdp_pass);
    if (prog_fd < 0) {
        fprintf(stderr, "Failed to get program FD\n");
        err = 1;
        goto cleanup;
    }

    {
      int ifindex_in = ifindex;
      int ifindex_out = if_nametoindex(ifname_out);
      setup_devmap(skel, ifindex_in, ifindex_out);
    }

    map_progs_fd = bpf_object__find_map_fd_by_name(skel->obj, "progs");
    prog_count = sizeof(progs) / sizeof(progs[0]);
    for (int i = 0; i < prog_count; i++) {
      progs[i].prog = bpf_object__find_program_by_name(skel->obj, progs[i].name);
      if (!progs[i].prog)
      {
        fprintf(stderr, "Error: bpf_object__find_program_by_name failed\n");
        return 1;
      }
      bpf_program__set_type(progs[i].prog, progs[i].type);
    }
    for (int i = 0; i < prog_count; i++) {
      int prog_fd = bpf_program__fd(progs[i].prog);
      if (prog_fd < 0)
      {
        fprintf(stderr, "Error: Couldn't get file descriptor for program %s\n", progs[i].name);
        return 1;
      }

      unsigned int map_prog_idx = progs[i].map_prog_idx;
      if (map_prog_idx < 0)
      {
        fprintf(stderr, "Error: Cannot get prog fd for bpf program %s\n", progs[i].name);
        return 1;
      }
      err = bpf_map_update_elem(map_progs_fd, &map_prog_idx, &prog_fd, 0);
      if (err)
      {
        fprintf(stderr, "Error: bpf_map_update_elem failed for prog array map\n");
        return 1;
      }
    }

    int32_t mlp_idx = 0;
    int32_t mlp_idx_value = 1;

    err = bpf_map__update_elem(skel->maps.mlp_idx, &mlp_idx, sizeof(int32_t), &mlp_idx_value, sizeof(int32_t), BPF_ANY);
    if (err) {
      fprintf(stderr, "Error: updating mlp index\n");
      return 1;
    }

    err = bpf_xdp_attach(ifindex, prog_fd,
                         xdp_flags | XDP_FLAGS_UPDATE_IF_NOEXIST,
                         NULL);
    if (err) {
        fprintf(stderr, "Failed to attach XDP program to ifindex %d: %s\n",
                ifindex, strerror(-err));
        goto cleanup;
    }

    printf("XDP program attached. Press Ctrl-C to exit.\n");

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    update_mlp_params();


    while (!exiting)
        sleep(1);

    printf("Detaching XDP program...\n");
    err = bpf_xdp_detach(ifindex, xdp_flags, NULL);
    if (err)
        fprintf(stderr, "Failed to detach XDP program: %s\n",
                strerror(-err));

cleanup:
    remove("/sys/fs/bpf/nn_parameters");
    remove("/sys/fs/bpf/nn_idx");
    if (skel) {
      ids_bpf__destroy(skel);
    }

    return err != 0;
}
