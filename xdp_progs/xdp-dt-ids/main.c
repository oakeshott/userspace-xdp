#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "main.h"
#include "main.skel.h"
#include <linux/if_link.h>
#include <arpa/inet.h>
#include <net/if.h>
#include "dt.h"

void handle_sigint(int sig)
{
    printf("Terminating\n");
    exit(0);
}

/* int handle_event(void *ctx, void *data, size_t len) */
/* { */
/*     struct event *e = (struct event *)data; */
/*     printf("%u.%u.%u.%u ", e->sip & 0xFF, e->sip >> 8 & 0xFF, e->sip >> 16 & 0xFF, e->sip >> 24 & 0xFF); */
/*     printf("%u.%u.%u.%u ", e->dip & 0xFF, e->dip >> 8 & 0xFF, e->dip >> 16 & 0xFF, e->dip >> 24 & 0xFF); */
/*  */
/*     printf("%d %d %d %d %d %d %d\n", e->sport, e->dport, e->syn, e->fin, e->rst, e->psh, e->ack); */
/*     return 0; */
/* } */

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
			   va_list args)
{
	return vfprintf(stderr, format, args);
}

void update_dt_params(struct main_bpf *skel)
{
  int dt_parameters_fd = bpf_object__find_map_fd_by_name(skel->obj, "dt_params_map");
  if (dt_parameters_fd < 0)
    return;
  int zero_idx = 0;
  int err = 0;

  struct DT dt;

  memcpy(dt.children_left, children_left, sizeof(int64_t) * CHILDLEN_LEFT_SIZE);
  memcpy(dt.children_right, children_right, sizeof(int64_t) * CHILDLEN_RIGHT_SIZE);
  memcpy(dt.features, features, sizeof(int64_t) * FEATURES_SIZE);
  memcpy(dt.threshold, threshold, sizeof(int64_t) * THRESHOLD_SIZE);
  memcpy(dt.values, value, sizeof(int64_t) * VALUE_SIZE);

  err = bpf_map_update_elem(dt_parameters_fd, &zero_idx, &dt, BPF_ANY);
  printf("update dt error: %s\n", strerror(err));
  if (err)
    fprintf(stderr, "Failed to open and load BPF skeleton\n");
}

int main(int argc, char *argv[])
{
    int err;
    unsigned int ifindex = -1;

    if (argc < 2)
    {
        printf("Provide interface name\n");
        return 1;
    }
	LIBBPF_OPTS(bpf_object_open_opts , opts,
	);
	if (argc == 3)
		opts.btf_custom_path = argv[2];
    libbpf_set_print(libbpf_print_fn);

    signal(SIGINT, handle_sigint);

    struct main_bpf *skel = main_bpf__open_opts(&opts);
    if (!skel)
    {
        fprintf(stderr, "Failed to open BPF skeleton\n");
        return 1;
    }

    err = main_bpf__load(skel);
    if (err)
    {
        fprintf(stderr, "Failed to load and verify BPF skeleton\n");
        return 1;
    }

    // struct bpf_link *link = bpf_program__attach_xdp(skel->progs.xdp_pass, ifindex);
    // if (!link)
    // {
    //     fprintf(stderr, "bpf_program__attach_xdp\n");
    //     return 1;
    // }
    /* int prog_fd = bpf_program__fd(skel->progs.xdp_pass); */
    /* int xdp_flags = XDP_FLAGS_UPDATE_IF_NOEXIST; */
    /* if (getenv("SKBMODE")) { */
    /*   printf("skb mode\n"); */
    /*   xdp_flags |= XDP_FLAGS_SKB_MODE; */
    /* } else if (getenv("DRVMODE")) { */
    /*   printf("DRV mode\n"); */
    /*   xdp_flags |= XDP_FLAGS_DRV_MODE; */
    /* } else if (getenv("HWMODE")) { */
    /*   printf("HWMODE mode\n"); */
    /*   xdp_flags |= XDP_FLAGS_HW_MODE; */
    /* } else { */
    /*   printf("XDP native mode\n"); */
    /* } */
    /*  */
    /* ifindex = if_nametoindex(argv[1]); */
    /* if (ifindex == 0) */
    /* { */
    /*   fprintf(stderr, "Invalid interface\n"); */
    /*   return 1; */
    /* } */
    /* err = bpf_xdp_attach(ifindex, prog_fd, */
    /*     xdp_flags, */
    /*     nullptr); */
    /* if (err) { */
    /*   printf("attach maybe error\n"); */
    /* } */

    // int map_fd;
    // map_fd = bpf_object__find_map_fd_by_name(skel->obj, "children_left_map");
    // if (map_fd < 0)
    //   goto cleanup;
    // for (int i = 0; i < CHILDLEN_LEFT_SIZE; i++) {
    //   int key = i;
    //   int64_t val = children_left[key];
    //   if (bpf_map_update_elem(map_fd, &key, &val, BPF_ANY) != 0) {
    //     fprintf(stderr, "warn: set children_left_map failed\n");
    //   }
    // }
    // map_fd = bpf_object__find_map_fd_by_name(skel->obj, "children_right_map");
    // if (map_fd < 0)
    //   goto cleanup;
    // for (int i = 0; i < CHILDLEN_RIGHT_SIZE; i++) {
    //   int key = i;
    //   int64_t val = children_right[key];
    //   if (bpf_map_update_elem(map_fd, &key, &val, BPF_ANY) != 0) {
    //     fprintf(stderr, "warn: set children_right_map failed\n");
    //   }
    // }
    // map_fd = bpf_object__find_map_fd_by_name(skel->obj, "features_map");
    // if (map_fd < 0)
    //   goto cleanup;
    // for (int i = 0; i < FEATURES_SIZE; i++) {
    //   int key = i;
    //   int64_t val = features[key];
    //   if (bpf_map_update_elem(map_fd, &key, &val, BPF_ANY) != 0) {
    //     fprintf(stderr, "warn: set features_map failed\n");
    //   }
    // }
    // map_fd = bpf_object__find_map_fd_by_name(skel->obj, "threshold_map");
    // if (map_fd < 0)
    //   goto cleanup;
    // for (int i = 0; i < THRESHOLD_SIZE; i++) {
    //   int key = i;
    //   int64_t val = threshold[key];
    //   if (bpf_map_update_elem(map_fd, &key, &val, BPF_ANY) != 0) {
    //     fprintf(stderr, "warn: set threshold_map failed\n");
    //   }
    // }
    // map_fd = bpf_object__find_map_fd_by_name(skel->obj, "value_map");
    // if (map_fd < 0)
    //   goto cleanup;
    // for (int i = 0; i < VALUE_SIZE; i++) {
    //   int key = i;
    //   int64_t val = value[key];
    //   if (bpf_map_update_elem(map_fd, &key, &val, BPF_ANY) != 0) {
    //     fprintf(stderr, "warn: set value_map failed\n");
    //   }
    // }

    update_dt_params(skel);
    /* struct bpf_map *ringbuf_map = bpf_object__find_map_by_name(skel->obj, "ringbuf"); */
    /* if (!ringbuf_map) */
    /* { */
    /*     fprintf(stderr, "Failed to get ring buffer map\n"); */
    /*     return 1; */
    /* } */
    /*  */
    /* struct ring_buffer *ringbuf = ring_buffer__new(bpf_map__fd(ringbuf_map), handle_event, NULL, NULL); */
    /* if (!ringbuf) */
    /* { */
    /*     fprintf(stderr, "Failed to create ring buffer\n"); */
    /*     return 1; */
    /* } */

    printf("Successfully started! Please Ctrl+C to stop.\n");
    printf("\033[1;31m");
    printf("Source IP, Destination IP, Source Port, Destination Port, SIN, FIN, RST, PSH, ACK \n");
    printf("\033[0m");
    while (1)
      sleep(1);
    /* { */
    /*     if (ring_buffer__poll(ringbuf, 1000) < 0) */
    /*     { */
    /*         fprintf(stderr, "Error polling ring buffer\n"); */
    /*         break; */
    /*     } */
    /* } */

cleanup:
    if (skel)
        main_bpf__destroy(skel);

    return 0;
}
