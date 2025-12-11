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


#include <sys/resource.h>
#include <inttypes.h>
#include <dlfcn.h>
#include <gnu/lib-names.h>
#include "mlp.h"


#define warn(...) fprintf(stderr, __VA_ARGS__)

#define BPF_LD_IMM64_RAW_FULL(DST, SRC, OFF1, OFF2, IMM1, IMM2)                \
	((struct bpf_insn){ .code = BPF_LD | BPF_DW | BPF_IMM,                 \
			    .dst_reg = DST,                                    \
			    .src_reg = SRC,                                    \
			    .off = OFF1,                                       \
			    .imm = IMM1 }),                                    \
		((struct bpf_insn){ .code = 0,                                 \
				    .dst_reg = 0,                              \
				    .src_reg = 0,                              \
				    .off = OFF2,                               \
				    .imm = IMM2 })
#define BPF_STX_MEM(SIZE, DST, SRC, OFF)                                       \
	((struct bpf_insn){ .code = BPF_STX | BPF_SIZE(SIZE) | BPF_MEM,        \
			    .dst_reg = DST,                                    \
			    .src_reg = SRC,                                    \
			    .off = OFF,                                        \
			    .imm = 0 })

#define BPF_ALU64_IMM(OP, DST, IMM)                                            \
	((struct bpf_insn){ .code = BPF_ALU64 | BPF_OP(OP) | BPF_K,            \
			    .dst_reg = DST,                                    \
			    .src_reg = 0,                                      \
			    .off = 0,                                          \
			    .imm = IMM })

#define BPF_EXIT_INSN()                                                        \
	((struct bpf_insn){ .code = BPF_JMP | BPF_EXIT,                        \
			    .dst_reg = 0,                                      \
			    .src_reg = 0,                                      \
			    .off = 0,                                          \
			    .imm = 0 })

#define BPF_EMIT_CALL(FUNC)                                                    \
	((struct bpf_insn){ .code = BPF_JMP | BPF_CALL,                        \
			    .dst_reg = 0,                                      \
			    .src_reg = 0,                                      \
			    .off = 0,                                          \
			    .imm = ((FUNC)-BPF_FUNC_unspec) })

#define BPF_MOV64_REG(DST, SRC)                                                \
	((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_X,               \
			    .dst_reg = DST,                                    \
			    .src_reg = SRC,                                    \
			    .off = 0,                                          \
			    .imm = 0 })
#define BPF_MOV64_IMM(DST, IMM)                                                \
	((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_K,               \
			    .dst_reg = DST,                                    \
			    .src_reg = 0,                                      \
			    .off = 0,                                          \
			    .imm = IMM })

#ifndef __NR_bpf
# if defined(__i386__)
#  define __NR_bpf 357
# elif defined(__x86_64__)
#  define __NR_bpf 321
# elif defined(__aarch64__)
#  define __NR_bpf 280
# elif defined(__sparc__)
#  define __NR_bpf 349
# elif defined(__s390__)
#  define __NR_bpf 351
# elif defined(__mips__) && defined(_ABIO32)
#  define __NR_bpf 4355
# elif defined(__mips__) && defined(_ABIN32)
#  define __NR_bpf 6319
# elif defined(__mips__) && defined(_ABI64)
#  define __NR_bpf 5315
# else
#  error __NR_bpf not defined
# endif
#endif

void handle_sigint(int sig)
{
    printf("Terminating\n");
    exit(0);
}

struct bpf_progs_desc
{
    char name[256];
    enum bpf_prog_type type;
    int map_prog_idx;
    struct bpf_program *prog;
};


int handle_event(void *ctx, void *data, size_t len)
{
    struct event *e = (struct event *)data;
    printf("%u.%u.%u.%u ", e->sip & 0xFF, e->sip >> 8 & 0xFF, e->sip >> 16 & 0xFF, e->sip >> 24 & 0xFF);
    printf("%u.%u.%u.%u ", e->dip & 0xFF, e->dip >> 8 & 0xFF, e->dip >> 16 & 0xFF, e->dip >> 24 & 0xFF);

    printf("%d %d %d %d %d %d %d\n", e->sport, e->dport, e->syn, e->fin, e->rst, e->psh, e->ack);
    return 0;
}

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
			   va_list args)
{
	return vfprintf(stderr, format, args);
}

static long my_bpf_syscall(long cmd, union bpf_attr *attr, unsigned long size)
{
  long (*libc_syscall)(long, ...);
	void* libc_handle = dlopen(LIBC_SO, RTLD_LAZY);
  if (!libc_handle) {
    perror("dlopen");
    return -1;
  }
	/* long (*libc_syscall)(long, ...) = dlsym(libc_handle, "syscall"); */

  libc_syscall = (long (*)(long, ...))dlsym(libc_handle, "syscall");
  if (!libc_syscall) {
    perror("dlsym(syscall)");
    return -1;
  }
	int attempts = 5;
	long fd;
	do {
		fd = libc_syscall(__NR_bpf, cmd, attr, size);
	} while (fd < 0 && fd == -EAGAIN && --attempts > 0);
	return fd;
}

static void dump_prog_insns(struct bpf_program *prog)
{
  const struct bpf_insn *insns;
  size_t cnt;
  size_t i;

  insns  = bpf_program__insns(prog);
  cnt    = bpf_program__insn_cnt(prog);

  printf("prog '%s': %zu insns\n",
      bpf_program__name(prog), cnt);

  for (i = 0; i < cnt; i++) {
    const struct bpf_insn *ins = &insns[i];

    printf("%4zu: code=0x%02x dst=%u src=%u off=%d imm=%d\n",
        i,
        ins->code,
        ins->dst_reg,
        ins->src_reg,
        ins->off,
        ins->imm);
  }
}

static int load_program_into_kernel(struct bpf_program *prog, char *prog_name)
{
  char log_buf[1 << 10];
  const struct bpf_insn *insns = bpf_program__insns(prog);
  /* struct bpf_insn insns[] = { */
  /*   // r1 = 0x2164656b6f766e49 ll */
  /*   BPF_LD_IMM64_RAW_FULL(1, 0, 0, 0, 0x6f766e49, 0x2164656b), */
  /*   // *(u64 *)(r10 - 0x10) = r1 */
  /*   BPF_STX_MEM(BPF_DW, 10, 1, -0x10), */
  /*   // r1 = 0x0 */
  /*   BPF_MOV64_IMM(1, 0), */
  /*   // *(u8 *)(r10 - 0x8) = r1 */
  /*   BPF_STX_MEM(BPF_B, 10, 1, -8), */
  /*   // r1 = r10 */
  /*   BPF_MOV64_REG(1, 10), */
  /*   // r1 += -0x10 */
  /*   BPF_ALU64_IMM(BPF_ADD, 1, -0x10), */
  /*   // r2 = 0x9 */
  /*   BPF_MOV64_IMM(2, 9), */
  /*   // call 0x06 */
  /*   BPF_EMIT_CALL(0x06), */
  /*   // r0 = 0 */
  /*   BPF_MOV64_IMM(0, 0), */
  /*   // exit */
  /*   BPF_EXIT_INSN() */
  /* }; */
  LIBBPF_OPTS(bpf_prog_load_opts, load_opts, .log_level = 1,
      .log_size = sizeof(log_buf), .log_buf = log_buf);
  enum bpf_prog_type prog_ty;
  if (getenv("BPFTIME_USED")) {
    puts("Using prog type BPF_PROG_TYPE_RAW_TRACEPOINT");
    /* prog_ty = BPF_PROG_TYPE_RAW_TRACEPOINT; */
    prog_ty = BPF_PROG_TYPE_XDP;
  } else {
    /* puts("Using prog type BPF_PROG_TYPE_KPROBE"); */
    /* prog_ty = BPF_PROG_TYPE_KPROBE; */
    prog_ty = BPF_PROG_TYPE_XDP;
  }


  // We need to directly use the syscall, to avoid being hooked by bpftime
  // syscall server
  union bpf_attr attr;
  memset(&attr, 0, sizeof(attr));
  attr.prog_type = (int)prog_ty;
  /* attr.insn_cnt = sizeof(insns) / sizeof(insns[0]); */
  attr.insn_cnt = bpf_program__insn_cnt(prog);
  attr.license = (uintptr_t) "Dual BSD/GPL";
  attr.log_buf = (uintptr_t)log_buf;
  attr.log_level = 1;
  attr.log_size = sizeof(log_buf);
  attr.insns = (uintptr_t)insns;
  /* strcpy(attr.prog_name, prog_name); */
  printf("insn_cnt %d\n", attr.insn_cnt);

#ifndef offsetofend
#define offsetofend(TYPE, FIELD)                                               \
  (offsetof(TYPE, FIELD) + sizeof(((TYPE *)0)->FIELD))
#endif
  const size_t attr_sz = offsetofend(union bpf_attr, fd_array);
  int ret = my_bpf_syscall(BPF_PROG_LOAD, &attr, attr_sz);
  if (ret < 0) {
    fprintf(stderr, "Unable to load program into kernel: %d\n",
        ret);
    fprintf(stderr, "%s", log_buf);
  }
  return ret;
}



void update_mlp_params(struct main_bpf *skel)
{

    int nn_parameters_fd = bpf_object__find_map_fd_by_name(skel->obj, "mlp_params_map");
    if (nn_parameters_fd < 0)
      return;
    int nn_idx_fd = bpf_object__find_map_fd_by_name(skel->obj, "mlp_idx");
    if (nn_idx_fd < 0)
      return;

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


int main(int argc, char *argv[])
{
    int err;
    int map_progs_fd, prog_count;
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
    int prog_fd = bpf_program__fd(skel->progs.xdp_pass);
    int xdp_flags = XDP_FLAGS_UPDATE_IF_NOEXIST;
    if (getenv("SKBMODE")) {
      printf("skb mode\n");
      xdp_flags |= XDP_FLAGS_SKB_MODE;
    } else if (getenv("DRVMODE")) {
      printf("DRV mode\n");
      xdp_flags |= XDP_FLAGS_DRV_MODE;
    } else if (getenv("HWMODE")) {
      printf("HWMODE mode\n");
      xdp_flags |= XDP_FLAGS_HW_MODE;
    } else {
      printf("XDP native mode\n");
    }

    ifindex = if_nametoindex(argv[1]);
    if (ifindex == 0)
    {
      fprintf(stderr, "Invalid interface\n");
      return 1;
    }
    err = bpf_xdp_attach(ifindex, prog_fd,
        xdp_flags,
        nullptr);
    if (err) {
      printf("attach maybe error\n");
    }

    /* map_progs_fd = bpf_map__fd(skel->maps.prog_array); */
    /* #<{(| map_progs_fd = bpf_object__find_map_fd_by_name(skel->obj, "prog_array"); |)}># */
    /* prog_count = sizeof(progs) / sizeof(progs[0]); */
    /* for (int i = 0; i < prog_count; i++) { */
    /*   progs[i].prog = bpf_object__find_program_by_name(skel->obj, progs[i].name); */
    /*   if (!progs[i].prog) */
    /*   { */
    /*     fprintf(stderr, "Error: bpf_object__find_program_by_name failed\n"); */
    /*     return 1; */
    /*   } */
    /*   bpf_program__set_type(progs[i].prog, progs[i].type); */
    /* } */
    /* for (int i = 0; i < prog_count; i++) { */
    /*   int prog_fd = bpf_program__fd(progs[i].prog); */
    /*   if (prog_fd < 0) */
    /*   { */
    /*     fprintf(stderr, "Error: Couldn't get file descriptor for program %s\n", progs[i].name); */
    /*     return 1; */
    /*   } */
    /*  */
    /*   unsigned int map_prog_idx = progs[i].map_prog_idx; */
    /*   if (map_prog_idx < 0) */
    /*   { */
    /*     fprintf(stderr, "Error: Cannot get prog fd for bpf program %s\n", progs[i].name); */
    /*     return 1; */
    /*   } */
    /*   printf("%d %d %d\n", map_progs_fd, map_prog_idx, prog_fd); */
    /*   err = bpf_map_update_elem(map_progs_fd, &map_prog_idx, &prog_fd, BPF_ANY); */
    /*   if (err) */
    /*   { */
    /*     fprintf(stderr, "Error: bpf_map_update_elem failed for prog array map\n"); */
    /*     return 1; */
    /*   } */
    /* } */
    /* for (int i = 0; i < prog_count; i++) { */
    /*   #<{(| int prog_fd = -1; |)}># */
    /*   #<{(| switch (i) { |)}># */
    /*   #<{(|   case 0: |)}># */
    /*   #<{(|     prog_fd = bpf_program__fd(skel->progs.xdp_preprocessing); |)}># */
    /*   #<{(|     break; |)}># */
    /*   #<{(|   case 1: |)}># */
    /*   #<{(|     prog_fd = bpf_program__fd(skel->progs.xdp_layer_operation1); |)}># */
    /*   #<{(|     break; |)}># */
    /*   #<{(|   case 2: |)}># */
    /*   #<{(|     prog_fd = bpf_program__fd(skel->progs.xdp_layer_operation1_relu); |)}># */
    /*   #<{(|     break; |)}># */
    /*   #<{(|   case 3: |)}># */
    /*   #<{(|     prog_fd = bpf_program__fd(skel->progs.xdp_layer_operation2); |)}># */
    /*   #<{(|     break; |)}># */
    /*   #<{(|   case 4: |)}># */
    /*   #<{(|     prog_fd = bpf_program__fd(skel->progs.xdp_layer_operation2_relu); |)}># */
    /*   #<{(|     break; |)}># */
    /*   #<{(|   case 5: |)}># */
    /*   #<{(|     prog_fd = bpf_program__fd(skel->progs.xdp_layer_operation3); |)}># */
    /*   #<{(|     break; |)}># */
    /*   #<{(| } |)}># */
    /*   #<{(| dump_prog_insns(skel->progs.xdp_preprocessing); |)}># */
    /*   printf("map_prog_fd=%d\n", map_progs_fd); */
    /*   #<{(| int prog_fd = load_program_into_kernel(skel->progs.xdp_preprocessing, progs[i].name); |)}># */
    /*   if (prog_fd < 0) */
    /*   { */
    /*     fprintf(stderr, "Error: Couldn't get file descriptor for program %s\n", progs[i].name); */
    /*     return 1; */
    /*   } */
    /*  */
    /*   unsigned int map_prog_idx = progs[i].map_prog_idx; */
    /*   if (map_prog_idx < 0) */
    /*   { */
    /*     fprintf(stderr, "Error: Cannot get prog fd for bpf program %s\n", progs[i].name); */
    /*     return 1; */
    /*   } */
    /*   printf("%d %d %d\n", map_progs_fd, map_prog_idx, prog_fd); */
    /*   err = bpf_map_update_elem(map_progs_fd, &map_prog_idx, &prog_fd, 0); */
    /*   if (err) */
    /*   { */
    /*     fprintf(stderr, "Error: bpf_map_update_elem failed for prog array map\n"); */
    /*     return 1; */
    /*   } */
    /* } */

    update_mlp_params(skel);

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
    while (1) {
      sleep(1);
      /* if (ring_buffer__poll(ringbuf, 1000) < 0) { */
      /*   fprintf(stderr, "Error polling ring buffer\n"); */
      /*   break; */
      /* } */
    }

/* cleanup: */
    if (skel)
        main_bpf__destroy(skel);

    return 0;
}
