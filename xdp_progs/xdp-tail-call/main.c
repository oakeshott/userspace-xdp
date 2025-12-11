#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "main.skel.h"
#include <linux/if_link.h>
#include <arpa/inet.h>
#include <net/if.h>

#include <sys/resource.h>
#include <inttypes.h>
#include <dlfcn.h>
#include <gnu/lib-names.h>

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

static inline int
sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr, unsigned int size)
{
	return syscall(__NR_bpf, cmd, attr, size);
}

static long my_bpf_syscall(long cmd, union bpf_attr *attr, unsigned long size)
{
  long (*libc_syscall)(long, ...);
  void* libc_handle = dlopen(LIBC_SO, RTLD_LAZY);
  if (!libc_handle) {
    perror("dlopen");
    return -1;
  }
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
  LIBBPF_OPTS(bpf_prog_load_opts, load_opts, .log_level = 1,
      .log_size = sizeof(log_buf), .log_buf = log_buf);
  enum bpf_prog_type prog_ty;
  if (getenv("BPFTIME_USED")) {
    puts("Using prog type BPF_PROG_TYPE_XDP");
    prog_ty = BPF_PROG_TYPE_XDP;
  } else {
    prog_ty = BPF_PROG_TYPE_XDP;
  }


  // We need to directly use the syscall, to avoid being hooked by bpftime
  // syscall server
  union bpf_attr attr;
  memset(&attr, 0, sizeof(attr));
  attr.prog_type = (int)prog_ty;
  /* attr.insn_cnt = sizeof(insns) / sizeof(insns[0]); */
  attr.insn_cnt = bpf_program__insn_cnt(prog);
  attr.license = (uintptr_t) "GPL";
  /* attr.license = (uintptr_t) "Dual BSD/GPL"; */
  attr.log_buf = (uintptr_t)log_buf;
  attr.log_level = 1;
  attr.log_size = sizeof(log_buf);
  attr.insns = (uintptr_t)insns;
  strcpy(attr.prog_name, prog_name);
  printf("insn_cnt %d\n", attr.insn_cnt);

#ifndef offsetofend
#define offsetofend(TYPE, FIELD)                                               \
  (offsetof(TYPE, FIELD) + sizeof(((TYPE *)0)->FIELD))
#endif
  const size_t attr_sz = offsetofend(union bpf_attr, fd_array);
  /* int ret = my_bpf_syscall(BPF_PROG_LOAD, &attr, attr_sz); */
  int ret = sys_bpf(BPF_PROG_LOAD, &attr, attr_sz);

  if (ret < 0) {
    fprintf(stderr, "Unable to load program into kernel: %d\n",
        ret); fprintf(stderr, "%s", log_buf);
  }
  return ret;
}


int main(int argc, char *argv[])
{
    int err;
    int prog_fd = -1;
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
    //



    /* int prog_sub0_fd, prog_array_fd; */
    /* #<{(| struct bpf_program *prog_entry = NULL; |)}># */
    /* #<{(| struct bpf_program *prog_sub0 = NULL; |)}># */
    /* __u32 key = 0; */
    /* prog_array_fd = bpf_map__fd(skel->maps.prog_array); */
    /* if (prog_array_fd < 0) { */
    /*   fprintf(stderr, "failed to find map jmp_table\n"); */
    /*   err = -ENOENT; */
    /*   return 1; */
    /* } */
    /* prog_sub0_fd = bpf_program__fd(skel->progs.subprog0); */
    /* if (prog_sub0_fd < 0) */
    /* { */
    /*   fprintf(stderr, "Error: Couldn't get file descriptor for program %s\n", "subprog0"); */
    /*   return 1; */
    /* } */
    /*  */
    /* printf("prog_array_fd=%d, key=%d, prog_sub0_fd=%d\n", prog_array_fd, key, prog_sub0_fd); */
    /* key = 0; */
    /* err = bpf_map_update_elem(prog_array_fd, &key, &prog_sub0_fd, 0); */
    /* printf("prog_array_fd=%d, key=%d, prog_sub0_fd=%d\n", prog_array_fd, key, prog_sub0_fd); */
    /* if (err) { */
    /*   fprintf(stderr, "bpf_map_update_elem(prog_array, 0, subprog0_fd) failed: %s\n", */
    /*       strerror(errno)); */
    /*   return 1; */
    /* } */
    /* int prog_tmp = -1; */
    /* dump_prog_insns(skel->progs.subprog0); */
    /* printf("prog_array_fd=%d, key=%d, prog_sub0_fd=%d\n", prog_array_fd, key, prog_sub0_fd); */
    /* err = bpf_map_lookup_elem(prog_array_fd, &key, &prog_tmp); */
    /* printf("prog_array_fd=%d, key=%d, prog_sub0_fd=%d\n", prog_array_fd, key, prog_sub0_fd); */
    /* printf("err=%d, elem=%d, prog_sub0_fd=%d\n", err, prog_tmp, prog_sub0_fd); */
    /*  */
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

    /* prog_fd = bpf_program__fd(skel->progs.xdp_pass); */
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
