#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>
struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u32);
} prog_array SEC(".maps");

SEC("xdp")
int xdp_pass(struct xdp_md *ctx)
{
    __u32 idx = 1;
    /* bpf_tail_call(ctx, &prog_array, idx); */
    return XDP_PASS;  // tail call失敗時のフォールバック
}

SEC("xdp")
int subprog0(struct xdp_md *ctx)
{
  /* void *data = (void *)(long)ctx->data; */
  /* void *data_end = (void *)(long)ctx->data_end; */
  /*  */
  /* // bpf_printk("got something"); */
  /*  */
  /* struct ethhdr *eth = data; */
  /* if (data + sizeof(struct ethhdr) > data_end) */
  /*   return XDP_ABORTED; */
  return XDP_DROP;
}
char _license[] SEC("license") = "GPL";
