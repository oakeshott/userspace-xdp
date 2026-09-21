# Native AF_XDP IDS

This directory runs the IDS directly as native C on packets received through
AF_XDP. It does not load or execute an IDS with uBPF or bpftime. The small
`xdpsock_kern.o` XDP program is still required in the kernel to redirect NIC
RX queues into AF_XDP sockets; it performs no IDS inference.

## Build

Install the same libbpf/libxdp build dependencies used by `../afxdp`, then
select one implementation at compile time:

```sh
make MODEL=dt
make MODEL=rf
make MODEL=mlp
make MODEL=svm
make MODEL=xgb
make MODEL=flow
```

`MODEL=flow` performs flow extraction without classification. The default is
`flow`. Changing `MODEL` automatically rebuilds the model-dependent object.

## Run

Run `xdpsock` with the same interface, queue, zero-copy/copy, and worker
options as `../afxdp/l2fwd/xdpsock`. Root privileges and an AF_XDP-capable
Linux kernel/NIC are normally required. For example:

```sh
sudo ./xdpsock -i eth0 -q 0
```

SIGINT/SIGTERM stops the workers. Statistics include packet-processing
latency average, median, and P99, measured around native flow extraction and
model inference.

The model parameters are reused from `../xdp_progs/xdp-*-ids`, so the native
implementations and the existing uBPF/XDP examples classify with the same
trained constants.
