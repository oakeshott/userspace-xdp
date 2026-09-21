# Native DPDK IDS

This implementation runs the IDS directly as native C code on DPDK. It does
not load or execute eBPF/uBPF programs. Flow extraction and the model feature
order match the XDP IDS implementations in `xdp_progs`.

Select a model at compile time:

```sh
make MODEL=dt
make MODEL=rf
make MODEL=mlp
make MODEL=svm
make MODEL=xgb
make MODEL=flow
```

The resulting binary is named `l2fwd-native-<model>`. DPDK EAL and application
arguments are the same as `dpdk/main.c`, for example:

```sh
sudo ./l2fwd-native-dt -l 0-3 -n 4 -- -p 0x3 -q 1 -T 1
```

`flow` performs flow extraction and statistics updates without inference.
Processing-time average, median, and P99 are printed every `-T` seconds.
