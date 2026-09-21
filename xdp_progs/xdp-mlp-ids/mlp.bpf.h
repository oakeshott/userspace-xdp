/**
 * @author      : t-hara (t-hara@$HOSTNAME)
 * @file        : dt.bpf
 * @created     : Tuesday Dec 02, 2025 00:54:54 JST
 */

#ifndef MLP_BPF_H

#define MLP_BPF_H

#define MAX(a, b) (((a) > (b)) ? (a) : (b))
#define ROUND_CONST (1 << (FXP_VALUE - 1))


#define FXP_VALUE 16

#define N0 16
#define N1 32
#define N2 32
#define N3 2

struct Net {
  int32_t layer_0_weight[N0 * N1];
  int32_t layer_1_weight[N1 * N2];
  int32_t layer_2_weight[N2 * N3];
  int32_t layer_0_bias[N1];
  int32_t layer_1_bias[N2];
  int32_t layer_2_bias[N3];
  int64_t mean[N0];
  int64_t scale[N0];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, int32_t);
	__type(value, struct Net);
	__uint(max_entries, 2);
	// __uint(pinning, LIBBPF_PIN_BY_NAME); // <- pin
} mlp_params_map SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, int32_t);
  __type(value, int32_t);
  __uint(max_entries, 1);
  // __uint(pinning, LIBBPF_PIN_BY_NAME); // <- pin
} mlp_idx SEC(".maps");

static inline void linear_layer(const int32_t *w, const int32_t *x, int32_t *y, int32_t *b, const int32_t M, const int32_t N) {
    int64_t accumulator;
#pragma clang loop unroll(full)
    for (int32_t i = 0; i < M; ++i) {
      accumulator = 0;
      for (int32_t j = 0; j < N; ++j)
        accumulator += ((int64_t)w[i * N + j] * x[j]);
      accumulator = (accumulator + ROUND_CONST) >> FXP_VALUE;
      accumulator += (int64_t)b[i];
      y[i] = (int32_t)accumulator;
    }

}

static inline void relu(int32_t *tensor, const int32_t size) {
#pragma clang loop unroll(full)
  for (int32_t i = 0; i < size; i++)
    tensor[i] = MAX(tensor[i], 0);
}

static inline void standard_scaler(int64_t *x, int32_t *y, int64_t *mean, int64_t *scale, int32_t N) {
#pragma clang loop unroll(full)
    for (int32_t i = 0; i < N; ++i) {
      y[i] = x[i];
        // if (mean[i] > x[i])
        //     y[i] = -((int32_t)(((uint64_t)mean[i] - (uint64_t)(x[i] << 16)) * (1 << 16) / (uint64_t)scale[i]));
        // else
        //     y[i] = (int32_t)(((uint64_t)(x[i] << 16) - (uint64_t)mean[i]) * (1 << 16) / (uint64_t)scale[i]);
    }
}

#endif /* end of include guard MLP_BPF_H */

