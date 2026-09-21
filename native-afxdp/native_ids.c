#include "native_ids.h"

#include <limits.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <arpa/inet.h>

#define NUM_FEATURES 16
#define FLOW_TABLE_SIZE 65536U
#define FLOW_TABLE_MASK (FLOW_TABLE_SIZE - 1)
#define MAX_PROBES 64U
#define NATIVE_MAX_WORKERS 32U
#if defined(MODEL_DT)
#include "../xdp_progs/xdp-dt-ids/dt.h"
#elif defined(MODEL_RF)
#include "../xdp_progs/xdp-rf-ids/rf.h"
#elif defined(MODEL_MLP)
#include "../xdp_progs/xdp-mlp-ids/mlp.h"
#elif defined(MODEL_SVM)
#include "../xdp_progs/xdp-svm-ids/svm.h"
#elif defined(MODEL_XGB)
#include "../xdp_progs/xdp-xgb-ids/xgb.h"
#elif !defined(MODEL_FLOW)
#error "Select MODEL_DT, MODEL_RF, MODEL_MLP, MODEL_SVM, MODEL_XGB, or MODEL_FLOW"
#endif

struct __attribute__((packed)) eth_header {
  uint8_t dst[6];
  uint8_t src[6];
  uint16_t type;
};

struct __attribute__((packed)) ipv4_header {
  uint8_t version_ihl;
  uint8_t tos;
  uint16_t total_length;
  uint16_t id;
  uint16_t fragment;
  uint8_t ttl;
  uint8_t protocol;
  uint16_t checksum;
  uint32_t src;
  uint32_t dst;
};

struct __attribute__((packed)) ports_header {
  uint16_t src;
  uint16_t dst;
};

struct flow_key {
  uint32_t src;
  uint32_t dst;
  uint16_t sport;
  uint16_t dport;
  uint8_t protocol;
};

struct flow_stats {
  uint64_t num_pkts;
  uint64_t iat_total, iat_count, iat_min, iat_max, iat_mean, iat_m2;
  uint64_t pkt_total, pkt_min, pkt_max, pkt_mean, pkt_m2, pkt_var;
  uint64_t first_time, last_time, duration;
  uint64_t ack_count, syn_count, rst_count, fin_count, tcp_flag_count;
  uint32_t initial_window;
  uint8_t initial_window_seen;
};

struct flow_entry {
  struct flow_key key;
  struct flow_stats stats;
  uint8_t used;
};

static struct flow_entry *flow_tables[NATIVE_MAX_WORKERS];
#if !defined(MODEL_FLOW)
static uint64_t predictions[NATIVE_MAX_WORKERS][2];
#endif
static unsigned int native_workers;

static uint64_t monotonic_ns(void)
{
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint32_t flow_hash(const struct flow_key *key)
{
  uint32_t hash = 2166136261U;
  const uint8_t *bytes = (const uint8_t *)key;
  for (size_t i = 0; i < sizeof(*key); i++)
    hash = (hash ^ bytes[i]) * 16777619U;
  return hash;
}

static struct flow_stats *lookup_flow(unsigned int lcore_id,
                                      const struct flow_key *key)
{
  struct flow_entry *table = flow_tables[lcore_id];
  uint32_t slot = flow_hash(key) & FLOW_TABLE_MASK;

  for (uint32_t probe = 0; probe < MAX_PROBES; probe++) {
    struct flow_entry *entry = &table[(slot + probe) & FLOW_TABLE_MASK];
    if (!entry->used) {
      entry->used = 1;
      entry->key = *key;
      entry->stats.iat_min = UINT64_MAX;
      entry->stats.pkt_min = UINT64_MAX;
      return &entry->stats;
    }
    if (!memcmp(&entry->key, key, sizeof(*key)))
      return &entry->stats;
  }
  /* Keep processing under table pressure without corrupting another flow. */
  return NULL;
}

static void update_stats(struct flow_stats *stats, uint64_t now,
                         uint64_t pkt_len, const uint8_t *l4,
                         uint32_t l4_len, uint8_t protocol)
{
  if (stats->num_pkts == 0) {
    stats->first_time = now;
    stats->last_time = now;
  }
  stats->num_pkts++;
  stats->pkt_total += pkt_len;
  if (pkt_len < stats->pkt_min) stats->pkt_min = pkt_len;
  if (pkt_len > stats->pkt_max) stats->pkt_max = pkt_len;
  if (stats->num_pkts == 1) {
    stats->pkt_mean = pkt_len;
  } else {
    int64_t delta = (int64_t)pkt_len - (int64_t)stats->pkt_mean;
    uint64_t new_mean = stats->pkt_total / stats->num_pkts;
    int64_t delta2 = (int64_t)pkt_len - (int64_t)new_mean;
    stats->pkt_m2 += (uint64_t)(delta * delta2);
    stats->pkt_mean = new_mean;
    stats->pkt_var = stats->pkt_m2 / stats->num_pkts;
  }

  if (stats->last_time) {
    uint64_t iat = now - stats->last_time;
    if (protocol == 17) iat /= 1000;
    stats->iat_count++;
    stats->iat_total += iat;
    if (iat < stats->iat_min) stats->iat_min = iat;
    if (iat > stats->iat_max) stats->iat_max = iat;
    if (stats->iat_count == 1) {
      stats->iat_mean = iat;
    } else {
      int64_t delta = (int64_t)iat - (int64_t)stats->iat_mean;
      uint64_t new_mean = stats->iat_total / stats->iat_count;
      int64_t delta2 = (int64_t)iat - (int64_t)new_mean;
      stats->iat_m2 += (uint64_t)(delta * delta2);
      stats->iat_mean = new_mean;
    }
  }
  stats->last_time = now;
  stats->duration = now - stats->first_time;

  if (protocol == 6 && l4_len >= 20) {
    uint8_t flags = l4[13];
    if (!stats->initial_window_seen) {
      uint16_t window;
      memcpy(&window, l4 + 14, sizeof(window));
      stats->initial_window = ntohs(window);
      stats->initial_window_seen = 1;
    }
    if (flags & 0x10) stats->ack_count++;
    if (flags & 0x02) stats->syn_count++;
    if (flags & 0x04) stats->rst_count++;
    if (flags & 0x01) stats->fin_count++;
    stats->tcp_flag_count = stats->ack_count + stats->syn_count +
                            stats->rst_count + stats->fin_count;
  }
}

static void make_features(const struct flow_key *key,
                          const struct flow_stats *stats, int64_t x[NUM_FEATURES])
{
  x[0] = ntohs(key->sport);
  x[1] = stats->pkt_mean;
  x[2] = stats->pkt_max;
  x[3] = ntohs(key->dport);
  x[4] = stats->pkt_total;
  x[5] = stats->initial_window;
  x[6] = stats->duration;
  x[7] = stats->iat_max;
  x[8] = stats->fin_count;
  x[9] = stats->iat_mean;
  x[10] = stats->iat_total;
  x[11] = stats->pkt_min;
  x[12] = stats->tcp_flag_count;
  x[13] = stats->pkt_var;
  /* Existing XDP IDS records protocol=1 for both TCP and UDP flows. */
  x[14] = 1;
  x[15] = stats->num_pkts;
}

#if defined(MODEL_DT)
static int classify(const int64_t x[NUM_FEATURES])
{
  int node = 0;
  for (int depth = 0; depth < 10; depth++) {
    if (node < 0 || node >= CHILDREN_LEFT_SIZE) return 0;
    if (children_left[node] == -1 || features[node] == -2) break;
    if (features[node] >= 0 && features[node] < NUM_FEATURES)
      node = x[features[node]] <= threshold[node] ?
             (int)children_left[node] : (int)children_right[node];
  }
  return value[node] == 1;
}
#elif defined(MODEL_RF)
static int classify(const int64_t x[NUM_FEATURES])
{
  int votes[2] = {0};
  for (int tree = 0; tree < 5; tree++) {
    int node = 0;
    for (int depth = 0; depth < 10; depth++) {
      int index = tree * 137 + node;
      if (node < 0 || index < 0 || index >= CHILDREN_LEFT_SIZE) break;
      if (children_left[index] == -1 || features[index] == -2) break;
      node = x[features[index]] <= threshold[index] ?
             (int)children_left[index] : (int)children_right[index];
    }
    int result = (int)value[tree * 137 + node];
    if (result == 0 || result == 1) votes[result]++;
  }
  return votes[1] > votes[0];
}
#elif defined(MODEL_XGB)
static int classify(const int64_t x[NUM_FEATURES])
{
  int votes[2] = {0};
  for (int tree = 0; tree < 10; tree++) {
    int node = 0;
    for (int depth = 0; depth < 10; depth++) {
      int index = tree * 293 + node;
      if (node < 0 || index < 0 || index >= CHILDREN_LEFT_SIZE) break;
      if (children_left[index] == -1 || features[index] == -2) break;
      node = x[features[index]] <= threshold[index] ?
             (int)children_left[index] : (int)children_right[index];
    }
    int result = (int)value[tree * 293 + node];
    if (result == 0 || result == 1) votes[result]++;
  }
  return votes[1] > votes[0];
}
#elif defined(MODEL_SVM)
static int classify(const int64_t x[NUM_FEATURES])
{
  __int128 score = svm_intercept[0];
  for (int i = 0; i < NUM_FEATURES; i++)
    score += (svm_coef[i] * x[i]) / 65536;
  return score >= 0;
}
#elif defined(MODEL_MLP)
static void linear(const int32_t *weights, const int32_t *input,
                   int32_t *output, const int32_t *bias, int rows, int cols)
{
  for (int row = 0; row < rows; row++) {
    int64_t accumulator = 0;
    for (int col = 0; col < cols; col++)
      accumulator += (int64_t)weights[row * cols + col] * input[col];
    output[row] = (int32_t)((accumulator + (1 << 15)) >> 16) + bias[row];
  }
}

static int classify(const int64_t x[NUM_FEATURES])
{
  int32_t input[16], hidden1[32], hidden2[32], output[2];
  for (int i = 0; i < 16; i++) input[i] = (int32_t)x[i];
  linear(layer_0_weight, input, hidden1, layer_0_bias, 32, 16);
  for (int i = 0; i < 32; i++) if (hidden1[i] < 0) hidden1[i] = 0;
  linear(layer_1_weight, hidden1, hidden2, layer_1_bias, 32, 32);
  for (int i = 0; i < 32; i++) if (hidden2[i] < 0) hidden2[i] = 0;
  linear(layer_2_weight, hidden2, output, layer_2_bias, 2, 32);
  return output[1] >= output[0];
}
#endif

int native_ids_init(unsigned int workers)
{
  if (!workers || workers > NATIVE_MAX_WORKERS) return -1;
  native_workers = workers;
  for (unsigned int i = 0; i < workers; i++) {
    flow_tables[i] = calloc(FLOW_TABLE_SIZE, sizeof(struct flow_entry));
    if (!flow_tables[i]) {
      native_ids_cleanup();
      return -1;
    }
  }
  return 0;
}

void native_ids_cleanup(void)
{
  for (unsigned int i = 0; i < native_workers; i++) {
    free(flow_tables[i]);
    flow_tables[i] = NULL;
  }
  native_workers = 0;
}

uint64_t native_ids_process(const void *packet, uint32_t length,
                            unsigned int worker_id)
{
  const uint8_t *bytes = (const uint8_t *)packet;
  struct flow_key key = {0};
  struct flow_stats *stats;
  int64_t x[NUM_FEATURES];
  uint32_t ihl, l4_offset, pkt_len;

  if (worker_id >= native_workers || !flow_tables[worker_id] ||
      length < sizeof(struct eth_header) + sizeof(struct ipv4_header))
    return XDP_PASS;
  const struct eth_header *eth = (const struct eth_header *)bytes;
  if (ntohs(eth->type) != 0x0800) return XDP_PASS;
  const struct ipv4_header *ip = (const struct ipv4_header *)(bytes + sizeof(*eth));
  ihl = (ip->version_ihl & 0x0fU) * 4U;
  l4_offset = sizeof(*eth) + ihl;
  if (ihl < 20 || l4_offset + sizeof(struct ports_header) > length) return XDP_PASS;
  if (ip->protocol != 6 && ip->protocol != 17) return XDP_PASS;

  const struct ports_header *ports = (const struct ports_header *)(bytes + l4_offset);
  key.src = ip->src;
  key.dst = ip->dst;
  key.sport = ports->src;
  key.dport = ports->dst;
  key.protocol = ip->protocol;
  stats = lookup_flow(worker_id, &key);
  if (!stats) return XDP_PASS;
  pkt_len = ntohs(ip->total_length);
  if (pkt_len >= ihl) pkt_len -= ihl;
  uint64_t now_ns = monotonic_ns();
  update_stats(stats, now_ns,
               pkt_len, bytes + l4_offset, length - l4_offset, ip->protocol);
  make_features(&key, stats, x);
#if !defined(MODEL_FLOW)
  predictions[worker_id][classify(x) ? 1 : 0]++;
#else
  (void)x;
#endif
  return XDP_PASS;
}

const char *native_ids_model_name(void)
{
#if defined(MODEL_DT)
  return "DT";
#elif defined(MODEL_RF)
  return "RF";
#elif defined(MODEL_MLP)
  return "MLP";
#elif defined(MODEL_SVM)
  return "SVM";
#elif defined(MODEL_XGB)
  return "XGB";
#else
  return "flow extraction only";
#endif
}
