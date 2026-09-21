#ifndef NATIVE_IDS_H
#define NATIVE_IDS_H

#include <stdint.h>

#ifndef XDP_ABORTED
#define XDP_ABORTED 0
#define XDP_DROP 1
#define XDP_PASS 2
#define XDP_TX 3
#define XDP_REDIRECT 4
#endif

int native_ids_init(unsigned int workers);
void native_ids_cleanup(void);
uint64_t native_ids_process(const void *packet, uint32_t length,
                            unsigned int worker_id);
const char *native_ids_model_name(void);

#endif
