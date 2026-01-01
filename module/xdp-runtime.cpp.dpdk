#include "bpf_attach_ctx.hpp"
#include "bpftime_helper_group.hpp"
#include "bpftime_prog.hpp"
#include "bpftime_shm_internal.hpp"
#include "handler/prog_handler.hpp"
#include <bpftime_shm.hpp>
extern "C" {
uint64_t bpftime_csum_diff_runtime(uint64_t r1, uint64_t from_size, uint64_t r3,
			   uint64_t to_size, uint64_t seed);
uint64_t bpftime_xdp_adjust_tail_runtime(struct xdp_buff *xdp, __u64 offset);
uint64_t bpftime_redirect_map_runtime(uint64_t map, __u64 key, __u64 flags);
uint64_t bpftime_xdp_adjust_head_runtime(struct xdp_md_userspace *xdp, int offset);
long bpftime_xdp_load_bytes_runtime(struct xdp_md_userspace *xdp_md, __u32 offset, void *buf, __u32 len);
}
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <variant>
#include <vector>
#include <time.h>
#include <fstream>
#include "xdp-runtime.h"
#include <mutex>
#include <atomic>
#include <pthread.h>


using namespace bpftime;
#if 0
using namespace std;

static int selected_handler_id = -1;

static bpftime_prog *entry_prog = nullptr;
#endif
#if 1
using namespace std;

static int selected_handler_id = -1;

// 最初に入る XDP プログラム（互換のため残す）
static bpftime_prog *entry_prog = nullptr;

// userspace 上でチェイン実行する XDP プログラム群
static std::vector<bpftime_prog *> xdp_prog_chain;

// ---- thread-safe init/exec guards ----
static std::once_flag g_bpftime_init_once;
static std::atomic<bool> g_bpftime_inited{false};
// static std::mutex g_bpftime_exec_mu;
static pthread_mutex_t g_bpftime_exec_mu = PTHREAD_MUTEX_INITIALIZER;

struct PthreadLockGuard {
  pthread_mutex_t *m;
  explicit PthreadLockGuard(pthread_mutex_t *m_) : m(m_) { pthread_mutex_lock(m); }
  ~PthreadLockGuard() { pthread_mutex_unlock(m); }
  PthreadLockGuard(const PthreadLockGuard&) = delete;
  PthreadLockGuard& operator=(const PthreadLockGuard&) = delete;
};

// ------------------------------------

#endif
bpftime::bpftime_helper_info csum_diff = { .index = 28,
					   .name = "bpftime_csum_diff",
					   .fn = (void *)bpftime_csum_diff_runtime };

bpftime::bpftime_helper_info xdp_adjust_tail = {
	.index = 65,
	.name = "bpf_xdp_adjust_tail",
	.fn = (void *)bpftime_xdp_adjust_tail_runtime
};

bpftime::bpftime_helper_info bpf_xdp_load_bytes = {
	.index = 189,
	.name = "bpf_xdp_load_bytes",
	.fn = (void *)bpftime_xdp_load_bytes_runtime
};

bpftime::bpftime_helper_info bpf_redirect_map = {
	.index = 51,
	.name = "bpf_redirect_map",
	.fn = (void *)bpftime_redirect_map_runtime
};

bpftime::bpftime_helper_info xdp_adjust_head = {
	.index = 44,
	.name = "bpf_xdp_adjust_head",
	.fn = (void *)bpftime_xdp_adjust_head_runtime
};

static bool if_enable_jit()
{
	char *env = getenv("DISABLE_JIT");
	if (env != nullptr) {
		printf("disable JIT\n");
	}
	return env == nullptr;
}

int get_aot_object(std::vector<uint8_t> &buf)
{
	if (getenv("AOT_OBJECT_NAME") == nullptr) {
		fprintf(stderr, "No AOT object found\n");
		return -1;
	}
	const char *name = getenv("AOT_OBJECT_NAME");
	FILE *fp = fopen(name, "rb");
	if (!fp) {
		fprintf(stderr, "Failed to open file %s\n", name);
		return -1;
	}
	fseek(fp, 0, SEEK_END);
	size_t size = ftell(fp);
	fseek(fp, 0, SEEK_SET);
	buf.resize(size);
	size_t read_size = fread(buf.data(), 1, size, fp);
	if (read_size != size) {
		fprintf(stderr, "Failed to read file %s\n", name);
		return -1;
	}
	fclose(fp);
	return 0;
}

int read_file(const std::string &file, std::vector<uint8_t> &data)
{
	std::ifstream in(file, std::ios::binary);
	if (!in) {
		cerr << "Failed to open file " << file << endl;
		return 1;
	}
	in.seekg(0, std::ios::end);
	size_t size = in.tellg();
	in.seekg(0, std::ios::beg);
	data.resize(size);
	in.read((char *)data.data(), size);
	in.close();
	return 0;
}

#if 1
static int load_ebpf_programs()
{
    const handler_manager *manager =
        shm_holder.global_shared_memory.get_manager();
    size_t handler_size = manager->size();

    bool using_aot;
    std::vector<uint8_t> aot_buf;
    if (get_aot_object(aot_buf) == 0) {
        using_aot = true;
    } else {
        using_aot = false;
    }

    for (size_t i = 0; i < handler_size; i++) {
        if (!std::holds_alternative<bpf_prog_handler>(manager->get_handler(i)))
            continue;

        const auto &prog =
            std::get<bpf_prog_handler>(manager->get_handler(i));

        auto new_prog = new bpftime_prog(prog.insns.data(),
                                         prog.insns.size(),
                                         prog.name.c_str());
        printf("find eBPF program %s   %d\n",
               prog.name.c_str(), (int)prog.insns.size());

        bpftime_helper_group::get_kernel_utils_helper_group()
            .add_helper_group_to_prog(new_prog);
        bpftime_helper_group::get_shm_maps_helper_group()
            .add_helper_group_to_prog(new_prog);

        new_prog->bpftime_prog_register_raw_helper(csum_diff);
        new_prog->bpftime_prog_register_raw_helper(xdp_adjust_tail);
        new_prog->bpftime_prog_register_raw_helper(bpf_redirect_map);
        // 必要なら head/load_bytes も有効化
        // new_prog->bpftime_prog_register_raw_helper(xdp_adjust_head);
        // new_prog->bpftime_prog_register_raw_helper(bpf_xdp_load_bytes);

        int res = 0;
        if (using_aot) {
            res = new_prog->load_aot_object(aot_buf);
            if (res < 0) {
                fprintf(stderr, "Failed to load aot object %s\n",
                        prog.name.c_str());
                return -1;
            }
            printf("load aot object %s\n", prog.name.c_str());
        } else {
            res = new_prog->bpftime_prog_load(if_enable_jit());
            if (res < 0) {
                fprintf(stderr, "Failed to load eBPF program %s\n",
                        prog.name.c_str());
                return -1;
            }
        }

        printf("load eBPF program %s\n", prog.name.c_str());

        // エントリプログラムを決める（互換性のため既存条件を踏襲）
        // if (!entry_prog &&
        //     (prog.name == "xdp_pass" || prog.name == "balancer_ingres")) {
        if (prog.name == "xdp_pass" || prog.name == "balancer_ingres") {
          entry_prog = new_prog;
          printf("set entry program %s\n", prog.name.c_str());
          // チェインの先頭に挿入
          xdp_prog_chain.insert(xdp_prog_chain.begin(), new_prog);

        } else {
          printf("set entry program %s\n", prog.name.c_str());
          // その他はチェインの後ろに積む
          xdp_prog_chain.push_back(new_prog);
        }
    }

    // 何も見つからなかった場合でも 0 を返す（エラーは既に上で処理済み）
    return 0;
}
#endif
#if 0
static int load_ebpf_programs()
{
	const handler_manager *manager =
		shm_holder.global_shared_memory.get_manager();
	size_t handler_size = manager->size();

	bool using_aot;
	std::vector<uint8_t> aot_buf;
	if (get_aot_object(aot_buf) == 0) {
		using_aot = true;
	} else {
		using_aot = false;
	}
  // TODO: fix load programs
  for (size_t i = 0; i < manager->size(); i++) {
    if (std::holds_alternative<bpf_prog_handler>(
          manager->get_handler(i))) {
      const auto &prog = std::get<bpf_prog_handler>(
          manager->get_handler(i));
      // temp work around: we need to create new attach points
      // in the runtime
      // TODO: fix this hard code name
      auto new_prog = new bpftime_prog(prog.insns.data(),
          prog.insns.size(),
          prog.name.c_str());
      printf("find eBPF program %s   %d\n", prog.name.c_str(),
          prog.insns.size());
      bpftime_helper_group::get_kernel_utils_helper_group()
        .add_helper_group_to_prog(new_prog);
      bpftime_helper_group::get_shm_maps_helper_group()
        .add_helper_group_to_prog(new_prog);
      new_prog->bpftime_prog_register_raw_helper(csum_diff);
      new_prog->bpftime_prog_register_raw_helper(
          xdp_adjust_tail);
      new_prog->bpftime_prog_register_raw_helper(
          bpf_redirect_map);
      // new_prog->bpftime_prog_register_raw_helper(
      // 	xdp_adjust_head);
      // new_prog->bpftime_prog_register_raw_helper(
      // 	bpf_xdp_load_bytes);
      if (using_aot) {
        // load aot object from share memory
        int res = new_prog->load_aot_object(aot_buf);
        if (res < 0) {
          fprintf(stderr,
              "Failed to load aot object %s\n",
              prog.name.c_str());
          return -1;
        }
        printf("load aot object %s\n",
            prog.name.c_str());

      } else {
        int res = new_prog->bpftime_prog_load(
            if_enable_jit());
        if (res < 0) {
          fprintf(stderr,
              "Failed to load eBPF program %s\n",
              prog.name.c_str());
          return -1;
        }
      }

      printf("load eBPF program %s\n", prog.name.c_str());
      if (prog.name == "xdp_pass" || prog.name == "balancer_ingres") {
        entry_prog = new_prog;
        printf("set entry program %s\n",
            prog.name.c_str());
      }
      return 0;
    }
  }
	return 0;
}
#endif
extern bpftime::bpftime_map_ops dev_map_ops;
extern bpftime::bpftime_map_ops lpm_map_ops;
extern bpftime::bpftime_map_ops lru_hash_map_ops;

static int register_maps()
{
	bpftime_register_map_ops(
		(int)bpftime::bpf_map_type::BPF_MAP_TYPE_DEVMAP, &dev_map_ops);
	bpftime_register_map_ops(
		(int)bpftime::bpf_map_type::BPF_MAP_TYPE_LPM_TRIE,
		&lpm_map_ops);
	bpftime_register_map_ops(
		(int)bpftime::bpf_map_type::BPF_MAP_TYPE_LRU_HASH,
		&lru_hash_map_ops);
	return 0;
}

extern "C" int ebpf_module_init()
{
    // std::call_once(g_bpftime_init_once, []() {
    //     g_bpftime_inited.store(true, std::memory_order_release);
    // });
    //
    // return g_bpftime_inited.load(std::memory_order_acquire) ? 0 : -1;
    bpftime_initialize_global_shm(shm_open_type::SHM_OPEN_ONLY);
    load_ebpf_programs();
    register_maps();
    return -1;
}
#if 1
extern "C" int ebpf_module_run_at_handler(void *mem, uint64_t mem_size,
                                          uint64_t *ret)
{
  // if (!g_bpftime_inited.load(std::memory_order_acquire)) {
  //   int rc_init = ebpf_module_init();
  //   if (rc_init < 0) return rc_init;
  // }
  // NOTE: bpftime_prog_exec may not be thread-safe; serialize execution to avoid segfault.
  // std::lock_guard<std::mutex> lk(g_bpftime_exec_mu);
  PthreadLockGuard lk(&g_bpftime_exec_mu);

  // printf("chain length=%ld", xdp_prog_chain.size());
  if (xdp_prog_chain.empty()) {
    fprintf(stderr, "No XDP prog found\n");
    return 0;
  }

  uint64_t action = XDP_PASS;   // linux/bpf.h の定義を利用
  int rc = 0;

  for (auto *prog : xdp_prog_chain) {
    rc = prog->bpftime_prog_exec(mem, mem_size, &action);
    // printf("rc=%d, act=%d\n", rc, action);
    if (rc < 0) {
      // 実行失敗時はそのまま終了
      fprintf(stderr, "bpftime_prog_exec failed (rc=%d)\n", rc);
      break;
    }

    // tail call 的な挙動:
    //  - XDP_PASS の間は次のプログラムへ
    //  - それ以外（DROP, TX, REDIRECT, ABORT 等）になったら即終了
    if (action != XDP_PASS) {
      break;
    }
  }

  if (ret)
    *ret = action;

  return rc;
}
#endif
#if 0
extern "C" int ebpf_module_run_at_handler(void *mem, uint64_t mem_size,
					  uint64_t *ret)
{
	if (!entry_prog) {
		fprintf(stderr, "No prog found\n");
		return 0;
	}
	return entry_prog->bpftime_prog_exec(mem, mem_size, ret);
}
#endif

int run_xdp_and_measure(bpftime_prog &prog, std::vector<uint8_t> &data_in,
			int repeat_N)
{
	// Tes the program
	uint64_t return_val;
	void *memory = data_in.data();
	size_t memory_size = data_in.size();
	struct xdp_md_userspace xdp;
	xdp.data = (__u64)memory;
	xdp.data_end = (__u64)memory + memory_size;

	// start timer
	struct timespec start, end;
	clock_gettime(CLOCK_MONOTONIC, &start);
	// run the program
	for (int i = 0; i < repeat_N; i++) {
		prog.bpftime_prog_exec(&xdp, sizeof(xdp), &return_val);
	}
	// end timer
	clock_gettime(CLOCK_MONOTONIC, &end);
	// get avg time in ns
	uint64_t time_ns = (end.tv_sec - start.tv_sec) * 1000000000 +
			   (end.tv_nsec - start.tv_nsec);
	time_ns /= repeat_N;
	cout << "Time taken: " << time_ns << " ns" << endl;
	cout << "Return value: " << return_val << endl;
	return 0;
}
int bpftime_run_xdp_program(int id, const std::string &data_in_file,
			    int repeat_N, const std::string &run_type)
{
	cout << "Running eBPF program with id " << id << " and data in file "
	     << data_in_file << endl;
	cout << "Repeat N: " << repeat_N << " with run type " << run_type
	     << endl;
	std::vector<uint8_t> data_in;
	if (read_file(data_in_file, data_in) != 0) {
		cerr << "Failed to read data in file" << endl;
		return 1;
	}
	bpftime_initialize_global_shm(shm_open_type::SHM_OPEN_ONLY);
	const handler_manager *manager =
		shm_holder.global_shared_memory.get_manager();
	size_t handler_size = manager->size();
	if (id >= handler_size || id < 0) {
		cerr << "Invalid id " << id << " not exist" << endl;
		return 1;
	}
	if (std::holds_alternative<bpf_prog_handler>(
		    manager->get_handler(id))) {
		const auto &prog =
			std::get<bpf_prog_handler>(manager->get_handler(id));
		auto new_prog =
			bpftime_prog(prog.insns.data(), prog.insns.size(),
				     prog.name.c_str());
		bpftime::bpftime_helper_group::get_kernel_utils_helper_group()
			.add_helper_group_to_prog(&new_prog);
		bpftime::bpftime_helper_group::get_shm_maps_helper_group()
			.add_helper_group_to_prog(&new_prog);
		new_prog.bpftime_prog_register_raw_helper(csum_diff);
		new_prog.bpftime_prog_register_raw_helper(xdp_adjust_tail);
		new_prog.bpftime_prog_register_raw_helper(bpf_redirect_map);
		new_prog.bpftime_prog_register_raw_helper(xdp_adjust_head);
		if (run_type == "JIT") {
			new_prog.bpftime_prog_load(true);
		} else if (run_type == "AOT") {
			if (prog.aot_insns.size() == 0) {
				cerr << "AOT instructions not found" << endl;
				return 1;
			}
			new_prog.load_aot_object(std::vector<uint8_t>(
				prog.aot_insns.begin(), prog.aot_insns.end()));
		} else if (run_type == "INTERPRET") {
			new_prog.bpftime_prog_load(false);
		}
		return run_xdp_and_measure(new_prog, data_in, repeat_N);
	} else {
		cerr << "Invalid id " << id << " not a bpf program" << endl;
		return 1;
	}
	return 0;
}


