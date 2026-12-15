#ifndef __BPF_HEADER__
#define __BPF_HEADER__


#include <vmlinux.h>
#include <bpf_helpers.h>

#define TASK_COMM_LEN 16
#define MAX_ARGS_NUM 16
#define MAX_PERCPU_BUFSIZE  (1 << 14)     // 16KB - kernel limit

// Marker for a DEX identity the probe does not resolve itself. User space
// replaces it with the checksum/signature word read from the same DEX.
#define METHOD_DEX_IDENTITY_UNRESOLVED 0xFFFFFFFFFFFFFFFFULL

// Dedup fingerprint sampling. The fingerprint exists so a method whose bytecode
// is re-read unchanged is not submitted twice. Packers restore bytecode into the
// same address with the same length, so hashing only the first bytes would treat
// a restored tail as "unchanged" and silently drop that method. The samples
// therefore stride across the whole code item instead of covering a prefix.
//
// The sample count and stride are compile-time constants because the kernel
// verifier charges roughly one jump per loop iteration and rejects a program
// past 8192 jumps: a loop bounded by the runtime length (up to 16320 bytes)
// expanded into 8193 jumps and the object never loaded. Hashing every byte is
// impossible for the same reason, so a change confined to the bytes between two
// samples is not detected here; user space still compares the full bytecode
// before treating a record as a duplicate. This budget was measured on device:
// 64 samples load, and the cost that actually broke the load was resolving the
// DEX identity inside the probe, which now happens in user space.
#define METHOD_FINGERPRINT_SAMPLES 64
#define METHOD_FINGERPRINT_STRIDE 256
// Highest sampling index the verifier must accept: the last payload byte that
// still fits behind the event header. Expanding at the use site keeps it an
// integer constant for the verifier's immediate operand.
#define METHOD_PAYLOAD_SPAN_MAX (MAX_PERCPU_BUFSIZE - sizeof(struct method_event_data_t) - 1)

#define RINGBUF_SIZE (1 << 17)   // 128KB per chunk

// One event per JNI native method seen at RegisterNatives. User space maps
// fn_ptr back to a module offset and injects `name` as a .symtab symbol via
// fixso, so dynamically-registered JNI functions show real names in IDA.
#define JNI_NAME_MAX 96
#define JNI_SIG_MAX  96
struct jni_method_event_t {
    u32 pid;
    u64 fn_ptr;               // runtime address of the native function
    char name[JNI_NAME_MAX];  // Java method name
    char sig[JNI_SIG_MAX];    // JNI type signature
};

struct config_t{
	uid_t uid;
	pid_t pid;
	u32 code_item_fallback;
	u32 debug_layout;
	u32 native_buffer_scan;
	u32 shadow_frame_vreg_offset;  // where the first vreg sits in a ShadowFrame
	u32 reserved;
};

struct art_layout_t {
    u32 shadow_frame_method_offset;
    u32 art_method_declaring_class_offset;
    u32 art_method_dex_method_index_offset;
    u32 art_method_data_offset;
    u32 class_dex_cache_offset;
    u32 dex_cache_dex_file_offset;
    u32 dex_file_begin_offset;
    u32 dex_header_file_size_offset;
    u32 code_item_insns_size_offset;
    u32 code_item_insns_offset;
};

struct dex_event_data_t {
    u64 begin;
    u32 pid;
    u32 size;
    u64 identity; // capture_key_t identity (DEX signature/checksum prefix)
};

// Chunked dex data event header (variable-length payload follows)
struct dex_chunk_event_t {
    u64 begin;       // dex begin address in target process
    u32 pid;         // target pid
    u32 size;        // total dex size
    u32 offset;      // chunk offset in dex
    u32 data_len;    // payload size of this chunk
    u64 identity;    // capture_key_t identity: signature/checksum prefix
};

struct method_event_data_t {
    u64 begin;
    u32 pid;
    u32 size;

    u64 thread;
    u64 art_method_ptr;

    u32 method_index;
    u32 codeitem_size;
    u32 expected_code_bytes;
    u32 capture_flags;
    u64 code_begin;
    u64 dex_identity; // capture_key_t identity: signature/checksum prefix
    // Monotonic nanoseconds taken at the probe, not when user space read it.
    // The ring buffer queues events, so arrival order is not execution order;
    // this is what lets two events be ordered against each other.
    u64 timestamp_ns;
};

// One event per method execution whose receiver was read from the live frame.
//
// This is the runtime evidence for "which object is actually an Application":
// the receiver pointer comes from the frame's first vreg (`this` for instance
// methods), and the descriptor string is read from the object's runtime class —
// not from any table, so a class the dump never captured still reports by its
// real name. Sent only when the receiver looks like an Application or factory,
// so ordinary method traffic stays untouched.
struct receiver_event_data_t {
    u64 art_method_ptr;  // the executing method, for correlating with method events
    u64 receiver;        // the live object (`this`)
    u64 object_class;    // the runtime class pointer from the object header
    u64 dex_begin;       // resolved from the ArtMethod, for the user-side index walk
    u32 method_index;    // same resolution
    u32 pid;
};

// One event per method entering the JIT compiler.
//
// Methods that run hot are compiled before execution; the interpreter probes
// never see them. The JIT entry point carries the ArtMethod, which is all the
// identification needs: the same DEX-index walk applies, so a JIT-only caller
// reports exactly like an interpreted one.
struct jit_method_event_data_t {
    u64 art_method_ptr;
    u64 dex_begin;       // resolved from the ArtMethod, for the user-side index walk
    u32 method_index;
    u32 pid;
};

// Event for notifying read failures - go should use readRemoteMem
struct dex_read_failure_t {
    u64 begin;       // failed dex begin address
    u32 pid;         // target pid
    u32 size;        // total dex size
    u32 failed_offset; // offset where read failed
    u64 identity;    // capture_key_t identity (DEX signature/checksum prefix)
};

struct layout_debug_event_t {
    u64 art_method_ptr;
    u64 code_item_ptr;
    u64 begin;
    u32 pid;
    u32 size;
    u32 reason;
    u32 source;
};

struct native_buffer_event_t {
    u64 addr;
    u64 size;
    u32 pid;
    u32 source;
    u32 prot;
    u32 flags;
};

typedef struct simple_buf {
    u8 buf[MAX_PERCPU_BUFSIZE];
    u32 offset;
} buf_t;



// Events submission for dex file dumps using ringbuf
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);  // 4MB
} events SEC(".maps");

// Events submission for method execution traces using ringbuf
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);  // 16MB
} method_events SEC(".maps");

// Chunked dex data ring buffer
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);  // 16MB
} dex_chunks SEC(".maps");

// Ring buffer for dex read failure notifications
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} read_failures SEC(".maps");

// Optional layout diagnostics for adapting new ART builds.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} layout_debug_events SEC(".maps");

// Candidate native memory buffers that may contain a DEX before ART sees it.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} native_buffer_events SEC(".maps");

// Ring buffer for JNI RegisterNatives captures
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} jni_events SEC(".maps");

// Live receiver events for Application/factory identification
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 18);
} receiver_events SEC(".maps");

// Framework-held instances, read from the LoadedApk receiver itself.
//
// The framework stores the one Application and the one AppComponentFactory it
// built into fields of the LoadedApk object; whatever the shell replaced, the
// final value in those fields is what the framework actually holds. The probe
// hands over the LoadedApk receiver when a method of that class executes, and
// user space validates each candidate field pointer through the object header
// and the captured DEX tables. No name heuristics anywhere: a pointer that does
// not resolve to an Application (or factory) subclass is not reported, so a
// wrong field offset yields "unknown" rather than a wrong answer.
struct framework_holder_event_data_t {
    u64 loaded_apk;      // the receiver: the LoadedApk instance
    u64 dex_begin;       // for resolving which method ran (debug context)
    u32 method_index;
    u32 pid;
};

// One-shot suppression for receiver events, keyed like the watch list.
//
// A watched method executes many times — `getApplicationContext` is called
// constantly — and the runtime class of its receiver does not change between
// calls. Reporting every execution would flood the ring and evict the event
// that matters (the application's own class executing after the unpack
// finishes) with copies of the shell's. One event per (dex, method) pair is one
// bit of evidence per method, which is all the report can use.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, u64);
    __type(value, u32);
} receiver_seen_map SEC(".maps");

// Methods of android.app.LoadedApk worth inspecting for held instances.
//
// Filled by user space for every captured DEX that defines LoadedApk (the
// framework DEX, present in every process). The probe checks this map with one
// lookup per method execution, so the cost outside LoadedApk methods is nil.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, u64);    // (dex_begin << 32) | method_index
    __type(value, u32);
} loaded_apk_watch_map SEC(".maps");

// One-shot suppression for framework-holder events, same keying.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, u64);
    __type(value, u32);
} loaded_apk_seen_map SEC(".maps");

// Ring for framework-held-instance events.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 16);
} framework_holder_events SEC(".maps");

// Ring for JIT entry events.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 18);
} jit_events SEC(".maps");

// One-shot suppression per ArtMethod: a method is compiled once, and the
// identity answer does not change between compilations.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, u64);
    __type(value, u32);
} jit_seen_map SEC(".maps");

// (dex_begin, method_index) pairs user space wants live receivers for.
//
// User space fills this from the captured class tables and from the manifest:
// "methods declared by classes that inherit Application or
// AppComponentFactory". The key packs both values, because a DEX does not live
// at address zero and a method index alone is ambiguous across files. The probe
// does one hash lookup per method execution and only reserves ring space on a
// hit, so uninstrumented code pays nothing and the identification works on live
// objects rather than on tables.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, u64);    // (dex_begin << 32) | method_index
    __type(value, u32);  // presence flag
} receiver_watch_map SEC(".maps");

// Producer delivery failures remain observable even when the rings are full.
// Slot 0 is the running total; slots 1.. are one per loss source, so a large
// number can be attributed instead of guessed at. Keep the order in step with
// `enum loss_slot` in bpf.c.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 8);
    __type(key, u32);
    __type(value, u64);
} capture_losses SEC(".maps");

// Config map
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct config_t);
} config_map SEC(".maps");

// ART runtime layout map. User space resolves the offsets and writes one entry.
// HASH so that lookup before user-space init returns NULL and the BPF program
// can fall back to default_art_layout instead of reading a zeroed entry.
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct art_layout_t);
} art_layout_map SEC(".maps");

struct capture_key_t {
    u64 addr;
    u64 identity;
    u32 pid;
    u32 size;
};

// dexFileCache map. LRU so a long-running session that sees more than
// max_entries dexes evicts the oldest entry instead of failing the update
// (which would silently re-submit already-seen dexes).
struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10240);
    __type(key, struct capture_key_t);
    __type(value, u32);
} dexFileCache_map SEC(".maps");

// Where a DEX stopped being streamed because the chunk ring was full.
//
// The ring is shared by every DEX in flight. When one cannot reserve, its
// offset does not move, and every later method execution retries that exact
// offset and counts another loss each time. A real run reported 2.7 million
// losses that way while only one address was actually stuck. Recording the
// stalled offset lets the probe skip repeats instead of re-reporting them.
struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10240);
    __type(key, struct capture_key_t);
    __type(value, u32);
} chunkStall_map SEC(".maps");

// methodCodeCache map to track which methods have had their bytecode read.
// LRU for the same reason as dexFileCache_map; an evicted entry just causes
// one bytecode re-read, which user space dedups by content.
struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 100000);
    __type(key, struct capture_key_t);
    __type(value, u64);
} methodCodeCache_map SEC(".maps");


// Percpu global buffer variables

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, buf_t);
} bufs_m SEC(".maps");

// DEX progress is isolated by process, address, size and header identity.
// LRU so the map can't fill
// up and stall chunk transfer; evicting an in-progress entry just restarts
// that dex from offset 0, which the user-space interval merge tolerates.
struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10240);
    __type(key, struct capture_key_t);
    __type(value, u32);
} dexProgress_map SEC(".maps");

struct native_call_key_t { u64 thread; u32 depth; u32 source; };
struct native_depth_key_t { u64 thread; u32 source; u32 padding; };
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct native_depth_key_t);
    __type(value, u32);
} native_copy_depth SEC(".maps");

struct native_copy_args_t {
    u64 dst;
    u64 size;
    u32 source;
};

struct native_alloc_args_t {
    u64 size;
    u32 prot;
    u32 flags;
};

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct native_call_key_t);
    __type(value, struct native_copy_args_t);
} native_copy_args_map SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, u64);
    __type(value, struct native_alloc_args_t);
} native_alloc_args_map SEC(".maps");


#define INVALID_UID_PID ((uid_t)-1)

struct pt_regs;
#define PT_REGS_ARM64 const volatile struct user_pt_regs
#define PT_REGS_PARM1(x) (((PT_REGS_ARM64 *)(x))->regs[0])
#define PT_REGS_PARM2(x) (((PT_REGS_ARM64 *)(x))->regs[1])
#define PT_REGS_PARM3(x) (((PT_REGS_ARM64 *)(x))->regs[2])
#define PT_REGS_PARM4(x) (((PT_REGS_ARM64 *)(x))->regs[3])
#define PT_REGS_PARM5(x) (((PT_REGS_ARM64 *)(x))->regs[4])
#define PT_REGS_PARM6(x) (((PT_REGS_ARM64 *)(x))->regs[5])
#define PT_REGS_PARM7(x) (((PT_REGS_ARM64 *)(x))->regs[6])
#define PT_REGS_PARMX(x, n) (((PT_REGS_ARM64 *)(x))->regs[n])

#define PT_REGS_RET(x) (((PT_REGS_ARM64 *)(x))->regs[30])
/* Works only with CONFIG_FRAME_POINTER */
#define PT_REGS_FP(x) (((PT_REGS_ARM64 *)(x))->regs[29])
#define PT_REGS_RC(x) (((PT_REGS_ARM64 *)(x))->regs[0])
#define PT_REGS_SP(x) (((PT_REGS_ARM64 *)(x))->sp)
#define PT_REGS_IP(x) (((PT_REGS_ARM64 *)(x))->pc)

#define PT_REGS_PARM1_CORE(x) BPF_CORE_READ((PT_REGS_ARM64 *)(x), regs[0])
#define PT_REGS_PARM2_CORE(x) BPF_CORE_READ((PT_REGS_ARM64 *)(x), regs[1])
#define PT_REGS_PARM3_CORE(x) BPF_CORE_READ((PT_REGS_ARM64 *)(x), regs[2])
#define PT_REGS_PARM4_CORE(x) BPF_CORE_READ((PT_REGS_ARM64 *)(x), regs[3])
#define PT_REGS_PARM5_CORE(x) BPF_CORE_READ((PT_REGS_ARM64 *)(x), regs[4])
#define PT_REGS_RET_CORE(x) BPF_CORE_READ((PT_REGS_ARM64 *)(x), regs[30])
#define PT_REGS_FP_CORE(x) BPF_CORE_READ((PT_REGS_ARM64 *)(x), regs[29])
#define PT_REGS_RC_CORE(x) BPF_CORE_READ((PT_REGS_ARM64 *)(x), regs[0])
#define PT_REGS_SP_CORE(x) BPF_CORE_READ((PT_REGS_ARM64 *)(x), sp)
#define PT_REGS_IP_CORE(x) BPF_CORE_READ((PT_REGS_ARM64 *)(x), pc)


#endif
