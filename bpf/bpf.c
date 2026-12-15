//go:build ignore
#include "header.h"
#include "vmlinux.h"

const struct config_t *unused_config_t __attribute__((unused));
const struct art_layout_t *unused_art_layout_t __attribute__((unused));
const struct dex_event_data_t *unused_dex_event_data_t __attribute__((unused));
const struct method_event_data_t *unused_method_event_data_t __attribute__((unused));
const buf_t *unused_buf_t __attribute__((unused));
const struct dex_chunk_event_t *unused_dex_chunk_event_t __attribute__((unused));
const struct dex_read_failure_t *unused_dex_read_failure_t __attribute__((unused));
const struct layout_debug_event_t *unused_layout_debug_event_t __attribute__((unused));
const struct native_buffer_event_t *unused_native_buffer_event_t __attribute__((unused));
const struct jni_method_event_t *unused_jni_method_event_t __attribute__((unused));

#define DEFAULT_SHADOW_FRAME_METHOD_OFFSET 0x08
#define DEFAULT_ART_METHOD_DECLARING_CLASS_OFFSET 0x00
#define DEFAULT_ART_METHOD_DEX_METHOD_INDEX_OFFSET 0x08
#define DEFAULT_ART_METHOD_DATA_OFFSET 0x10
#define DEFAULT_CLASS_DEX_CACHE_OFFSET 0x10
#define DEFAULT_DEX_CACHE_DEX_FILE_OFFSET 0x10
#define DEFAULT_DEX_FILE_BEGIN_OFFSET 0x08
#define DEFAULT_DEX_HEADER_FILE_SIZE_OFFSET 0x20
#define DEFAULT_CODE_ITEM_INSNS_SIZE_OFFSET 0x0c
#define DEFAULT_CODE_ITEM_INSNS_OFFSET 0x10
#define DEX_MAGIC 0x0a786564
#define DEX_HEADER_SIZE 0x70
#define DEX_ENDIAN_CONSTANT 0x12345678
#define MAX_DEX_FILE_SIZE 0x40000000
#define LAYOUT_REASON_ART_CHAIN_FAILED 1
#define LAYOUT_REASON_CODE_ITEM_FAILED 2
#define LAYOUT_SOURCE_ART_CHAIN 1
#define LAYOUT_SOURCE_CODE_ITEM 2
#define NATIVE_SOURCE_MMAP 1
#define NATIVE_SOURCE_MPROTECT 2
#define NATIVE_SOURCE_MEMFD_CREATE 3
#define NATIVE_SOURCE_MEMCPY 4
#define NATIVE_SOURCE_MEMMOVE 5
#define NATIVE_SOURCE_MEMSET 6
#define NATIVE_MAX_COPY_SIZE 0x40000000
#define NATIVE_MIN_COPY_SIZE 0x70

static const struct art_layout_t default_art_layout = {
    .shadow_frame_method_offset = DEFAULT_SHADOW_FRAME_METHOD_OFFSET,
    .art_method_declaring_class_offset = DEFAULT_ART_METHOD_DECLARING_CLASS_OFFSET,
    .art_method_dex_method_index_offset = DEFAULT_ART_METHOD_DEX_METHOD_INDEX_OFFSET,
    .art_method_data_offset = DEFAULT_ART_METHOD_DATA_OFFSET,
    .class_dex_cache_offset = DEFAULT_CLASS_DEX_CACHE_OFFSET,
    .dex_cache_dex_file_offset = DEFAULT_DEX_CACHE_DEX_FILE_OFFSET,
    .dex_file_begin_offset = DEFAULT_DEX_FILE_BEGIN_OFFSET,
    .dex_header_file_size_offset = DEFAULT_DEX_HEADER_FILE_SIZE_OFFSET,
    .code_item_insns_size_offset = DEFAULT_CODE_ITEM_INSNS_SIZE_OFFSET,
    .code_item_insns_offset = DEFAULT_CODE_ITEM_INSNS_OFFSET,
};

// One slot per source, so a five-million count can be attributed instead of
// guessed at. A single total could not tell a full diagnostic ring from a full
// method ring, and those two need opposite fixes.
enum loss_slot {
    LOSS_TOTAL = 0,
    LOSS_EVENTS,        // dex-header ring
    LOSS_METHOD,        // method-execution ring
    LOSS_DEX_CHUNK,     // chunk ring; a full one also triggers the fallback reader
    LOSS_READ_FAILURE,  // read_failure ring
    LOSS_LAYOUT_DEBUG,  // adaption diagnostics ring
    LOSS_NATIVE_BUFFER, // native candidate buffer ring
    LOSS_MAP_UPDATE,    // a hash map update failed
    LOSS_SLOTS_COUNT,
};

static __always_inline void note_capture_loss(enum loss_slot slot) {
    u32 zero = 0;
    u64 *total = bpf_map_lookup_elem(&capture_losses, &zero);
    if (total) __sync_fetch_and_add(total, 1);
    u32 index = (u32)slot;
    u64 *count = bpf_map_lookup_elem(&capture_losses, &index);
    if (count) __sync_fetch_and_add(count, 1);
}

static __always_inline bool valid_uid(uid_t uid) {
	return uid != INVALID_UID_PID;
}

// Returns true when artmethod is a compressed heap reference (only the
// lower 32 bits are populated). Compressed refs happen when ART is built
// with 32-bit HeapReference<Class>; dereferencing them directly would
// fault, so the caller must skip them.
static __always_inline bool is_compressed_ref(u64 artmethod) {
    return (artmethod & 0xFFFFFFFF00000000) == 0;
}

static __always_inline void* untag(void* ptr)
{
    void* tmp = (void*)((long)(ptr)&0x00ffffffffffffff);
    return tmp;
}

static __always_inline u32 current_tgid(void)
{
    return (u32)(bpf_get_current_pid_tgid() >> 32);
}

static __always_inline struct config_t *get_config(void)
{
    u32 zero = 0;
    return (struct config_t *)bpf_map_lookup_elem(&config_map, &zero);
}

static __always_inline struct art_layout_t *get_art_layout(void)
{
    u32 zero = 0;
    struct art_layout_t *layout = (struct art_layout_t *)bpf_map_lookup_elem(&art_layout_map, &zero);
    if (layout) {
        return layout;
    }
    return (struct art_layout_t *)&default_art_layout;
}

static __always_inline void submit_layout_debug_event(
    struct config_t *conf,
    u32 pid,
    u64 art_method_ptr,
    u64 code_item_ptr,
    u64 begin,
    u32 size,
    u32 reason,
    u32 source)
{
    bool layout_debug_enable = conf && conf->debug_layout != 0;
    bool code_item_fallback_enable = !conf || conf->code_item_fallback != 0;
    // reason 0 is the pure diagnostic: it records a layout the ART chain already
    // resolved and produces nothing but a trace line, so it follows `debug_layout`
    // and is off by default. The failure reasons are not diagnostics: they carry
    // a code_item pointer that user space follows to recover a DEX the ART chain
    // could not name, so they stay on with the fallback that consumes them.
    if (!layout_debug_enable) {
        if (reason == 0 || !code_item_fallback_enable) {
            return;
        }
    }
    if (!code_item_fallback_enable && source == LAYOUT_SOURCE_CODE_ITEM) {
        return;
    }
    struct layout_debug_event_t *evt = (struct layout_debug_event_t *)bpf_ringbuf_reserve(
        &layout_debug_events, sizeof(struct layout_debug_event_t), 0);
    if (!evt) {
        note_capture_loss(LOSS_LAYOUT_DEBUG);
        return;
    }
    evt->art_method_ptr = art_method_ptr;
    evt->code_item_ptr = code_item_ptr;
    evt->begin = begin;
    evt->pid = pid;
    evt->size = size;
    evt->reason = reason;
    evt->source = source;
    bpf_ringbuf_submit(evt, BPF_RB_FORCE_WAKEUP);
}

static __always_inline int looks_like_dex_header(u64 addr, u32 dex_header_file_size_offset, u32 *size)
{
    *size = 0;
    if (addr == 0) {
        return 0;
    }
    u32 magic = 0;
    if (bpf_probe_read_user(&magic, sizeof(u32), (void *)untag((void *)addr)) != 0) {
        return 0;
    }
    if (magic != DEX_MAGIC) {
        return 0;
    }
    u32 header_size = 0;
    u32 endian_tag = 0;
    if (bpf_probe_read_user(
            &header_size,
            sizeof(header_size),
            (void *)((unsigned long)untag((void *)addr) + 0x24)) != 0 ||
        bpf_probe_read_user(
            &endian_tag,
            sizeof(endian_tag),
            (void *)((unsigned long)untag((void *)addr) + 0x28)) != 0 ||
        header_size != DEX_HEADER_SIZE || endian_tag != DEX_ENDIAN_CONSTANT) {
        return 0;
    }
    if (bpf_probe_read_user(
            size,
            sizeof(u32),
            (void *)((unsigned long)untag((void *)addr) + dex_header_file_size_offset)) != 0) {
        *size = 0;
        return 0;
    }
    return *size >= NATIVE_MIN_COPY_SIZE && *size <= MAX_DEX_FILE_SIZE;
}

// DexFile::begin_ moved between ART releases (for example from +0x08 to
// +0x18 on Android 15). Try the configured layout first, then the small set
// of layouts used by current 64-bit ART builds. Header validation prevents a
// plausible-looking pointer in another field from being accepted.
static __always_inline int read_valid_dex_begin(
    unsigned char *dex_file_ptr,
    u32 configured_offset,
    u32 dex_header_file_size_offset,
    u64 *begin,
    u32 *size)
{
    u32 offsets[5] = { configured_offset, 0x08, 0x10, 0x18, 0x20 };
#pragma unroll
    for (int i = 0; i < 5; i++) {
        u64 candidate = 0;
        bpf_probe_read_user(&candidate, sizeof(candidate), dex_file_ptr + offsets[i]);
        candidate = (u64)untag((void *)candidate);
        u32 candidate_size = 0;
        if (looks_like_dex_header(candidate, dex_header_file_size_offset, &candidate_size)) {
            *begin = candidate;
            *size = candidate_size;
            return 1;
        }
    }
    *begin = 0;
    *size = 0;
    return 0;
}

static __always_inline void submit_native_buffer_event(
    struct config_t *conf,
    u32 pid,
    u64 addr,
    u64 size,
    u32 source,
    u32 prot,
    u32 flags)
{
    bool native_buffer_scan_enable = !conf || conf->native_buffer_scan != 0;
    if (!native_buffer_scan_enable || addr == 0 || size < NATIVE_MIN_COPY_SIZE || size > NATIVE_MAX_COPY_SIZE) {
        return;
    }
    struct native_buffer_event_t *evt = (struct native_buffer_event_t *)bpf_ringbuf_reserve(
        &native_buffer_events, sizeof(struct native_buffer_event_t), 0);
    if (!evt) {
        note_capture_loss(LOSS_NATIVE_BUFFER);
        return;
    }
    evt->addr = addr;
    evt->size = size;
    evt->pid = pid;
    evt->source = source;
    evt->prot = prot;
    evt->flags = flags;
    bpf_ringbuf_submit(evt, BPF_RB_FORCE_WAKEUP);
}

static __always_inline void submit_dex_chunks_partial(u64 begin, u32 pid, u32 size);

static __always_inline int read_code_item_from_art_method(
    u64 art_method_ptr,
    struct art_layout_t *layout,
    u64 *code_item_ptr)
{
    *code_item_ptr = 0;
    if (bpf_probe_read_user(
            code_item_ptr,
            sizeof(u64),
            (void *)(art_method_ptr + layout->art_method_data_offset)) != 0) {
        return 0;
    }
    *code_item_ptr = (u64)untag((void *)*code_item_ptr);
    return *code_item_ptr != 0;
}

static __always_inline struct capture_key_t dex_key(u32 pid, u64 begin, u32 size)
{
    struct capture_key_t key = { .addr = begin, .pid = pid, .size = size, .identity = ~0ULL };
    // Checksum and signature prefix distinguish common address reuse cases.
    if (bpf_probe_read_user(&key.identity, sizeof(key.identity), (void *)(begin + 8)) != 0)
        key.identity = ~0ULL;
    return key;
}

static __always_inline void submit_dex_from_begin(u32 pid, u64 begin, u32 size)
{
    if (begin == 0 || size == 0 || size > MAX_DEX_FILE_SIZE) {
        return;
    }

    u32 exist = 1;
    struct capture_key_t key = dex_key(pid, begin, size);
    u32 *value = (u32 *)bpf_map_lookup_elem(&dexFileCache_map, &key);
    if (value != 0 && *value == 1) {
        submit_dex_chunks_partial(begin, pid, size);
        return;
    }

    struct dex_event_data_t *dex_evt = (struct dex_event_data_t *)bpf_ringbuf_reserve(&events, sizeof(struct dex_event_data_t), 0);
    if (dex_evt) {
        dex_evt->begin = begin;
        dex_evt->pid = pid;
        dex_evt->size = size;
        dex_evt->identity = key.identity;
        bpf_ringbuf_submit(dex_evt, BPF_RB_FORCE_WAKEUP);
    } else { note_capture_loss(LOSS_EVENTS); }
    submit_dex_chunks_partial(begin, pid, size);
    if (bpf_map_update_elem(&dexFileCache_map, &key, &exist, BPF_ANY) != 0) note_capture_loss(LOSS_MAP_UPDATE);
}

static __always_inline int read_dex_from_art_method(
    u64 art_method_ptr,
    u32 art_method_declaring_class_offset,
    u32 class_dex_cache_offset,
    u32 dex_cache_dex_file_offset,
    u32 dex_file_begin_offset,
    u32 dex_header_file_size_offset,
    u64 *begin,
    u32 *size)
{
    *begin = 0;
    *size = 0;

    u32 declaring_class_ref = 0;
    bpf_probe_read_user(
        &declaring_class_ref,
        sizeof(declaring_class_ref),
        (void *)(art_method_ptr + art_method_declaring_class_offset));
    unsigned char *declaring_class_ptr = (unsigned char *)(u64)declaring_class_ref;
    if (!declaring_class_ptr) {
        return 0;
    }

    u32 dex_cache_ref = 0;
    bpf_probe_read_user(
        &dex_cache_ref,
        sizeof(dex_cache_ref),
        declaring_class_ptr + class_dex_cache_offset);
    unsigned char *dex_cache_ptr = (unsigned char *)(u64)dex_cache_ref;
    if (!dex_cache_ptr) {
        return 0;
    }

    unsigned char *dex_file_ptr = 0;
    bpf_probe_read_user(
        &dex_file_ptr,
        sizeof(u64),
        dex_cache_ptr + dex_cache_dex_file_offset);
    dex_file_ptr = (unsigned char *)untag(dex_file_ptr);
    if (!dex_file_ptr) {
        return 0;
    }

    if (!read_valid_dex_begin(
            dex_file_ptr,
            dex_file_begin_offset,
            dex_header_file_size_offset,
            begin,
            size)) {
        return 0;
    }
    // Strip MTE/PAC tag from the output begin so subsequent BPF chunk reads
    // and user-space process_vm_readv calls all target the canonical address.
    *begin = (u64)untag((void *)*begin);
    return 1;
}

static __always_inline int resolve_dex_from_art_method(
    u64 art_method_ptr,
    struct art_layout_t *layout,
    u64 *begin,
    u32 *size,
    u32 *dex_method_index)
{
    *dex_method_index = 0;
    bpf_probe_read_user(
        dex_method_index,
        sizeof(u32),
        (void *)(art_method_ptr + layout->art_method_dex_method_index_offset));

    if (read_dex_from_art_method(
            art_method_ptr,
            layout->art_method_declaring_class_offset,
            layout->class_dex_cache_offset,
            layout->dex_cache_dex_file_offset,
            layout->dex_file_begin_offset,
            layout->dex_header_file_size_offset,
            begin,
            size)) {
        return 1;
    }

#pragma unroll
    for (int class_slot = 0; class_slot < 4; class_slot++) {
        u32 class_dex_cache_offset = 0x10 + class_slot * 8;
#pragma unroll
        for (int dex_cache_slot = 0; dex_cache_slot < 4; dex_cache_slot++) {
            u32 dex_cache_dex_file_offset = 0x10 + dex_cache_slot * 8;
            if (read_dex_from_art_method(
                    art_method_ptr,
                    layout->art_method_declaring_class_offset,
                    class_dex_cache_offset,
                    dex_cache_dex_file_offset,
                    layout->dex_file_begin_offset,
                    layout->dex_header_file_size_offset,
                    begin,
                    size)) {
                return 1;
            }
        }
    }
    return 0;
}

static __always_inline 
u32 read_method_bytecode(u64 art_method_ptr, u32 *codeitem_size) {
    *codeitem_size = 0;
    
    // Get the CodeItem pointer from ArtMethod
    struct art_layout_t *layout = get_art_layout();
    u64 code_item_ptr = 0;
    if (!read_code_item_from_art_method(art_method_ptr, layout, &code_item_ptr)) {
        return 0; // No bytecode (native method or abstract)
    }
    
    // Read CodeItem header to get insns_size_in_code_units
    u32 insns_size = 0;
    if (bpf_probe_read_user(&insns_size, sizeof(u32), (void *)(code_item_ptr + layout->code_item_insns_size_offset)) != 0) {
        return 0;
    }
    
    if (insns_size == 0 || insns_size > 0x10000) { // Sanity check
        return 0;
    }

    *codeitem_size = insns_size * 2; // Convert to bytes
    
    // Get per-CPU buffer
    u32 zero = 0;
    buf_t *buf = (buf_t *)bpf_map_lookup_elem(&bufs_m, &zero);
    if (!buf) {
        return 0;
    }
    
    // Read bytecode into buffer
    u32 bytes_to_read = *codeitem_size;
    if (bytes_to_read > MAX_PERCPU_BUFSIZE - sizeof(struct method_event_data_t)) {
        bytes_to_read = MAX_PERCPU_BUFSIZE - sizeof(struct method_event_data_t);
        *codeitem_size = bytes_to_read;
    }
    
    // Re-clamp via inline asm so the verifier sees a hard upper bound on the
    // register actually used in bpf_probe_read_user. Using "+r" (input/output)
    // is required so the C variable picks up the clamped register; an input-
    // only "r" leaves bytes_to_read unchanged at the C level and the verifier
    // can lose the bound after the C-side compare above.
    asm volatile("if %[size] < %[max] goto +1;\n"
    "%[size] = %[max];\n"
    : [size] "+r"(bytes_to_read)
    : [max] "i"(MAX_PERCPU_BUFSIZE - sizeof(struct method_event_data_t)));

    if (bpf_probe_read_user(buf->buf + sizeof(struct method_event_data_t), bytes_to_read,
	                            (void *)(code_item_ptr + layout->code_item_insns_offset)) != 0) {
        *codeitem_size = 0;
        return 0;
    }
    
    return 1;
}

static __always_inline
void submit_method_event_with_bytecode(u64 begin, u32 pid, u32 size, u64 art_method_ptr, 
                                       u32 method_index, u32 codeitem_size) {
    if (codeitem_size > 0) {
        // Submit with bytecode using variable-length ringbuf
        u32 zero = 0;
        buf_t *buf = (buf_t *)bpf_map_lookup_elem(&bufs_m, &zero);
        if (!buf) {
            return;
        }
        
        struct method_event_data_t *method_evt = (struct method_event_data_t *)buf->buf;
        method_evt->begin = begin;
        method_evt->pid = pid;
        method_evt->size = size;
        method_evt->art_method_ptr = art_method_ptr;
        method_evt->method_index = method_index;
        method_evt->codeitem_size = codeitem_size;
        method_evt->thread = bpf_get_current_pid_tgid();
        method_evt->expected_code_bytes = codeitem_size;
        method_evt->capture_flags = 0;
        method_evt->code_begin = 0;
        // The identity is resolved in user space. Reading it here cost the
        // verifier a user-memory read on every method event, which pushed the
        // program past the 1,000,000-instruction verification budget and made
        // it fail to load with "BPF program is too large".
        method_evt->dex_identity = METHOD_DEX_IDENTITY_UNRESOLVED;
        method_evt->timestamp_ns = bpf_ktime_get_ns();
        u64 code_item = 0;
        struct art_layout_t *layout = get_art_layout();
        u32 insns = 0;
        if (read_code_item_from_art_method(art_method_ptr, layout, &code_item)
            && bpf_probe_read_user(&insns, sizeof(insns), (void *)(code_item + layout->code_item_insns_size_offset)) == 0
            && insns <= 0x10000) {
            method_evt->expected_code_bytes = insns * 2;
            method_evt->code_begin = code_item + layout->code_item_insns_offset;
        }
        if (method_evt->expected_code_bytes != codeitem_size) method_evt->capture_flags = 1;
        struct capture_key_t cache_key = { .addr = art_method_ptr, .identity = code_item,
            .pid = pid, .size = method_evt->expected_code_bytes };
        // The fingerprint samples the whole code item at a fixed stride so a packer
        // restoring a method's tail into the same address and length is still seen
        // as a change. Both the count and the stride are compile-time constants:
        // a loop bounded by the runtime length costs the verifier one jump per
        // iteration and blew past the kernel's 8192-jump limit, which is why the
        // program failed to load with `sequence of 8193 jumps is too complex`.
        // The loop stays rolled; unrolling it pushed register pressure past the
        // 512-byte BPF stack limit.
        //
        // Samples past codeitem_size are masked to zero arithmetically instead of
        // with a compare, which keeps the rolled body branch-free. Without the mask
        // a short method would hash whatever the previous probe left in the
        // per-CPU buffer and its fingerprint would never settle, defeating the
        // dedup.
        u64 fingerprint = 1469598103934665603ULL;
        for (u32 i = 0; i < METHOD_FINGERPRINT_SAMPLES; i++) {
            u32 offset = i * METHOD_FINGERPRINT_STRIDE;
            u32 present = (offset - codeitem_size) >> 31;
            u8 byte = buf->buf[sizeof(struct method_event_data_t) + offset]
                      & (u8)(0u - present);
            fingerprint = (fingerprint ^ byte) * 1099511628211ULL;
        }
        // The strided samples can end short of the last bytes (a full 16320-byte
        // payload stops at sample 16128), and the tail is exactly where a packer
        // restores bytecode. Hash the final byte as well so no restored tail can
        // slip past the cache; this branch of the caller guarantees
        // codeitem_size > 0, so the index is well defined.
        u32 tail_offset = codeitem_size - 1;
        asm volatile("if %[off] < %[max] goto +1;\n"
        "%[off] = %[max];\n"
        : [off] "+r"(tail_offset)
        : [max] "i"(METHOD_PAYLOAD_SPAN_MAX));
        fingerprint = (fingerprint ^ buf->buf[sizeof(struct method_event_data_t) + tail_offset])
                      * 1099511628211ULL;
        fingerprint = (fingerprint ^ codeitem_size) * 1099511628211ULL;
        u64 *cached = bpf_map_lookup_elem(&methodCodeCache_map, &cache_key);
        if (!method_evt->capture_flags && cached && *cached == fingerprint) return;
        
        u32 total_size = sizeof(struct method_event_data_t) + codeitem_size;
        // Use "+r" so total_size actually picks up the clamped register —
        // matches the bpf_probe_read_user clamp idiom used elsewhere in this
        // file. An input-only "r" would let the verifier (and the next read)
        // see the original, possibly unbounded value.
        asm volatile("if %[size] < %[max] goto +1;\n"
        "%[size] = %[max];\n"
        : [size] "+r"(total_size)
        : [max] "i"(MAX_PERCPU_BUFSIZE));
        if (bpf_ringbuf_output(&method_events, buf->buf, total_size, BPF_RB_FORCE_WAKEUP) == 0) {
            if (!method_evt->capture_flags)
                bpf_map_update_elem(&methodCodeCache_map, &cache_key, &fingerprint, BPF_ANY);
        } else { note_capture_loss(LOSS_METHOD); }
    } else {
        // Submit without bytecode using fixed-size structure
        struct method_event_data_t *method_evt = (struct method_event_data_t *)bpf_ringbuf_reserve(&method_events, sizeof(struct method_event_data_t), 0);
        if (method_evt) {
            method_evt->begin = begin;
            method_evt->pid = pid;
            method_evt->size = size;
            method_evt->art_method_ptr = art_method_ptr;
            method_evt->method_index = method_index;
            method_evt->codeitem_size = 0;
            method_evt->thread = bpf_get_current_pid_tgid();
            method_evt->expected_code_bytes = 0;
            method_evt->capture_flags = 0;
            method_evt->code_begin = 0;
            // The identity is resolved in user space. Reading it here cost the
        // verifier a user-memory read on every method event, which pushed the
        // program past the 1,000,000-instruction verification budget and made
        // it fail to load with "BPF program is too large".
        method_evt->dex_identity = METHOD_DEX_IDENTITY_UNRESOLVED;
            method_evt->timestamp_ns = bpf_ktime_get_ns();
            struct art_layout_t *layout = get_art_layout();
            u64 item = 0;
            u32 insns = 0;
            if (read_code_item_from_art_method(art_method_ptr, layout, &item)
                && bpf_probe_read_user(&insns, sizeof(insns), (void *)(item + layout->code_item_insns_size_offset)) == 0
                && insns <= 0x10000) {
                method_evt->expected_code_bytes = insns * 2;
                method_evt->code_begin = item + layout->code_item_insns_offset;
                method_evt->capture_flags = insns ? 1 : 0;
            }
            bpf_ringbuf_submit(method_evt, BPF_RB_FORCE_WAKEUP);
        } else { note_capture_loss(LOSS_METHOD); }
    }
}

// Max chunks per invocation to control runtime.
//
// The chunk ring is 16MB and each record reserves a fixed 128KB, so 128 records
// fill it exactly. With the old limit of 128 one probe invocation could take the
// whole ring, and since this runs on every method execution the next call found
// it full and reported a loss without moving its offset. That is how a single
// stalled DEX produced 2.7 million "losses". A small per-call budget leaves room
// for the other DEXes in flight and lets user space keep draining between calls.
#define MAX_CHUNKS_PER_CALL 8

static __always_inline void submit_dex_chunks_partial(u64 begin, u32 pid, u32 size) {
    if (size == 0) return;

    // load current progress
    struct capture_key_t key = dex_key(pid, begin, size);
    u32 *pnext = (u32 *)bpf_map_lookup_elem(&dexProgress_map, &key);
    u32 next_off = 0;
    if (pnext) {
        next_off = *pnext;
        if (next_off >= size) {
            return; // completed
        }
    }
    // This offset already failed to reserve. Retrying it on every method
    // execution cannot succeed while the ring is full, and counting each retry
    // buries the real number. User space reads the DEX by address anyway, so
    // the probe stops re-reporting the same stall and lets the next DEX proceed.
    u32 *stalled = (u32 *)bpf_map_lookup_elem(&chunkStall_map, &key);
    if (stalled && *stalled == next_off) {
        return;
    }
    int clear_stall = stalled != 0;

    // compute max payload per record
    const u32 hdr_sz = sizeof(struct dex_chunk_event_t);
    const u32 max_payload = RINGBUF_SIZE - hdr_sz;

    #pragma unroll
    for (int i = 0; i < MAX_CHUNKS_PER_CALL; i++) {
        if (next_off >= size) {
            break;
        }

        u32 remain = size > next_off ? size - next_off : 0;
        if (remain == 0) {
            break;
        }
        u32 payload = remain;
        if (payload > max_payload) {
            payload = max_payload;
        }

        // Reserve fixed-size space in ringbuf (use constant size for verifier)
        struct dex_chunk_event_t *evt = (struct dex_chunk_event_t *)bpf_ringbuf_reserve(&dex_chunks, RINGBUF_SIZE, 0);
        if (!evt) {
            note_capture_loss(LOSS_DEX_CHUNK);
            // Remember which offset could not be served so the retries that
            // follow do not each count another loss.
            bpf_map_update_elem(&chunkStall_map, &key, &next_off, BPF_ANY);
            // Failed to reserve, stop processing
            // Notify user space about read failure so it can use a fallback reader.
            struct dex_read_failure_t *failure_evt = (struct dex_read_failure_t *)bpf_ringbuf_reserve(&read_failures, sizeof(struct dex_read_failure_t), 0);
            if (failure_evt) {
                failure_evt->begin = begin;
                failure_evt->pid = pid;
                failure_evt->size = size;
                failure_evt->failed_offset = next_off;
                failure_evt->identity = key.identity;
                bpf_ringbuf_submit(failure_evt, BPF_RB_FORCE_WAKEUP);
            } else { note_capture_loss(LOSS_READ_FAILURE); }
            break;
        }

        // Fill the event header
        evt->begin = begin;
        evt->pid = pid;
        evt->size = size;
        evt->offset = next_off;
        evt->data_len = payload;
        evt->identity = key.identity;

        // read user memory into buffer after header
        u32 read_size = payload;
        asm volatile("if %[size] < %[max] goto +1;\n"
                     "%[size] = %[max];\n"
                     : [size] "+r"(read_size)
                     : [max] "i"(max_payload));
        int ret = bpf_probe_read_user((void *)((char *)evt + sizeof(*evt)), read_size, (void *)(begin + next_off));
        if (ret != 0) {
            bpf_ringbuf_discard(evt, 0);
            // Notify user space about read failure so it can use a fallback reader.
            struct dex_read_failure_t *failure_evt = (struct dex_read_failure_t *)bpf_ringbuf_reserve(&read_failures, sizeof(struct dex_read_failure_t), 0);
            if (failure_evt) {
                failure_evt->begin = begin;
                failure_evt->pid = pid;
                failure_evt->size = size;
                failure_evt->failed_offset = next_off;
                failure_evt->identity = key.identity;
                bpf_ringbuf_submit(failure_evt, BPF_RB_FORCE_WAKEUP);
            } else { note_capture_loss(LOSS_READ_FAILURE); }
            break;
        }

        // Submit the filled event
        bpf_ringbuf_submit(evt, BPF_RB_FORCE_WAKEUP);

        next_off += payload;
        // Progress moved past the recorded stall, so that offset is no longer
        // the one to skip. A later stall records its own offset.
        if (clear_stall) {
            bpf_map_delete_elem(&chunkStall_map, &key);
            clear_stall = 0;
        }
    }

    // store progress
    if (bpf_map_update_elem(&dexProgress_map, &key, &next_off, BPF_ANY) != 0) note_capture_loss(LOSS_MAP_UPDATE);
}

// Emits one receiver event when the executing ArtMethod is on the watch list.
//
// The watch list is user space's decision ("methods of Application and factory
// classes"), so the kernel only answers "is this ArtMethod interesting" with one
// hash lookup. The receiver itself is read from the frame's first vreg, and the
// runtime class from the object header: evidence about the live object, not
// about any table.
static __always_inline void maybe_submit_receiver_event(
    struct config_t *conf,
    u32 pid,
    const unsigned char *shadow_frame_ptr,
    u32 vreg_offset,
    u64 dex_begin,
    u32 method_index)
{
    if (shadow_frame_ptr == 0 || dex_begin == 0) {
        return;
    }
    u64 key = (dex_begin << 32) | (u64)method_index;
    if (bpf_map_lookup_elem(&receiver_watch_map, &key) == NULL) {
        return;
    }
    // Already reported once for this (dex, method): the receiver's runtime
    // class does not change between executions of the same method.
    u32 one = 1;
    if (bpf_map_update_elem(&receiver_seen_map, &key, &one, BPF_ANY) != 0) {
        return;
    }

    u64 receiver = 0;
    if (bpf_probe_read_user(
            &receiver, sizeof(receiver), shadow_frame_ptr + vreg_offset) != 0) {
        return;
    }
    receiver = (u64)untag((void *)receiver);
    if (receiver < 0x1000) {
        return;
    }

    // Object header on 64-bit: the class pointer is the first word. Heap
    // pointers in ART carry a low tag bit on some builds; strip it the same way
    // every other pointer here does.
    u64 object_class = 0;
    if (bpf_probe_read_user(
            &object_class, sizeof(object_class), (void *)untag((void *)receiver)) != 0) {
        return;
    }
    object_class = (u64)untag((void *)object_class);
    if (object_class < 0x1000) {
        return;
    }

    struct receiver_event_data_t *event =
        bpf_ringbuf_reserve(&receiver_events, sizeof(*event), 0);
    if (!event) {
        return;
    }
    event->art_method_ptr = 0;
    event->receiver = receiver;
    event->object_class = object_class;
    event->dex_begin = dex_begin;
    event->method_index = method_index;
    event->pid = pid;
    bpf_ringbuf_submit(event, 0);
}

// Reports the LoadedApk receiver once per (dex, method) pair.
//
// The fields user space wants (`mApplication`, `mAppComponentFactory`) are
// stable once written, so one event per method suffices; user space reads the
// field values itself from the handed-over object.
static __always_inline void maybe_submit_framework_holder_event(
    struct config_t *conf,
    u32 pid,
    const unsigned char *shadow_frame_ptr,
    u32 vreg_offset,
    u64 dex_begin,
    u32 method_index)
{
    if (shadow_frame_ptr == 0 || dex_begin == 0) {
        return;
    }
    u64 key = (dex_begin << 32) | (u64)method_index;
    if (bpf_map_lookup_elem(&loaded_apk_watch_map, &key) == NULL) {
        return;
    }
    u32 one = 1;
    if (bpf_map_update_elem(&loaded_apk_seen_map, &key, &one, BPF_ANY) != 0) {
        return;
    }
    u64 receiver = 0;
    if (bpf_probe_read_user(
            &receiver, sizeof(receiver), shadow_frame_ptr + vreg_offset) != 0) {
        return;
    }
    receiver = (u64)untag((void *)receiver);
    if (receiver < 0x1000) {
        return;
    }
    struct framework_holder_event_data_t *event =
        bpf_ringbuf_reserve(&framework_holder_events, sizeof(*event), 0);
    if (!event) {
        return;
    }
    event->loaded_apk = receiver;
    event->dex_begin = dex_begin;
    event->method_index = method_index;
    event->pid = pid;
    bpf_ringbuf_submit(event, 0);
}

static __always_inline int handle_art_method_with_frame(
    struct config_t *conf,
    u32 pid,
    u64 art_method_ptr,
    const unsigned char *shadow_frame_ptr,
    u32 vreg_offset);

static __always_inline int handle_art_method(struct config_t *conf, u32 pid, u64 art_method_ptr)
{
    return handle_art_method_with_frame(conf, pid, art_method_ptr, 0, 0);
}

static __always_inline int handle_art_method_with_frame(
    struct config_t *conf,
    u32 pid,
    u64 art_method_ptr,
    const unsigned char *shadow_frame_ptr,
    u32 vreg_offset)
{
    if (is_compressed_ref(art_method_ptr)) {
        return 0;
    }

    struct art_layout_t *layout = get_art_layout();
    u32 dex_method_index = 0;
    u64 begin = 0;
    u32 size = 0;
    if (!resolve_dex_from_art_method(art_method_ptr, layout, &begin, &size, &dex_method_index)) {
        u64 code_item_ptr = 0;
        if (read_code_item_from_art_method(art_method_ptr, layout, &code_item_ptr)) {
            submit_layout_debug_event(
                conf,
                pid,
                art_method_ptr,
                code_item_ptr,
                0,
                0,
                LAYOUT_REASON_ART_CHAIN_FAILED,
                LAYOUT_SOURCE_CODE_ITEM);
        } else {
            submit_layout_debug_event(
                conf,
                pid,
                art_method_ptr,
                0,
                0,
                0,
                LAYOUT_REASON_CODE_ITEM_FAILED,
                LAYOUT_SOURCE_CODE_ITEM);
        }
        return 0;
    }

    if (begin == 0 || size == 0) {
        return 0;
    }
    maybe_submit_receiver_event(conf, pid, shadow_frame_ptr, vreg_offset, begin, dex_method_index);
    maybe_submit_framework_holder_event(conf, pid, shadow_frame_ptr, vreg_offset, begin, dex_method_index);
    u8 ch = 0;
    bpf_probe_read_user(&ch, sizeof(u8), (void *)untag((void *)begin));
    if (ch != 0x64) {
        return 0;
    }

    submit_layout_debug_event(
        conf,
        pid,
        art_method_ptr,
        0,
        begin,
        size,
        0,
        LAYOUT_SOURCE_ART_CHAIN);

    submit_dex_from_begin(pid, begin, size);

    u32 codeitem_size = 0;
    read_method_bytecode(art_method_ptr, &codeitem_size);
    submit_method_event_with_bytecode(
        begin, pid, size, art_method_ptr, dex_method_index, codeitem_size);
    return 0;
}

static __always_inline
bool trace_allowed(struct config_t *conf, u32 pid, u32 uid)
{
    if (!conf || !valid_uid(conf->uid)) return false;

    // UID always gates: every event carries the target's UID or it is dropped.
    if (conf->uid != uid) {
        return false;
    }
    // PID gates only when user space knows it. The early-attach mode probes the
    // libart inode before the target exists (pid 0): the UID filter alone keeps
    // the run correct, and the first event after fork-and-attach is captured
    // instead of the first event after user space noticed the new PID.
    if (valid_uid(conf->pid)) {
        if (conf->pid != pid) {
            return false;
        }
    }
    return true;
}

SEC("uprobe/libart_execute")
int uprobe_libart_execute(struct pt_regs *ctx)
{
    u32 pid = current_tgid();
    struct config_t *conf = get_config();
    if (!trace_allowed(conf, pid, bpf_get_current_uid_gid())){
        return 0;
    }

    struct art_layout_t *layout = get_art_layout();
    unsigned char *shadow_frame_ptr = (unsigned char *)PT_REGS_PARM3(ctx);

    u64 art_method_ptr = 0;
    bpf_probe_read_user(
        &art_method_ptr,
        sizeof(u64),
        shadow_frame_ptr + layout->shadow_frame_method_offset);
    return handle_art_method_with_frame(conf, pid, art_method_ptr, shadow_frame_ptr, conf->shadow_frame_vreg_offset);
}

SEC("uprobe/libart_executeNterpImpl")
int uprobe_libart_executeNterpImpl(struct pt_regs *ctx)
{
    u32 pid = current_tgid();
    struct config_t *conf = get_config();
    if (!trace_allowed(conf, pid, bpf_get_current_uid_gid())){
        return 0;
    }

    u64 art_method_ptr = (u64)PT_REGS_PARM1(ctx);
    return handle_art_method(conf, pid, art_method_ptr);
}

// NterpOpInvoke
SEC("uprobe/libart_nterpOpInvoke")
int uprobe_libart_nterpOpInvoke(struct pt_regs *ctx)
{
    u32 pid = current_tgid();
    struct config_t *conf = get_config();
    if (!trace_allowed(conf, pid, bpf_get_current_uid_gid())){
        return 0;
    }

    u64 art_method_ptr = (u64)PT_REGS_PARM1(ctx);
    return handle_art_method(conf, pid, art_method_ptr);
}

// JIT compile entry. x0 is the ArtMethod being compiled.
//
// Methods the runtime compiles are invisible to the interpreter probes; this is
// the same identification through the other execution path. The UID filter
// applies as everywhere; one event per ArtMethod.
SEC("uprobe/libart_jitCompile")
int uprobe_libart_jitCompile(struct pt_regs *ctx)
{
    u32 pid = current_tgid();
    struct config_t *conf = get_config();
    if (!trace_allowed(conf, pid, bpf_get_current_uid_gid())) {
        return 0;
    }
    u64 art_method_ptr = (u64)PT_REGS_PARM1(ctx);
    if (art_method_ptr == 0 || is_compressed_ref(art_method_ptr)) {
        return 0;
    }
    if (bpf_map_lookup_elem(&jit_seen_map, &art_method_ptr) != NULL) {
        return 0;
    }
    u32 one = 1;
    if (bpf_map_update_elem(&jit_seen_map, &art_method_ptr, &one, BPF_ANY) != 0) {
        return 0;
    }
    struct art_layout_t *layout = get_art_layout();
    u64 dex_begin = 0;
    u32 size = 0;
    u32 method_index = 0;
    if (!resolve_dex_from_art_method(art_method_ptr, layout, &dex_begin, &size, &method_index)) {
        return 0;
    }
    struct jit_method_event_data_t *event =
        bpf_ringbuf_reserve(&jit_events, sizeof(*event), 0);
    if (!event) {
        return 0;
    }
    event->art_method_ptr = art_method_ptr;
    event->dex_begin = dex_begin;
    event->method_index = method_index;
    event->pid = pid;
    bpf_ringbuf_submit(event, 0);
    return 0;
}

// DexFile::DexFile constructor. On AArch64 C++ ABI, x1 is base.
SEC("uprobe/libart_dexFileCtor")
int uprobe_libart_dexFileCtor(struct pt_regs *ctx)
{
    u32 pid = current_tgid();
    struct config_t *conf = get_config();
    if (!trace_allowed(conf, pid, bpf_get_current_uid_gid())){
        return 0;
    }

    struct art_layout_t *layout = get_art_layout();
    u64 begin = (u64)PT_REGS_PARM2(ctx);
    u32 size = 0;
    if (looks_like_dex_header(begin, layout->dex_header_file_size_offset, &size)) {
        submit_dex_from_begin(pid, begin, size);
    }
    return 0;
}

SEC("uprobe/libc_memcpy")
int uprobe_libc_memcpy(struct pt_regs *ctx)
{
    u32 pid = current_tgid();
    struct config_t *conf = get_config();
    if (!trace_allowed(conf, pid, bpf_get_current_uid_gid())){
        return 0;
    }
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 size = (u64)PT_REGS_PARM3(ctx);
    struct native_copy_args_t args = {};
    args.dst = (u64)PT_REGS_PARM1(ctx);
    args.size = size;
    args.source = NATIVE_SOURCE_MEMCPY;
    struct native_depth_key_t depth_key = { .thread = pid_tgid, .source = NATIVE_SOURCE_MEMCPY };
    u32 *old_depth = bpf_map_lookup_elem(&native_copy_depth, &depth_key);
    u32 depth = old_depth ? *old_depth + 1 : 1;
    struct native_call_key_t key = { .thread = pid_tgid, .depth = depth, .source = NATIVE_SOURCE_MEMCPY };
    if (bpf_map_update_elem(&native_copy_depth, &depth_key, &depth, BPF_ANY)
        || bpf_map_update_elem(&native_copy_args_map, &key, &args, BPF_ANY)) note_capture_loss(LOSS_MAP_UPDATE);
    return 0;
}

SEC("uretprobe/libc_memcpy")
int uretprobe_libc_memcpy(struct pt_regs *ctx)
{
    // Same uid/pid gate as every other probe: an unretsuffix runs on every
    // process that calls into libc, and without this check the map lookup and
    // bytecode scan below would run device-wide on each call.
    if (!trace_allowed(get_config(), current_tgid(), bpf_get_current_uid_gid())) {
        return 0;
    }
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct native_depth_key_t depth_key = { .thread = pid_tgid, .source = NATIVE_SOURCE_MEMCPY };
    u32 *depth_ptr = bpf_map_lookup_elem(&native_copy_depth, &depth_key);
    if (!depth_ptr || !*depth_ptr) return 0;
    u32 depth = *depth_ptr;
    struct native_call_key_t key = { .thread = pid_tgid, .depth = depth, .source = NATIVE_SOURCE_MEMCPY };
    if (depth > 1) { depth--; if (bpf_map_update_elem(&native_copy_depth, &depth_key, &depth, BPF_ANY) != 0) note_capture_loss(LOSS_MAP_UPDATE); }
    else bpf_map_delete_elem(&native_copy_depth, &depth_key);
    struct native_copy_args_t *args = bpf_map_lookup_elem(&native_copy_args_map, &key);
    if (!args) {
        return 0;
    }
    struct art_layout_t *layout = get_art_layout();
    u32 dex_size = 0;
    if (args->size >= DEX_HEADER_SIZE && looks_like_dex_header(args->dst, layout->dex_header_file_size_offset, &dex_size) && dex_size <= args->size) {
        struct config_t *conf = get_config();
        submit_native_buffer_event(conf, (u32)(pid_tgid >> 32), args->dst, dex_size, args->source, 0, 0);
    }
    bpf_map_delete_elem(&native_copy_args_map, &key);
    return 0;
}

SEC("uprobe/libc_memmove")
int uprobe_libc_memmove(struct pt_regs *ctx)
{
    u32 pid = current_tgid();
    struct config_t *conf = get_config();
    if (!trace_allowed(conf, pid, bpf_get_current_uid_gid())){
        return 0;
    }
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 size = (u64)PT_REGS_PARM3(ctx);
    struct native_copy_args_t args = {};
    args.dst = (u64)PT_REGS_PARM1(ctx);
    args.size = size;
    args.source = NATIVE_SOURCE_MEMMOVE;
    struct native_depth_key_t depth_key = { .thread = pid_tgid, .source = NATIVE_SOURCE_MEMMOVE };
    u32 *old_depth = bpf_map_lookup_elem(&native_copy_depth, &depth_key);
    u32 depth = old_depth ? *old_depth + 1 : 1;
    struct native_call_key_t key = { .thread = pid_tgid, .depth = depth, .source = NATIVE_SOURCE_MEMMOVE };
    if (bpf_map_update_elem(&native_copy_depth, &depth_key, &depth, BPF_ANY)
        || bpf_map_update_elem(&native_copy_args_map, &key, &args, BPF_ANY)) note_capture_loss(LOSS_MAP_UPDATE);
    return 0;
}

SEC("uretprobe/libc_memmove")
int uretprobe_libc_memmove(struct pt_regs *ctx)
{
    // Same uid/pid gate as every other probe: an unretsuffix runs on every
    // process that calls into libc, and without this check the map lookup and
    // bytecode scan below would run device-wide on each call.
    if (!trace_allowed(get_config(), current_tgid(), bpf_get_current_uid_gid())) {
        return 0;
    }
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct native_depth_key_t depth_key = { .thread = pid_tgid, .source = NATIVE_SOURCE_MEMMOVE };
    u32 *depth_ptr = bpf_map_lookup_elem(&native_copy_depth, &depth_key);
    if (!depth_ptr || !*depth_ptr) return 0;
    u32 depth = *depth_ptr;
    struct native_call_key_t key = { .thread = pid_tgid, .depth = depth, .source = NATIVE_SOURCE_MEMMOVE };
    if (depth > 1) { depth--; if (bpf_map_update_elem(&native_copy_depth, &depth_key, &depth, BPF_ANY) != 0) note_capture_loss(LOSS_MAP_UPDATE); }
    else bpf_map_delete_elem(&native_copy_depth, &depth_key);
    struct native_copy_args_t *args = bpf_map_lookup_elem(&native_copy_args_map, &key);
    if (!args) {
        return 0;
    }
    struct art_layout_t *layout = get_art_layout();
    u32 dex_size = 0;
    if (args->size >= DEX_HEADER_SIZE && looks_like_dex_header(args->dst, layout->dex_header_file_size_offset, &dex_size) && dex_size <= args->size) {
        struct config_t *conf = get_config();
        submit_native_buffer_event(conf, (u32)(pid_tgid >> 32), args->dst, dex_size, args->source, 0, 0);
    }
    bpf_map_delete_elem(&native_copy_args_map, &key);
    return 0;
}

SEC("uprobe/libc_mmap")
int uprobe_libc_mmap(struct pt_regs *ctx)
{
    u32 pid = current_tgid();
    struct config_t *conf = get_config();
    if (!trace_allowed(conf, pid, bpf_get_current_uid_gid())){
        return 0;
    }
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct native_alloc_args_t args = {};
    args.size = (u64)PT_REGS_PARM2(ctx);
    args.prot = (u32)PT_REGS_PARM3(ctx);
    args.flags = (u32)PT_REGS_PARM4(ctx);
    if (args.size == 0 || args.size > NATIVE_MAX_COPY_SIZE) {
        return 0;
    }
    if (bpf_map_update_elem(&native_alloc_args_map, &pid_tgid, &args, BPF_ANY) != 0) note_capture_loss(LOSS_MAP_UPDATE);
    return 0;
}

SEC("uretprobe/libc_mmap")
int uretprobe_libc_mmap(struct pt_regs *ctx)
{
    // Same uid/pid gate as every other probe: an unretsuffix runs on every
    // process that calls into libc, and without this check the map lookup and
    // bytecode scan below would run device-wide on each call.
    if (!trace_allowed(get_config(), current_tgid(), bpf_get_current_uid_gid())) {
        return 0;
    }
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct native_alloc_args_t *args = (struct native_alloc_args_t *)bpf_map_lookup_elem(&native_alloc_args_map, &pid_tgid);
    if (!args) {
        return 0;
    }
    u64 addr = (u64)PT_REGS_RC(ctx);
    if (addr != (u64)-1) {
        struct config_t *conf = get_config();
        submit_native_buffer_event(conf, (u32)(pid_tgid >> 32), addr, args->size, NATIVE_SOURCE_MMAP, args->prot, args->flags);
    }
    bpf_map_delete_elem(&native_alloc_args_map, &pid_tgid);
    return 0;
}

SEC("uprobe/libc_mprotect")
int uprobe_libc_mprotect(struct pt_regs *ctx)
{
    u32 pid = current_tgid();
    struct config_t *conf = get_config();
    if (!trace_allowed(conf, pid, bpf_get_current_uid_gid())){
        return 0;
    }
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 addr = (u64)PT_REGS_PARM1(ctx);
    u64 size = (u64)PT_REGS_PARM2(ctx);
    u32 prot = (u32)PT_REGS_PARM3(ctx);
    submit_native_buffer_event(conf, (u32)(pid_tgid >> 32), addr, size, NATIVE_SOURCE_MPROTECT, prot, 0);
    return 0;
}

// uretprobe_libc_memfd_create stub removed — the original empty body was
// dead code. If memfd_create coverage is needed later, re-add a real probe
// that calls submit_native_buffer_event like the mmap uretprobe.

// ClassLinker::RegisterDexFile(ClassLinker* this, DexFile const& dex,
//                              ObjPtr<ClassLoader> loader). On AArch64 C++ ABI
// PARM2 (x1) is the DexFile pointer, which lets us recover dex begin/size the
// same way uprobe_libart_verifyClass does for stripped ROMs that inline the
// DexFile constructor.
SEC("uprobe/libart_registerDexFile")
int uprobe_libart_registerDexFile(struct pt_regs *ctx)
{
    u32 pid = current_tgid();
    struct config_t *conf = get_config();
    if (!trace_allowed(conf, pid, bpf_get_current_uid_gid())){
        return 0;
    }

    unsigned char *dex_file_ptr = (unsigned char *)PT_REGS_PARM2(ctx);
    dex_file_ptr = (unsigned char *)untag(dex_file_ptr);
    if (!dex_file_ptr) {
        return 0;
    }

    struct art_layout_t *layout = get_art_layout();
    u64 begin = 0;
    u32 size = 0;
    if (read_valid_dex_begin(
            dex_file_ptr,
            layout->dex_file_begin_offset,
            layout->dex_header_file_size_offset,
            &begin,
            &size)) {
        submit_dex_from_begin(pid, begin, size);
    }
    return 0;
}

// VerifyClass
SEC("uprobe/libart_verifyClass")
int uprobe_libart_verifyClass(struct pt_regs *ctx)
{
    u32 pid = current_tgid();
    struct config_t *conf = get_config();
    if (!trace_allowed(conf, pid, bpf_get_current_uid_gid())){
        return 0;
    }

    struct dex_event_data_t evt = {};
    __builtin_memset(&evt, 0, sizeof(evt)); 
    unsigned char *dex_file_ptr = (unsigned char *)PT_REGS_PARM3(ctx);
    dex_file_ptr = (unsigned char *)untag(dex_file_ptr);
    struct art_layout_t *layout = get_art_layout();
    
    u64 begin = 0;
    u32 size = 0;
    if (read_valid_dex_begin(
            dex_file_ptr,
            layout->dex_file_begin_offset,
            layout->dex_header_file_size_offset,
            &begin,
            &size)) {
        submit_dex_from_begin(pid, begin, size);
    }
    return 0;
}

#define JNI_NATIVE_METHOD_SIZE 24
#define JNI_MAX_METHODS 512

// uprobe on art::JNI<>::RegisterNatives(JNIEnv*, jclass, const JNINativeMethod*,
// jint). Walks the methods array and emits {fn_ptr, name, sig} for each, so user
// space can recover names for dynamically-registered JNI functions (which carry
// no export symbol in the .so). The class pointer (PARM2) is deliberately not
// dereferenced: resolving it needs version-specific ART mirror layout, whereas
// the JNINativeMethod fields are plain C strings/pointers.
SEC("uprobe/libart_registerNatives")
int uprobe_libart_registerNatives(struct pt_regs *ctx)
{
    // Use the TGID (process id), not the low-32 TID: user space resolves fn_ptr
    // against /proc/<pid>/maps later, at Stop. A registering worker thread may
    // have exited by then, but the thread-group leader lives for the whole
    // process and shares the same address space.
    u32 pid = current_tgid();
    struct config_t *conf = get_config();
    if (!trace_allowed(conf, pid, bpf_get_current_uid_gid())) {
        return 0;
    }

    unsigned char *methods = (unsigned char *)PT_REGS_PARM3(ctx);
    int count = (int)PT_REGS_PARM4(ctx);
    if (methods == 0 || count <= 0) {
        return 0;
    }
    if (count > JNI_MAX_METHODS) {
        count = JNI_MAX_METHODS;
    }

    for (int i = 0; i < count && i < JNI_MAX_METHODS; i++) {
        unsigned char *entry = methods + (long)i * JNI_NATIVE_METHOD_SIZE;
        u64 name_ptr = 0, sig_ptr = 0, fn_ptr = 0;
        bpf_probe_read_user(&name_ptr, sizeof(u64), entry + 0);
        bpf_probe_read_user(&sig_ptr, sizeof(u64), entry + 8);
        bpf_probe_read_user(&fn_ptr, sizeof(u64), entry + 16);
        if (fn_ptr == 0) {
            continue;
        }
        struct jni_method_event_t *e = (struct jni_method_event_t *)bpf_ringbuf_reserve(
            &jni_events, sizeof(struct jni_method_event_t), 0);
        if (!e) {
            continue;
        }
        // bpf_ringbuf_reserve does not zero the record; clear it so bytes after
        // each string's NUL aren't stale ring-buffer contents leaked to user
        // space (and a failed read_user_str leaves a clean empty string).
        __builtin_memset(e, 0, sizeof(*e));
        e->pid = pid;
        e->fn_ptr = fn_ptr;
        if (name_ptr) {
            bpf_probe_read_user_str(e->name, sizeof(e->name), (void *)name_ptr);
        }
        if (sig_ptr) {
            bpf_probe_read_user_str(e->sig, sizeof(e->sig), (void *)sig_ptr);
        }
        bpf_ringbuf_submit(e, 0);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
