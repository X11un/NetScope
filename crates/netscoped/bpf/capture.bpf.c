// SPDX-License-Identifier: MIT OR GPL-2.0-only
/* Copies the start of each frame of one card, in both directions. It only
 * looks: every frame goes on its way. What a filter blocks does not come here:
 * XDP drops it before, and the filter on what leaves runs first. */
#include <linux/bpf.h>
#include <linux/pkt_cls.h>

#include <bpf/bpf_helpers.h>

/* As MAX_CAPTURED in the crate netscope-proto. */
#define MAX_CAPTURED 1536

/* The layout is the one of `Frame`, in the crate netscope-proto. */
struct frame {
	__u64 time;       /* CLOCK_MONOTONIC here, the service corrects it */
	__u32 length;     /* of the whole frame */
	__u16 captured;
	__u8 outgoing;
	__u8 unused;
	__u8 bytes[MAX_CAPTURED];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 8 * 1024 * 1024);
} frames SEC(".maps");

/* Too large for the stack. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct frame);
} scratch SEC(".maps");

/* Frames that found no place. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} missed SEC(".maps");

static __always_inline int copy(struct __sk_buff *ctx, __u8 outgoing)
{
	__u32 zero = 0, captured = ctx->len;
	struct frame *frame = bpf_map_lookup_elem(&scratch, &zero);
	__u64 *lost = bpf_map_lookup_elem(&missed, &zero);

	if (!frame || !lost)
		return TCX_NEXT;
	if (captured > MAX_CAPTURED)
		captured = MAX_CAPTURED;
	if (captured < 1)
		return TCX_NEXT;
	frame->time = bpf_ktime_get_ns();
	frame->length = ctx->len;
	frame->captured = captured;
	frame->outgoing = outgoing;
	frame->unused = 0;
	if (bpf_skb_load_bytes(ctx, 0, frame->bytes, captured) ||
	    bpf_ringbuf_output(&frames, frame, __builtin_offsetof(struct frame, bytes) + captured,
			       BPF_RB_NO_WAKEUP))
		__sync_fetch_and_add(lost, 1);
	return TCX_NEXT;
}

SEC("tcx/ingress")
int seen_arriving(struct __sk_buff *ctx)
{
	return copy(ctx, 0);
}

SEC("tcx/egress")
int seen_leaving(struct __sk_buff *ctx)
{
	return copy(ctx, 1);
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
