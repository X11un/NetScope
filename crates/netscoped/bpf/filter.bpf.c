// SPDX-License-Identifier: MIT OR GPL-2.0-only
/* Drops the packets that come from one address. Anything it does not
 * understand passes: a filter must never cut more than what was asked. */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define MAX_VLAN_TAGS 2

/* The layout is repeated in src/kernel.rs. */
struct address {
	__u32 version;   /* 4 or 6 */
	__u8 bytes[16];  /* network order; IPv4 uses the first four */
};

/* End of the trial of a blocked address on CLOCK_MONOTONIC, 0 once confirmed.
 * The kernel checks it too, so a frozen service cannot keep a filter alive. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__uint(map_flags, BPF_F_RDONLY_PROG);
	__type(key, struct address);
	__type(value, __u64);
} blocked SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, struct address);
	__type(value, __u64);
} dropped SEC(".maps");

struct vlan_tag {
	__be16 tci;
	__be16 protocol;
};

/* The verifier wants each read checked against the end of the packet. */
static __always_inline int read_source(struct xdp_md *ctx, struct address *source)
{
	void *end = (void *)(long)ctx->data_end;
	struct ethhdr *ethernet = (void *)(long)ctx->data;
	void *next = ethernet + 1;
	__be16 protocol;

	if (next > end)
		return -1;
	protocol = ethernet->h_proto;
	for (int i = 0; i < MAX_VLAN_TAGS; i++) {
		struct vlan_tag *tag = next;

		if (protocol != bpf_htons(ETH_P_8021Q) && protocol != bpf_htons(ETH_P_8021AD))
			break;
		if ((void *)(tag + 1) > end)
			return -1;
		protocol = tag->protocol;
		next = tag + 1;
	}
	if (protocol == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = next;

		if ((void *)(ip + 1) > end)
			return -1;
		source->version = 4;
		__builtin_memcpy(source->bytes, &ip->saddr, sizeof(ip->saddr));
		return 0;
	}
	if (protocol == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip = next;

		if ((void *)(ip + 1) > end)
			return -1;
		source->version = 6;
		__builtin_memcpy(source->bytes, &ip->saddr, sizeof(ip->saddr));
		return 0;
	}
	return -1;
}

SEC("xdp")
int netscope_ingress(struct xdp_md *ctx)
{
	struct address source = {};
	__u64 *trial_end, *count;

	if (read_source(ctx, &source))
		return XDP_PASS;
	trial_end = bpf_map_lookup_elem(&blocked, &source);
	if (!trial_end || (*trial_end && bpf_ktime_get_ns() >= *trial_end))
		return XDP_PASS;
	count = bpf_map_lookup_elem(&dropped, &source);
	if (count)
		__sync_fetch_and_add(count, 1);
	return XDP_DROP;
}

/* No helper used here requires the GPL, but the kernel asks for a licence. */
char LICENSE[] SEC("license") = "Dual MIT/GPL";
