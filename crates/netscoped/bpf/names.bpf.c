// SPDX-License-Identifier: MIT OR GPL-2.0-only
/* Copies the two kinds of packets that tell the name of an address: the answers
 * of DNS, and the start of an encrypted connection. It only looks: every packet
 * goes on its way. Attached to the root cgroup, it sees the packets of every
 * program on every card, and the answers given by a cache of this machine. */
#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define PASS 1
#define DNS bpf_htons(53)
#define HTTPS bpf_htons(443)
/* As in names.rs. */
#define MAX_PACKET 2040

struct packet {
	__u32 captured;
	__u32 unused;
	__u8 bytes[MAX_PACKET]; /* from the IP header */
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1024 * 1024);
} packets SEC(".maps");

/* The protocol, and where its header starts. Zero for what is not wanted. */
static __always_inline __u8 transport(struct __sk_buff *ctx, __u32 *at)
{
	struct ipv6hdr v6;
	struct iphdr v4;

	/* An IPv4 header is the shorter one. */
	if (bpf_skb_load_bytes(ctx, 0, &v4, sizeof(v4)))
		return 0;
	if (v4.version == 4) {
		/* The rest of a packet in pieces has no ports. */
		if (v4.frag_off & bpf_htons(0x1fff))
			return 0;
		*at = v4.ihl * 4;
		return v4.protocol;
	}
	if (v4.version != 6 || bpf_skb_load_bytes(ctx, 0, &v6, sizeof(v6)))
		return 0;
	*at = sizeof(v6);
	return v6.nexthdr;
}

static __always_inline void keep(struct __sk_buff *ctx)
{
	__u32 captured = ctx->len;
	struct packet *packet;

	if (captured > MAX_PACKET)
		captured = MAX_PACKET;
	if (captured < 1)
		return;
	/* Without any place left, the address simply stays without a name. */
	packet = bpf_ringbuf_reserve(&packets, sizeof(*packet), 0);
	if (!packet)
		return;
	packet->captured = captured;
	if (bpf_skb_load_bytes(ctx, 0, packet->bytes, captured))
		bpf_ringbuf_discard(packet, BPF_RB_NO_WAKEUP);
	else
		bpf_ringbuf_submit(packet, BPF_RB_NO_WAKEUP);
}

SEC("cgroup_skb/ingress")
int names_arriving(struct __sk_buff *ctx)
{
	struct udphdr udp;
	__u32 at;

	if (transport(ctx, &at) == IPPROTO_UDP &&
	    !bpf_skb_load_bytes(ctx, at, &udp, sizeof(udp)) && udp.source == DNS)
		keep(ctx);
	return PASS;
}

SEC("cgroup_skb/egress")
int names_leaving(struct __sk_buff *ctx)
{
	struct tcphdr tcp;
	__u8 start[6];
	__u32 at;

	if (transport(ctx, &at) == IPPROTO_TCP &&
	    !bpf_skb_load_bytes(ctx, at, &tcp, sizeof(tcp)) && tcp.dest == HTTPS &&
	    !bpf_skb_load_bytes(ctx, at + tcp.doff * 4, start, sizeof(start)) &&
	    /* A handshake, and its first message. */
	    start[0] == 0x16 && start[5] == 1)
		keep(ctx);
	return PASS;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
