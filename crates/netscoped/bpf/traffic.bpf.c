// SPDX-License-Identifier: MIT OR GPL-2.0-only
/* Drops the packets of one card that match a filter: with XDP when they
 * arrive, with tcx when they leave. Anything it does not understand passes: a
 * filter must never cut more than what was asked.
 *
 * There are at most 32 filters, one bit each. The tables give the filters that
 * accept an address, and those that accept a protocol and port; a filter that
 * is in both sets matches. The cost does not depend on the number of filters. */
#include <stdbool.h>

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define MAX_RULES 32
#define MAX_VLAN_TAGS 2
#define MAX_IPV6_EXTENSIONS 6
#define PING IPPROTO_ICMP /* echo requests and replies, in IPv6 too */

/* The layouts are repeated in src/traffic.rs. */
struct network {
	__u32 prefix;     /* in bits, version included */
	__u8 version;     /* 4 or 6: 0.0.0.0/0 is not ::/0 */
	__u8 address[16]; /* network order; IPv4 uses the first four */
	__u8 unused[3];
};

struct service {
	__u16 port;       /* 0 for the filters that accept any */
	__u8 protocol;
	__u8 unused;
};

struct settings {
	__u32 any_network; /* filters without address */
	__u32 any_service; /* filters without protocol nor port */
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, MAX_RULES);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG);
	__type(key, struct network);
	__type(value, __u32);
} networks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 2 * MAX_RULES);
	__uint(map_flags, BPF_F_RDONLY_PROG);
	__type(key, struct service);
	__type(value, __u32);
} services SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(map_flags, BPF_F_RDONLY_PROG);
	__type(key, __u32);
	__type(value, struct settings);
} settings SEC(".maps");

/* When each filter ends, on CLOCK_MONOTONIC; 0 once confirmed. The kernel
 * checks it too, so a frozen service cannot keep a filter alive. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_RULES);
	__uint(map_flags, BPF_F_RDONLY_PROG);
	__type(key, __u32);
	__type(value, __u64);
} ends SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_RULES);
	__type(key, __u32);
	__type(value, __u64);
} dropped SEC(".maps");

struct packet {
	struct network peer;
	struct service service;
};

static __always_inline long load(void *ctx, bool arriving, __u32 offset, void *to, __u32 length)
{
	return arriving ? bpf_xdp_load_bytes(ctx, offset, to, length)
			: bpf_skb_load_bytes(ctx, offset, to, length);
}

/* Protocol and destination port. Without them, a filter on an address still
 * works; a later fragment has no port. */
static __always_inline void read_service(void *ctx, bool arriving, __u32 offset, __u8 protocol,
					 bool first_fragment, struct service *service)
{
	__be16 ports[2];
	__u8 type;

	if (protocol == IPPROTO_TCP || protocol == IPPROTO_UDP) {
		service->protocol = protocol;
		if (first_fragment && !load(ctx, arriving, offset, ports, sizeof(ports)))
			service->port = bpf_ntohs(ports[1]);
	} else if (protocol == IPPROTO_ICMP || protocol == IPPROTO_ICMPV6) {
		/* Only echo: IPv6 stops working without the other messages. */
		if (!first_fragment || load(ctx, arriving, offset, &type, 1))
			return;
		if (protocol == IPPROTO_ICMP ? type == 8 || type == 0 : type == 128 || type == 129)
			service->protocol = PING;
	}
}

static __always_inline int read_packet(void *ctx, bool arriving, struct packet *packet)
{
	__u32 offset = ETH_HLEN;
	bool first_fragment = true;
	__be16 kind;
	__u8 next;

	if (load(ctx, arriving, ETH_HLEN - 2, &kind, 2))
		return -1;
	for (int i = 0; i < MAX_VLAN_TAGS; i++) {
		if (kind != bpf_htons(ETH_P_8021Q) && kind != bpf_htons(ETH_P_8021AD))
			break;
		if (load(ctx, arriving, offset + 2, &kind, 2))
			return -1;
		offset += 4;
	}
	if (kind == bpf_htons(ETH_P_IP)) {
		struct iphdr ip;

		if (load(ctx, arriving, offset, &ip, sizeof(ip)) || ip.version != 4 || ip.ihl < 5)
			return -1;
		packet->peer.prefix = 8 + 32;
		packet->peer.version = 4;
		__builtin_memcpy(packet->peer.address, arriving ? &ip.saddr : &ip.daddr, 4);
		first_fragment = !(ip.frag_off & bpf_htons(0x1fff));
		read_service(ctx, arriving, offset + ip.ihl * 4, ip.protocol, first_fragment,
			     &packet->service);
		return 0;
	}
	if (kind == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr ip;

		if (load(ctx, arriving, offset, &ip, sizeof(ip)) || ip.version != 6)
			return -1;
		packet->peer.prefix = 8 + 128;
		packet->peer.version = 6;
		__builtin_memcpy(packet->peer.address, arriving ? &ip.saddr : &ip.daddr, 16);
		offset += sizeof(ip);
		next = ip.nexthdr;
		for (int i = 0; i < MAX_IPV6_EXTENSIONS; i++) {
			__u8 header[4]; /* next, length; offset of a fragment */

			if (next != IPPROTO_HOPOPTS && next != IPPROTO_ROUTING &&
			    next != IPPROTO_DSTOPTS && next != IPPROTO_FRAGMENT &&
			    next != IPPROTO_AH)
				break;
			if (load(ctx, arriving, offset, header, sizeof(header)))
				return 0;
			if (next == IPPROTO_FRAGMENT) {
				first_fragment = !header[2] && !(header[3] & 0xf8);
				offset += 8;
			} else if (next == IPPROTO_AH) {
				offset += (header[1] + 2) * 4;
			} else {
				offset += (header[1] + 1) * 8;
			}
			next = header[0];
			if (!first_fragment)
				break;
		}
		read_service(ctx, arriving, offset, next, first_fragment, &packet->service);
		return 0;
	}
	return -1;
}

static __always_inline __u32 filters_of(void *table, const void *key)
{
	__u32 *found = bpf_map_lookup_elem(table, key);

	return found ? *found : 0;
}

static __always_inline bool must_drop(void *ctx, bool arriving)
{
	struct packet packet = {};
	struct settings *any;
	__u32 zero = 0, by_network, by_service;
	__u64 now = bpf_ktime_get_ns();

	if (read_packet(ctx, arriving, &packet))
		return false;
	any = bpf_map_lookup_elem(&settings, &zero);
	if (!any)
		return false;
	by_network = any->any_network | filters_of(&networks, &packet.peer);
	by_service = any->any_service;
	if (packet.service.protocol) {
		by_service |= filters_of(&services, &packet.service);
		packet.service.port = 0;
		by_service |= filters_of(&services, &packet.service);
	}
	by_service &= by_network;
	if (!by_service)
		return false;
	for (__u32 i = 0; i < MAX_RULES; i++) {
		__u32 slot = i;
		__u64 *end, *count;

		if (!(by_service & (1U << i)))
			continue;
		end = bpf_map_lookup_elem(&ends, &slot);
		if (!end || (*end && now >= *end))
			continue;
		count = bpf_map_lookup_elem(&dropped, &slot);
		if (count)
			__sync_fetch_and_add(count, 1);
		return true;
	}
	return false;
}

SEC("xdp")
int arriving(struct xdp_md *ctx)
{
	return must_drop(ctx, true) ? XDP_DROP : XDP_PASS;
}

/* TCX_NEXT: the programs of others still decide. */
SEC("tcx/egress")
int leaving(struct __sk_buff *ctx)
{
	return must_drop(ctx, false) ? TCX_DROP : TCX_NEXT;
}

/* No helper used here requires the GPL, but the kernel asks for a licence. */
char LICENSE[] SEC("license") = "Dual MIT/GPL";
