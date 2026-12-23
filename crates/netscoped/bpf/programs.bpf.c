// SPDX-License-Identifier: MIT OR GPL-2.0-only
/* Counts what each program sends and receives, and with which address. It only
 * looks: nothing is changed or blocked, and no content is read.
 *
 * It runs when a program calls the network functions of the kernel, so that
 * the current process is the one that communicates. Packets would not tell. */
#include <stdbool.h>

#include <linux/bpf.h>
#include <linux/if_ether.h>

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define AF_INET 2
#define AF_INET6 10
#define MSG_PEEK 0x2
#define MSG_ERRQUEUE 0x2000
#define MAX_FLOWS 8192

/* Only the fields used here: CO-RE finds their place in the running kernel. */
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct in6_bytes { __u8 bytes[16]; };
struct sock_common {
	__be32 skc_daddr;
	__be16 skc_dport;
	__u16 skc_num;
	unsigned short skc_family;
	struct in6_bytes skc_v6_daddr;
};
struct sock { struct sock_common __sk_common; };
struct socket { struct sock *sk; };
struct msghdr { void *msg_name; int msg_namelen; };
struct sk_buff {
	unsigned char *head;
	__be16 protocol;
	__u16 network_header;
	__u16 transport_header;
};
struct qstr { const unsigned char *name; };
struct dentry { struct qstr d_name; };
struct path { struct dentry *dentry; };
struct file { struct path f_path; };
struct mm_struct { struct file *exe_file; };
struct task_struct {
	struct task_struct *group_leader;
	struct mm_struct *mm;
	char comm[16];
};
#pragma clang attribute pop

enum { TCP = 6, UDP = 17 };

/* The layouts are repeated in src/observer.rs. */
struct flow {
	__u32 pid;
	__u8 address[16];  /* IPv4 as ::ffff:a.b.c.d */
	__u16 port;
	__u8 protocol;
	__u8 served;       /* the port is on this machine, not on the other one */
	char name[16];     /* a process that runs another program changes it */
};

struct usage {
	__u64 received;
	__u64 sent;
	__u64 last;        /* CLOCK_MONOTONIC */
	__u32 user;
	char executable[36];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_FLOWS);
	__type(key, struct flow);
	__type(value, struct usage);
} flows SEC(".maps");

/* Bytes not counted because the table was full. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} missed SEC(".maps");

struct peer {
	__u8 address[16] __attribute__((aligned(4)));  /* also read as words */
	__u16 port;
};

static __always_inline void set_v4(struct peer *peer, __be32 address)
{
	__builtin_memset(peer->address, 0, 10);
	peer->address[10] = peer->address[11] = 0xff;
	__builtin_memcpy(&peer->address[12], &address, 4);
}

static __always_inline bool is_v4(const struct peer *peer)
{
	const __u32 *words = (const void *)peer->address;

	return words[0] == 0 && words[1] == 0 && words[2] == bpf_htonl(0xffff);
}

static __always_inline bool is_loopback(const struct peer *peer)
{
	const __u32 *words = (const void *)peer->address;

	if (is_v4(peer))
		return peer->address[12] == 127;
	return !words[0] && !words[1] && !words[2] && words[3] == bpf_htonl(1);
}

static __always_inline void peer_of_socket(struct sock *sk, struct peer *peer)
{
	if (BPF_CORE_READ(sk, __sk_common.skc_family) == AF_INET)
		set_v4(peer, BPF_CORE_READ(sk, __sk_common.skc_daddr));
	else
		BPF_CORE_READ_INTO(&peer->address, sk, __sk_common.skc_v6_daddr);
	peer->port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
}

/* The address given to sendto(), if any, else the one of the socket. */
static __always_inline void peer_of_message(struct sock *sk, struct msghdr *msg, struct peer *peer)
{
	struct {
		__u16 family;
		__be16 port;
		__be32 v4;         /* flow label in IPv6 */
		__u8 v6[16];
	} name = {};
	void *from = BPF_CORE_READ(msg, msg_name);
	int length = BPF_CORE_READ(msg, msg_namelen);

	if (from && length >= 8)
		bpf_probe_read_kernel(&name, 8, from);
	if (name.family == AF_INET) {
		set_v4(peer, name.v4);
	} else if (name.family == AF_INET6 && length >= 24) {
		bpf_probe_read_kernel(&name, sizeof(name), from);
		__builtin_memcpy(peer->address, name.v6, 16);
	} else {
		peer_of_socket(sk, peer);
		return;
	}
	peer->port = bpf_ntohs(name.port);
}

static __always_inline void count(struct sock *sk, const struct peer *peer, __u8 protocol,
				  __u64 received, __u64 sent)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	__u16 local = BPF_CORE_READ(sk, __sk_common.skc_num);
	struct flow flow = {};
	struct usage *usage;
	__u32 zero = 0;
	__u64 *lost;

	if (is_loopback(peer))
		return;
	flow.pid = bpf_get_current_pid_tgid() >> 32;
	flow.protocol = protocol;
	__builtin_memcpy(flow.address, peer->address, 16);
	/* Of the two ports, the lower one is nearly always the service; the
	 * other one is picked at random for each connection. */
	flow.served = !peer->port || (local && local < peer->port);
	flow.port = flow.served ? local : peer->port;
	/* The name of the program, not of one of its threads. */
	BPF_CORE_READ_INTO(&flow.name, task, group_leader, comm);

	usage = bpf_map_lookup_elem(&flows, &flow);
	if (!usage) {
		struct usage fresh = { .user = (__u32)bpf_get_current_uid_gid() };

		/* Kernel threads have none: it stays empty. */
		bpf_probe_read_kernel_str(fresh.executable, sizeof(fresh.executable),
			BPF_CORE_READ(task, mm, exe_file, f_path.dentry, d_name.name));
		bpf_map_update_elem(&flows, &flow, &fresh, BPF_NOEXIST);
		usage = bpf_map_lookup_elem(&flows, &flow);
	}
	if (!usage) {
		lost = bpf_map_lookup_elem(&missed, &zero);
		if (lost)
			__sync_fetch_and_add(lost, received + sent);
		return;
	}
	__sync_fetch_and_add(&usage->received, received);
	__sync_fetch_and_add(&usage->sent, sent);
	usage->last = bpf_ktime_get_ns();
}

/* What the traced function returned: bytes, or a negative error. */
static __always_inline long bytes_done(void *ctx)
{
	__u64 value = 0;

	if (bpf_get_func_ret(ctx, &value))
		return 0;
	return (int)value;
}

SEC("fexit/tcp_sendmsg")
int BPF_PROG(tcp_sent, struct sock *sk)
{
	long bytes = bytes_done(ctx);
	struct peer peer = {};

	if (bytes > 0) {
		peer_of_socket(sk, &peer);
		count(sk, &peer, TCP, 0, bytes);
	}
	return 0;
}

SEC("fexit/tcp_recvmsg")
int BPF_PROG(tcp_received, struct sock *sk, struct msghdr *msg, __u64 size, int flags)
{
	long bytes = bytes_done(ctx);
	struct peer peer = {};

	/* Bytes only looked at will be received again. */
	if (bytes > 0 && !(flags & (MSG_PEEK | MSG_ERRQUEUE))) {
		peer_of_socket(sk, &peer);
		count(sk, &peer, TCP, bytes, 0);
	}
	return 0;
}

SEC("fexit/tcp_splice_read")
int BPF_PROG(tcp_spliced, struct socket *sock)
{
	long bytes = bytes_done(ctx);
	struct sock *sk = BPF_CORE_READ(sock, sk);
	struct peer peer = {};

	if (bytes > 0) {
		peer_of_socket(sk, &peer);
		count(sk, &peer, TCP, bytes, 0);
	}
	return 0;
}

SEC("fexit/udp_sendmsg")
int BPF_PROG(udp_sent, struct sock *sk, struct msghdr *msg)
{
	long bytes = bytes_done(ctx);
	struct peer peer = {};

	if (bytes > 0) {
		peer_of_message(sk, msg, &peer);
		count(sk, &peer, UDP, 0, bytes);
	}
	return 0;
}

SEC("fexit/udpv6_sendmsg")
int BPF_PROG(udpv6_sent, struct sock *sk, struct msghdr *msg)
{
	long bytes = bytes_done(ctx);
	struct peer peer = {};

	if (bytes > 0) {
		peer_of_message(sk, msg, &peer);
		/* For IPv4 it called udp_sendmsg(), which counted. */
		if (!is_v4(&peer))
			count(sk, &peer, UDP, 0, bytes);
	}
	return 0;
}

/* Called for each datagram received. A socket used with many machines does not
 * know who sent this one, so the packet is asked. */
SEC("fentry/skb_consume_udp")
int BPF_PROG(udp_received, struct sock *sk, struct sk_buff *skb, int length)
{
	unsigned char *head = BPF_CORE_READ(skb, head);
	unsigned char *ip = head + BPF_CORE_READ(skb, network_header);
	unsigned char *udp = head + BPF_CORE_READ(skb, transport_header);
	struct peer peer = {};
	__be32 v4 = 0;
	__be16 port = 0;

	if (length <= 0) /* only looked at */
		return 0;
	if (BPF_CORE_READ(skb, protocol) == bpf_htons(ETH_P_IPV6)) {
		bpf_probe_read_kernel(peer.address, 16, ip + 8);
	} else {
		bpf_probe_read_kernel(&v4, 4, ip + 12);
		set_v4(&peer, v4);
	}
	bpf_probe_read_kernel(&port, 2, udp);
	peer.port = bpf_ntohs(port);
	count(sk, &peer, UDP, length, 0);
	return 0;
}

/* Reading kernel memory requires a licence compatible with the GPL. */
char LICENSE[] SEC("license") = "Dual MIT/GPL";
