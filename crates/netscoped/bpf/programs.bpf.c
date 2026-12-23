// SPDX-License-Identifier: MIT OR GPL-2.0-only
/* Counts what each program sends and receives, and with which address. It only
 * looks: nothing is changed or blocked, and no content is read.
 *
 * It runs when a program calls the network functions of the kernel, so that
 * the current process is the one that communicates. Packets would not tell. */
#include "process.bpf.h"

#include <linux/if_ether.h>

#define MSG_PEEK 0x2
#define MSG_ERRQUEUE 0x2000
#define MAX_FLOWS 8192

/* TCP, UDP and PING are the numbers of the protocols; the others are ours. */
enum kind { PING = 1, TCP = 6, UDP = 17, OTHER = 252, MPTCP = 253, FRAME = 254, RAW = 255 };

#define SOCK_RAW 3
#define IPPROTO_ICMPV6 58
#define IPPROTO_UDPLITE 136
#define IPPROTO_MPTCP 262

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
	if (protocol == TCP || protocol == UDP || protocol == MPTCP) {
		flow.served = !peer->port || (local && local < peer->port);
		flow.port = flow.served ? local : peer->port;
	}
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

/* ---- Path of each program, to be able to block it ---------------------- */

struct process {
	__u32 pid;
	char name[16];     /* as in struct flow */
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct process);
	__type(value, struct program_path);
} paths SEC(".maps");

static __always_inline void remember_path(struct socket *sock)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	struct process process = {};
	struct program_path path = {};

	if (!is_network(BPF_CORE_READ(sock, sk)))
		return;
	process.pid = bpf_get_current_pid_tgid() >> 32;
	BPF_CORE_READ_INTO(&process.name, task, group_leader, comm);
	if (!bpf_map_lookup_elem(&paths, &process) && read_path(&path))
		bpf_map_update_elem(&paths, &process, &path, BPF_ANY);
}

/* The kernel gives a path only to the programs of its security hooks. These
 * always allow, and keep the refusal of another one. */
SEC("lsm/socket_sendmsg")
int BPF_PROG(path_of_sender, struct socket *sock, struct msghdr *msg, int size, int ret)
{
	remember_path(sock);
	return ret;
}

SEC("lsm/socket_recvmsg")
int BPF_PROG(path_of_receiver, struct socket *sock, struct msghdr *msg, int size, int flags, int ret)
{
	remember_path(sock);
	return ret;
}

/* What the traced function returned: bytes, or a negative error. */
static __always_inline long bytes_done(void *ctx)
{
	__u64 value = 0;

	if (bpf_get_func_ret(ctx, &value))
		return 0;
	return (int)value;
}

/* A layer above TCP, such as kTLS, has its own functions to send and receive. */
static __always_inline bool has_layer(struct sock *sk)
{
	return BPF_CORE_READ((struct inet_connection_sock *)sk, icsk_ulp_ops);
}

SEC("fexit/tcp_sendmsg")
int BPF_PROG(tcp_sent, struct sock *sk)
{
	long bytes = bytes_done(ctx);
	struct peer peer = {};

	if (bytes > 0 && !has_layer(sk)) {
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
	if (bytes > 0 && !(flags & (MSG_PEEK | MSG_ERRQUEUE)) && !has_layer(sk)) {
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

/* ---- Everything else --------------------------------------------------- */

/* Every Internet socket goes through inet_sendmsg() and inet_recvmsg(). Counts
 * those that the functions above do not see: without this, a program could hide
 * its traffic in pings or in a protocol of its own. */
static __always_inline void count_other(struct socket *sock, struct msghdr *msg, long received,
					long sent)
{
	struct sock *sk = BPF_CORE_READ(sock, sk);
	__u16 protocol = BPF_CORE_READ(sk, sk_protocol);
	struct peer peer = {};
	enum kind kind;

	if (received <= 0 && sent <= 0)
		return;
	if (BPF_CORE_READ(sk, sk_type) == SOCK_RAW)
		kind = RAW;
	else if (protocol == TCP && has_layer(sk))
		kind = TCP;
	else if (protocol == TCP || protocol == UDP || protocol == IPPROTO_UDPLITE)
		return;
	else if (protocol == IPPROTO_MPTCP)
		kind = MPTCP;
	else if (protocol == PING || protocol == IPPROTO_ICMPV6)
		kind = PING;
	else
		kind = OTHER;
	peer_of_message(sk, msg, &peer);
	if (kind != TCP && kind != MPTCP)
		peer.port = 0;
	count(sk, &peer, kind, received, sent);
}

SEC("fexit/inet_sendmsg")
int BPF_PROG(other_sent_v4, struct socket *sock, struct msghdr *msg)
{
	count_other(sock, msg, 0, bytes_done(ctx));
	return 0;
}

SEC("fexit/inet6_sendmsg")
int BPF_PROG(other_sent_v6, struct socket *sock, struct msghdr *msg)
{
	count_other(sock, msg, 0, bytes_done(ctx));
	return 0;
}

SEC("fexit/inet_recvmsg")
int BPF_PROG(other_received_v4, struct socket *sock, struct msghdr *msg, __u64 size, int flags)
{
	if (!(flags & (MSG_PEEK | MSG_ERRQUEUE)))
		count_other(sock, msg, bytes_done(ctx), 0);
	return 0;
}

SEC("fexit/inet6_recvmsg")
int BPF_PROG(other_received_v6, struct socket *sock, struct msghdr *msg, __u64 size, int flags)
{
	if (!(flags & (MSG_PEEK | MSG_ERRQUEUE)))
		count_other(sock, msg, bytes_done(ctx), 0);
	return 0;
}

/* Whole frames, handed to the card. What such a socket receives is a copy of
 * the traffic of others: not counted. */
SEC("fexit/packet_sendmsg")
int BPF_PROG(frame_sent, struct socket *sock)
{
	long bytes = bytes_done(ctx);
	struct peer peer = {};

	if (bytes > 0)
		count(BPF_CORE_READ(sock, sk), &peer, FRAME, 0, bytes);
	return 0;
}

/* Reading kernel memory requires a licence compatible with the GPL. */
char LICENSE[] SEC("license") = "Dual MIT/GPL";
