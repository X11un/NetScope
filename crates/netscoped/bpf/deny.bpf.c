// SPDX-License-Identifier: MIT OR GPL-2.0-only
/* Refuses the network to some programs, known by the path of their file.
 *
 * The security hooks see each connection, each send and each receive, in the
 * process that asks: connections opened before the filter stop too. */
#include "process.bpf.h"

#define EPERM 1
#define MAX_RULES 32

/* When each filter ends, on CLOCK_MONOTONIC; 0 once confirmed. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_RULES);
	__uint(map_flags, BPF_F_RDONLY_PROG);
	__type(key, struct program_path);
	__type(value, __u64);
} ends SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_RULES);
	__type(key, struct program_path);
	__type(value, __u64);
} denied SEC(".maps");

static __always_inline int decide(const struct peer *peer)
{
	struct program_path path = {};
	__u64 *end, *count;

	/* Between programs of this machine: not the network. */
	if (is_loopback(peer) || !read_path(&path))
		return 0;
	end = bpf_map_lookup_elem(&ends, &path);
	if (!end || (*end && bpf_ktime_get_ns() >= *end))
		return 0;
	count = bpf_map_lookup_elem(&denied, &path);
	if (count)
		__sync_fetch_and_add(count, 1);
	return -EPERM;
}

SEC("lsm/socket_connect")
int BPF_PROG(deny_connect, struct socket *sock, void *address, int length, int ret)
{
	struct sock *sk = BPF_CORE_READ(sock, sk);
	struct peer peer = {};

	if (ret || !is_internet(sk) || !peer_of_name(address, length, &peer))
		return ret;
	return decide(&peer);
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(deny_send, struct socket *sock, struct msghdr *msg, int size, int ret)
{
	struct sock *sk = BPF_CORE_READ(sock, sk);
	struct peer peer = {};

	if (ret || !is_network(sk))
		return ret;
	/* A frame has no Internet address here: never loopback. */
	if (is_internet(sk))
		peer_of_message(sk, msg, &peer);
	return decide(&peer);
}

SEC("lsm/socket_recvmsg")
int BPF_PROG(deny_receive, struct socket *sock, struct msghdr *msg, int size, int flags, int ret)
{
	struct sock *sk = BPF_CORE_READ(sock, sk);
	struct peer peer = {};

	if (ret || !is_network(sk))
		return ret;
	if (is_internet(sk))
		peer_of_socket(sk, &peer);
	return decide(&peer);
}

/* Reading kernel memory requires a licence compatible with the GPL. */
char LICENSE[] SEC("license") = "Dual MIT/GPL";
