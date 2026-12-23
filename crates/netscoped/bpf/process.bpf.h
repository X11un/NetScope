/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* Shared by the programs that run in the process that communicates: who it is,
 * and with whom it talks. */
#pragma once

#include <stdbool.h>

#include <linux/bpf.h>

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define AF_INET 2
#define AF_INET6 10
#define AF_PACKET 17
#define PATH_SIZE 256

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
struct sock {
	struct sock_common __sk_common;
	__u16 sk_type;
	__u16 sk_protocol;
};
struct inet_connection_sock { const void *icsk_ulp_ops; };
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

/* Reads a socket address. Returns false if it is not an Internet one. */
static __always_inline bool peer_of_name(void *from, int length, struct peer *peer)
{
	struct {
		__u16 family;
		__be16 port;
		__be32 v4;         /* flow label in IPv6 */
		__u8 v6[16];
	} name = {};

	if (from && length >= 8)
		bpf_probe_read_kernel(&name, 8, from);
	if (name.family == AF_INET) {
		set_v4(peer, name.v4);
	} else if (name.family == AF_INET6 && length >= 24) {
		bpf_probe_read_kernel(&name, sizeof(name), from);
		__builtin_memcpy(peer->address, name.v6, 16);
	} else {
		return false;
	}
	peer->port = bpf_ntohs(name.port);
	return true;
}

/* The address given to sendto(), if any, else the one of the socket. */
static __always_inline void peer_of_message(struct sock *sk, struct msghdr *msg, struct peer *peer)
{
	if (!peer_of_name(BPF_CORE_READ(msg, msg_name), BPF_CORE_READ(msg, msg_namelen), peer))
		peer_of_socket(sk, peer);
}

static __always_inline bool is_internet(struct sock *sk)
{
	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);

	return family == AF_INET || family == AF_INET6;
}

/* Also the sockets that send whole frames to a card, under the Internet ones. */
static __always_inline bool is_network(struct sock *sk)
{
	return is_internet(sk) || BPF_CORE_READ(sk, __sk_common.skc_family) == AF_PACKET;
}

/* ---- Path of the program ---------------------------------------------- */

extern struct file *bpf_get_task_exe_file(struct task_struct *task) __ksym;
extern int bpf_path_d_path(const struct path *path, char *buf, unsigned long buf__sz) __ksym;
extern void bpf_put_file(struct file *file) __ksym;

/* Also the key of a table: the bytes after the text must be zero. */
struct program_path {
	char text[PATH_SIZE] __attribute__((aligned(8)));
};

struct clearing {
	struct program_path *path;
	__u32 from;
};

static long clear_byte(__u64 i, struct clearing *clearing)
{
	__u64 at = clearing->from + i;

	if (at >= PATH_SIZE)
		return 1;
	clearing->path->text[at] = 0;
	return 0;
}

/* The file that the current process runs, as its own mount namespace names it.
 * Returns false for the kernel and for a path that does not fit. */
static __always_inline bool read_path(struct program_path *path)
{
	static const char deleted[] = " (deleted)";
	struct clearing clearing = { .path = path };
	struct file *file = bpf_get_task_exe_file(bpf_get_current_task_btf());
	int length;

	if (!file)
		return false;
	length = bpf_path_d_path(&file->f_path, path->text, PATH_SIZE);
	bpf_put_file(file);
	if (length < 2 || length > PATH_SIZE) /* final zero included */
		return false;
	/* An update replaces the file of a running program: same program. */
	if (length > (int)sizeof(deleted)) {
		__u32 start = length - sizeof(deleted);
		bool same = true;

		for (__u32 i = 0; i < sizeof(deleted) - 1; i++) {
			__u32 at = start + i;

			if (at >= PATH_SIZE || path->text[at] != deleted[i]) {
				same = false;
				break;
			}
		}
		if (same)
			length = start + 1;
	}
	clearing.from = length - 1;
	bpf_loop(PATH_SIZE, clear_byte, &clearing, 0);
	return true;
}
