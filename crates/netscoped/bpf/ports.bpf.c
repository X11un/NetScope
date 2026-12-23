// SPDX-License-Identifier: MIT OR GPL-2.0-only
/* Lists the processes that hold a socket waiting for others. It runs only when
 * the service reads it, over the open files of every process. */
#include "process.bpf.h"

#define TCP 6
#define UDP 17
#define MPTCP 262
#define LISTEN 10
#define UNCONNECTED 7

#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct kuid { __u32 val; };
struct cred { struct kuid uid; };
struct net;
struct nsproxy { struct net *net_ns; };
struct task_struct___more {
	const struct cred *cred;
	struct nsproxy *nsproxy;
	int tgid;
};
struct possible_net { struct net *net; };
struct sock_common___more {
	__be32 skc_rcv_saddr;
	unsigned char skc_state;
	struct possible_net skc_net;
	struct in6_bytes skc_v6_rcv_saddr;
};
struct sock___more { struct sock_common___more __sk_common; };
struct inode { unsigned long i_ino; };
struct file___more { struct inode *f_inode; };
struct seq_file;
struct bpf_iter_meta { struct seq_file *seq; };
struct bpf_iter__task_file {
	struct bpf_iter_meta *meta;
	struct task_struct *task;
	__u32 fd;
	struct file *file;
};
#pragma clang attribute pop

/* Read by ports.rs. */
struct owner {
	__u64 inode;
	__u32 pid;
	__u32 user;
	struct peer address;   /* of this machine */
	__u8 is_udp;
	__u8 unused;
	char name[16];
	char executable[66];   /* name of the file; empty for the kernel */
};

/* Too large for the stack. Only the service reads, once at a time. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct owner);
} scratch SEC(".maps");

SEC("iter/task_file")
int ports(struct bpf_iter__task_file *ctx)
{
	struct task_struct___more *reader = (void *)bpf_get_current_task();
	struct task_struct *task = ctx->task;
	struct file *file = ctx->file;
	struct task_struct___more *more;
	struct sock___more *place;
	const unsigned char *executable;
	struct socket *socket;
	struct owner *owner;
	struct sock *sk;
	__u32 zero = 0;
	__u16 protocol;
	__u8 state;

	if (!task || !file)
		return 0;
	socket = bpf_sock_from_file(file);
	if (!socket)
		return 0;
	sk = BPF_CORE_READ(socket, sk);
	if (!sk || !is_internet(sk))
		return 0;
	place = (void *)sk;
	protocol = BPF_CORE_READ(sk, sk_protocol);
	state = BPF_CORE_READ(place, __sk_common.skc_state);
	if (!(state == LISTEN && (protocol == TCP || protocol == MPTCP)) &&
	    !(state == UNCONNECTED && protocol == UDP))
		return 0;
	/* Containers have their own ports. */
	if (BPF_CORE_READ(place, __sk_common.skc_net.net) !=
	    BPF_CORE_READ(reader, nsproxy, net_ns))
		return 0;
	owner = bpf_map_lookup_elem(&scratch, &zero);
	if (!owner)
		return 0;
	owner->address.port = BPF_CORE_READ(sk, __sk_common.skc_num);
	if (!owner->address.port)
		return 0;
	if (BPF_CORE_READ(sk, __sk_common.skc_family) == AF_INET)
		set_v4(&owner->address, BPF_CORE_READ(place, __sk_common.skc_rcv_saddr));
	else
		BPF_CORE_READ_INTO(&owner->address.address, place, __sk_common.skc_v6_rcv_saddr);
	more = (void *)task;
	owner->inode = BPF_CORE_READ((struct file___more *)file, f_inode, i_ino);
	owner->pid = BPF_CORE_READ(more, tgid);
	owner->user = BPF_CORE_READ(more, cred, uid.val);
	owner->is_udp = protocol == UDP;
	BPF_CORE_READ_STR_INTO(&owner->name, task, group_leader, comm);
	owner->executable[0] = 0;
	executable = BPF_CORE_READ(task, mm, exe_file, f_path.dentry, d_name.name);
	if (executable)
		bpf_probe_read_kernel_str(owner->executable, sizeof(owner->executable), executable);
	bpf_seq_write(ctx->meta->seq, owner, sizeof(*owner));
	return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
