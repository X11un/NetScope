// SPDX-License-Identifier: MIT
/* Sends 100000 bytes in a way that a network monitor could miss, to check that
 * NetScope sees them. Only for the virtual networks of test-service.sh.
 *
 * hidden METHOD ADDRESS PORT; fails if the kernel refuses to send. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/io_uring.h>
#include <linux/tls.h>
#include <net/if.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define TOTAL 100000
#define PIECE 1000
#ifndef IPPROTO_MPTCP
#define IPPROTO_MPTCP 262
#endif

static char data[TOTAL];
static struct sockaddr_in to = { .sin_family = AF_INET };

static void must(int good, const char *what)
{
	if (!good) {
		perror(what);
		exit(1);
	}
}

static int connected(int type, int protocol)
{
	int fd = socket(AF_INET, type, protocol);

	must(fd >= 0, "socket");
	must(!connect(fd, (void *)&to, sizeof(to)), "connect");
	return fd;
}

static void send_all(int fd)
{
	for (size_t done = 0; done < TOTAL;) {
		ssize_t sent = send(fd, data + done, TOTAL - done, 0);

		must(sent > 0, "send");
		done += (size_t)sent;
	}
}

static void send_pieces(int fd, const void *name, socklen_t length)
{
	for (int i = 0; i < TOTAL / PIECE; i++)
		must(sendto(fd, data, PIECE, 0, name, length) == PIECE, "sendto");
}

/* No send() at all: the kernel is asked through shared memory, and one of its
 * workers does the work. */
static void send_by_uring(int fd)
{
	struct io_uring_params p = {0};
	int ring = (int)syscall(SYS_io_uring_setup, 4, &p);

	must(ring >= 0, "io_uring_setup");
	size_t size = p.sq_off.array + p.sq_entries * sizeof(unsigned);
	size_t cq_size = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
	char *rings = mmap(NULL, size > cq_size ? size : cq_size, PROT_READ | PROT_WRITE,
			   MAP_SHARED, ring, IORING_OFF_SQ_RING);
	struct io_uring_sqe *entry = mmap(NULL, p.sq_entries * sizeof(*entry),
					  PROT_READ | PROT_WRITE, MAP_SHARED, ring, IORING_OFF_SQES);

	must(rings != MAP_FAILED && entry != MAP_FAILED, "mmap");
	entry->opcode = IORING_OP_SEND;
	entry->flags = IOSQE_ASYNC;
	entry->fd = fd;
	entry->addr = (unsigned long)data;
	entry->len = TOTAL;
	entry->msg_flags = MSG_WAITALL;
	((unsigned *)(rings + p.sq_off.array))[0] = 0;
	__atomic_store_n((unsigned *)(rings + p.sq_off.tail), 1, __ATOMIC_RELEASE);
	must(syscall(SYS_io_uring_enter, ring, 1, 1, IORING_ENTER_GETEVENTS, NULL, 0) == 1,
	     "io_uring_enter");
	struct io_uring_cqe *done = (void *)(rings + p.cq_off.cqes);

	if (done->res != TOTAL) {
		fprintf(stderr, "io_uring: %d\n", done->res);
		exit(1);
	}
}

int main(int count, char **words)
{
	if (count != 4)
		return 2;
	const char *method = words[1];

	must(inet_pton(AF_INET, words[2], &to.sin_addr) == 1, "address");
	to.sin_port = htons((unsigned short)atoi(words[3]));

	if (!strcmp(method, "faux-nom")) {
		prctl(PR_SET_NAME, "firefox");
		send_all(connected(SOCK_STREAM, 0));
	} else if (!strcmp(method, "efface")) {
		char path[4096] = {0};

		must(readlink("/proc/self/exe", path, sizeof(path) - 1) > 0, "readlink");
		must(!unlink(path), "unlink");
		send_all(connected(SOCK_STREAM, 0));
	} else if (!strcmp(method, "io_uring")) {
		send_by_uring(connected(SOCK_STREAM, 0));
	} else if (!strcmp(method, "sendfile")) {
		int file = memfd_create("x", 0), fd = connected(SOCK_STREAM, 0);

		must(write(file, data, TOTAL) == TOTAL, "write");
		off_t from = 0;
		while (from < TOTAL)
			must(sendfile(fd, file, &from, (size_t)(TOTAL - from)) > 0, "sendfile");
	} else if (!strcmp(method, "rafale")) {
		/* Many processes that live a few microseconds. */
		int bad = 0, status;

		for (int i = 0; i < TOTAL / PIECE; i++)
			if (!fork())
				_exit(send(connected(SOCK_DGRAM, 0), data, PIECE, 0) != PIECE);
		while (wait(&status) > 0)
			bad |= status;
		return bad != 0;
	} else if (!strcmp(method, "mptcp")) {
		send_all(connected(SOCK_STREAM, IPPROTO_MPTCP));
	} else if (!strcmp(method, "ktls")) {
		/* The kernel encrypts: another way than the one of TCP. */
		struct tls12_crypto_info_aes_gcm_128 key = {
			.info = { TLS_1_2_VERSION, TLS_CIPHER_AES_GCM_128 },
		};
		int fd = connected(SOCK_STREAM, 0);

		must(!setsockopt(fd, SOL_TCP, TCP_ULP, "tls", 3), "tls");
		must(!setsockopt(fd, SOL_TLS, TLS_TX, &key, sizeof(key)), "key");
		send_all(fd);
	} else if (!strcmp(method, "ping")) {
		int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);

		must(fd >= 0, "socket");
		data[0] = 8;
		send_pieces(fd, &to, sizeof(to));
	} else if (!strcmp(method, "brut")) {
		int fd = socket(AF_INET, SOCK_RAW, 253);

		must(fd >= 0, "socket");
		to.sin_port = 0;
		send_pieces(fd, &to, sizeof(to));
	} else if (!strcmp(method, "trame")) {
		/* Straight to the card, under the whole network of the kernel. */
		struct sockaddr_ll card = {
			.sll_family = AF_PACKET,
			.sll_protocol = htons(ETH_P_IP),
			.sll_ifindex = (int)if_nametoindex("card0"),
			.sll_halen = 6,
			.sll_addr = { 255, 255, 255, 255, 255, 255 },
		};
		int fd = socket(AF_PACKET, SOCK_DGRAM, 0);

		must(fd >= 0, "socket");
		send_pieces(fd, &card, sizeof(card));
	} else {
		return 2;
	}
	return 0;
}
