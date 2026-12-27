/*
 * The database only sees the relay, on the loopback. The relay sends the address
 * of the visitor first, in a PROXY protocol v2 header, and this library hands it
 * to the server: it then shows in USER(), CLIENT LIST and the error messages.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define FD_COUNT 65536
#define RELAY_ADDRESS 0x7f4d0001 /* 127.77.0.1 */
#define HEADER_WAIT_MS 1000

struct header {
	unsigned char signature[12];
	unsigned char version, family;
	uint16_t length;
	uint32_t from, to;
	uint16_t from_port, to_port;
} __attribute__((packed));

static const unsigned char signature[12] = "\r\n\r\n\0\r\nQUIT\n";
static struct { uint32_t address; uint16_t port; } peers[FD_COUNT];

static int
from_relay(const struct sockaddr *peer)
{
	if (peer->sa_family == AF_INET)
		return ((const struct sockaddr_in *)peer)->sin_addr.s_addr == htonl(RELAY_ADDRESS);
	if (peer->sa_family == AF_INET6) {
		const struct in6_addr *address = &((const struct sockaddr_in6 *)peer)->sin6_addr;

		return IN6_IS_ADDR_V4MAPPED(address) && address->s6_addr32[3] == htonl(RELAY_ADDRESS);
	}
	return 0;
}

static void
rename_peer(int fd, struct sockaddr *peer)
{
	if (fd < 0 || fd >= FD_COUNT || !peers[fd].address || !from_relay(peer))
		return;
	if (peer->sa_family == AF_INET) {
		((struct sockaddr_in *)peer)->sin_addr.s_addr = peers[fd].address;
		((struct sockaddr_in *)peer)->sin_port = peers[fd].port;
	} else {
		((struct sockaddr_in6 *)peer)->sin6_addr.s6_addr32[3] = peers[fd].address;
		((struct sockaddr_in6 *)peer)->sin6_port = peers[fd].port;
	}
}

static int
read_header(int fd, struct header *header)
{
	size_t done = 0;

	while (done < sizeof(*header)) {
		struct pollfd ready = { .fd = fd, .events = POLLIN };
		ssize_t got;

		if (poll(&ready, 1, HEADER_WAIT_MS) <= 0)
			return 0;
		got = recv(fd, (char *)header + done, sizeof(*header) - done, MSG_DONTWAIT);
		if (got <= 0)
			return 0;
		done += got;
	}
	return memcmp(header->signature, signature, sizeof(signature)) == 0;
}

static int
welcome(int fd, struct sockaddr *shown, socklen_t *size, socklen_t room)
{
	struct sockaddr_storage peer;
	socklen_t length = sizeof(peer);
	struct header header;
	int saved = errno;

	if (fd < 0)
		return fd;
	if (fd < FD_COUNT)
		peers[fd].address = 0;
	int (*real)(int, struct sockaddr *, socklen_t *) = dlsym(RTLD_NEXT, "getpeername");
	if (fd < FD_COUNT && real(fd, (struct sockaddr *)&peer, &length) == 0
	    && from_relay((struct sockaddr *)&peer)) {
		if (!read_header(fd, &header)) {
			close(fd);
			errno = ECONNABORTED;
			return -1;
		}
		peers[fd].address = header.from;
		peers[fd].port = header.from_port;
		if (shown && size && *size <= room)
			rename_peer(fd, shown);
	}
	errno = saved;
	return fd;
}

int
accept(int listener, struct sockaddr *restrict peer, socklen_t *restrict size)
{
	static int (*real)(int, struct sockaddr *, socklen_t *);
	socklen_t room = size ? *size : 0;

	if (!real)
		real = dlsym(RTLD_NEXT, "accept");
	return welcome(real(listener, peer, size), peer, size, room);
}

int
accept4(int listener, struct sockaddr *restrict peer, socklen_t *restrict size, int flags)
{
	static int (*real)(int, struct sockaddr *, socklen_t *, int);
	socklen_t room = size ? *size : 0;

	if (!real)
		real = dlsym(RTLD_NEXT, "accept4");
	return welcome(real(listener, peer, size, flags), peer, size, room);
}

int
getpeername(int fd, struct sockaddr *restrict peer, socklen_t *restrict size)
{
	static int (*real)(int, struct sockaddr *, socklen_t *);
	socklen_t room = size ? *size : 0;
	int result;

	if (!real)
		real = dlsym(RTLD_NEXT, "getpeername");
	result = real(fd, peer, size);
	if (result == 0 && peer && size && *size <= room)
		rename_peer(fd, peer);
	return result;
}
