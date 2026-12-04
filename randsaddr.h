/*
 * randsaddr: randomize source address of outgoing sockets.
 *
 * randsaddr is copyrighted:
 * Copyright (C) 2022, 2023, 2024, 2026 Rys Andrey. All rights reserved.
 *
 * randsaddr is licensed to you under the terms of std. MIT/X11 license:
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 * IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 * CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 * TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 * SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */

#ifndef _RANDSADDR_H
#define _RANDSADDR_H

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _BSD_SOURCE
#define _BSD_SOURCE
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#ifdef USE_LIBDL
#define _GNU_SOURCE
#endif

#include <stddef.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <limits.h>
#include <time.h>
#include <sys/mman.h>
#include <stdint.h>
#include <stdarg.h>
#include <errno.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/uio.h>
#ifdef USE_LIBDL
#include <dlfcn.h>
#endif

#include "randsaddr.h"
#include "tfdef.h"
#include "tfe.h"
#include "tfprng.h"
#include "xmalloc.h"

typedef unsigned long long ras_nsecs;

typedef enum { NO, YES } ras_yesno;

typedef enum { RAT_NONE, RAT_IPV4, RAT_IPV6 } ras_atype;
typedef enum { RST_ANY, RST_TCP, RST_UDP, RST_ERROR = -1 } ras_stype;
typedef enum { RBO_NONE, RBO_AND, RBO_OR, RBO_XOR, RBO_ADD } ras_bitop;
typedef enum {
	RFN_UNKNOWN, RFN_SOCKET, RFN_BIND, RFN_CONNECT,
	RFN_SEND, RFN_SENDTO, RFN_SENDMSG, RFN_RNDADDR4,
	RFN_RNDADDR6
} ras_fntyp;
typedef enum {
	ROP_NONE = 0, ROP_REUSEADDR = 1, ROP_FREEBIND = 2, ROP_EUI64 = 4,
	ROP_FULLBYTES = 8, ROP_CLEARENV = 16, ROP_SESSION = 32, ROP_SAME = 64
} ras_opts;

#define sizeof_s(typ, mem) (sizeof(((typ *)0)->mem))

#define RAS_V6LEN 16
#define RAS_V4LEN 4
#define IPV6_BITS 128
#define IPV4_BITS 32

#define NOSIZE	((size_t)-1)
#define NOIDX	NOSIZE

#define STAT_ARRAY_SZ(x) (sizeof(x)/sizeof(*x))
#define CSTR_SZ(x) (sizeof(x)-1)

#define RAS_CFGSZ 10240

#define RAS_ADDRLEN INET6_ADDRSTRLEN+4

#define DTONSECS(x) ((ras_nsecs)((x) * 1000000000.0))
#define UTONSECS(x) ((ras_nsecs)((x) * 1000000000UL))

struct s_addr {
	ras_atype atype;
	union {
		uint8_t inet6[RAS_V6LEN];
		uint8_t inet4[RAS_V4LEN];
		uint8_t maxsb[RAS_V6LEN];
	};
};

struct ras_sockaddr {
	union {
		struct sockaddr_in6 inet6;
		struct sockaddr_in  inet4;
	};
};

struct s_addrmod {
	ras_bitop aop;
	struct s_addr sa;
};

struct s_addrcfg {
	size_t s_pfx;
	struct s_addr sa;
	ras_yesno eui64;
	ras_yesno whitelisted;
	ras_yesno dont_bind;
	ras_yesno fullbytes;
	ras_yesno remap;
	size_t d_pfx;
	ras_stype stype;
	struct s_addr da;
	size_t weight;
	struct s_addrmod *sadm;
	size_t nadm;
};

struct s_envcfg {
	ras_yesno initdone;
	ras_yesno disabled;

	ras_yesno do_socket; /* dangerous for servers! */
	ras_yesno do_bind; /* dangerous for servers! */
	ras_yesno do_connect;
	ras_yesno do_send; /* also applies to write{,v} */
	ras_yesno do_sendto;
	ras_yesno do_sendmsg;

	ras_yesno do_reuseaddr;
#ifdef IP_FREEBIND
	ras_yesno do_freebind;
#endif
	ras_yesno do_eui64;
	ras_yesno do_fullbytes;
	ras_yesno do_clearenv;
	ras_yesno do_session;
	ras_yesno do_same;

	size_t totalweight;

	char *randsources[8];

	char *disfile;
	char *dispass;

	char *monfname;
	int monfd;
	struct stat monfst;

	ras_yesno session_done6;
	ras_yesno session_done4;
	struct s_addr session_addr_data6;
	struct s_addr session_addr_data4;
	ras_nsecs session_refresh; /* interval between IP address regeneration */
	ras_nsecs last_session6; /* records last regen v6 time */
	ras_nsecs last_session4; /* records last regen v4 time */

	size_t same6idx; /* if "same" option is active, always selects only this IPv6 subnet */
	size_t same4idx; /* if "same" option is active, always selects only this IPv4 subnet */
};

extern const struct s_envcfg *randsaddr_config;

#ifdef USE_LIBDL
extern int (*ras_libc_socket)(int, int, int);
extern int (*ras_libc_bind)(int, const struct sockaddr *, socklen_t);
extern int (*ras_libc_connect)(int, const struct sockaddr *, socklen_t);
extern ssize_t (*ras_libc_send)(int, const void *, size_t, int);
extern ssize_t (*ras_libc_sendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
extern ssize_t (*ras_libc_sendmsg)(int, const struct msghdr *, int);
extern ssize_t (*ras_libc_write)(int, const void *, size_t);
extern ssize_t (*ras_libc_writev)(int, const struct iovec *, int);
#endif

extern void ras_fatal(const char *fmt, ...);

extern ras_yesno ras_mkrandaddr6(void *, const void *, size_t, ras_yesno);
extern void ras_mkeui64addr(void *, const void *);
extern ras_yesno ras_mkrandaddr4(void *, const void *, size_t, ras_yesno);

extern void ras_prng_init(void);
extern uint8_t ras_prng_getrandc(ras_yesno);
extern size_t ras_prng_index(size_t, size_t);

extern void ras_and_block(void *, const void *, size_t);
extern void ras_or_block(void *, const void *, size_t);
extern void ras_xor_block(void *, const void *, size_t);
extern void ras_add_block(void *, const void *, size_t);
extern void ras_apply_addrmods(struct s_addr *, const struct s_addrmod *, size_t);

extern ras_atype ras_addr_type(const char *);
extern ras_yesno ras_stobaddr(ras_atype, void *, const char *);
extern size_t ras_saddr_prefix(const char *);
extern ras_yesno ras_compare_prefix(ras_atype, const void *, const void *, size_t);
extern void ras_saddr_to_sockaddr(struct ras_sockaddr *, const struct s_addr *, in_port_t);

static inline ras_yesno ras_str_empty(const char *str)
{
	if (!*str) return YES;
	return NO;
}
extern size_t ras_strlcpy(char *, const char *, size_t);
extern size_t ras_strlcat(char *, const char *, size_t);
extern size_t ras_strlxstr(char *, size_t, const char *, const char *);
extern size_t ras_strxstr(char *, const char *, const char *);

extern ras_nsecs ras_from_timespec(const struct timespec *);
extern ras_nsecs ras_nanotime_prefixed(const char *, char **);
extern void ras_set_opts(ras_opts, const void *); /* <-- call this BEFORE ras_init() !! */
extern void ras_init(ras_fntyp, const char *);
extern ras_atype ras_socket_domain(int);
extern ras_stype ras_socket_type(int);
extern ras_yesno ras_addr_bindable_socket(int, const struct s_addr *);
extern ras_yesno ras_addr_bindable(const struct s_addr *);
extern ras_yesno ras_addr_remapped_socket(int, struct s_addr *, const struct s_addr *);
extern ras_yesno ras_bind_random(ras_fntyp, int, in_port_t, struct s_addr *);

extern void read_mac_list(const char *);
extern int ras_amendeui64addr(void *, const void *);

#endif
