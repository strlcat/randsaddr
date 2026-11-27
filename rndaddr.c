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

#include <stdio.h>
#include <randsaddr.h>

int main(int argc, char **argv)
{
	int c;
	size_t n;
	char *sarg;
	ras_fntyp fnt;
	ras_opts opts;
	ras_yesno saw4, saw6;
	struct s_addr sa;
	char res[RAS_ADDRLEN];

	opterr = 0;
	saw4 = NO;
	saw6 = NO;
	fnt = RFN_UNKNOWN;
	opts = ROP_NONE;
	n = 1;
	while ((c = getopt(argc, argv, "46uzn:")) != -1) {
		switch (c) {
			case '4':
				fnt = RFN_RNDADDR4;
				break;
			case '6':
				fnt = RFN_RNDADDR6;
				break;
			case 'n':
				n = (long)atol(optarg);
				if (n == 0) n = 1;
				break;
			case 'z': opts |= ROP_FULLBYTES; break;
			case 'u': opts |= ROP_EUI64; break;
			default:
_us:				puts("usage: rndaddr [-46zu] [-n AMOUNT] RANDSADDR_STRSPEC");
				puts("example ipv4: rndaddr -4 172.16.0.0/12");
				puts("example ipv6: rndaddr -6 fd89:3072:4000::/34");
				puts("  -4: force generating IPv4 address");
				puts("  -6: force generating IPv6 address");
				puts("  -z: ensure there are no zero nibbles");
				puts("  -u: (ipv6) generate and embed EUI64");
				puts("  -n AMOUNT: generate this amount of IP addresses");
				puts("See randsaddr.so project's README.md");
				puts("for more info about RANDSADDR_STRSPEC syntax.");
				return 1;
		}
	}

	if (!argv[optind]) {
		if (fnt == RFN_RNDADDR4) sarg = "0.0.0.0/0";
		else if (fnt == RFN_RNDADDR6) sarg = "::/0";
		else goto _us;
	}
	else {
		if (!argv[optind+1]) sarg = argv[optind];
		else {
			int x;
			size_t sz;

			sarg = NULL;
			for (x = 0; argv[optind+x]; x++) {
				if (fnt == RFN_UNKNOWN) {
					ras_atype at = ras_addr_type(argv[optind+x]);
					switch (at) {
						case RAT_IPV4: saw4 = YES; break;
						case RAT_IPV6: saw6 = YES; break;
						default: /* leave fnt == RFN_UNKNOWN. */ break;
					}
				}

				sarg = ras_realloc(sarg, (sarg ? strlen(sarg) : 0) + strlen(argv[optind+x]) + 1 + CSTR_SZ(","));
				sz = ras_szalloc(sarg);
				if (x > 0) if (ras_strlcat(sarg, ",", sz) >= sz) abort();
				if (ras_strlcat(sarg, argv[optind+x], sz) >= sz) abort();
			}
		}
	}

	ras_set_opts(opts, NULL);
	ras_init(fnt, sarg);

	do {
		if (saw4 == YES && saw6 == NO) fnt = RFN_RNDADDR4;
		else if (saw4 == NO && saw6 == YES) fnt = RFN_RNDADDR6;
		else if (saw4 == YES && saw6 == YES) {
			size_t x;

			ras_prng_init();
			x = ras_prng_index(0, 1);
			if (x == 0) fnt = RFN_RNDADDR4;
			else if (x == 1) fnt = RFN_RNDADDR6;
		}

		if (fnt == RFN_UNKNOWN) {
			/* naive try in case if only one range was specified */
			ras_atype at = ras_addr_type(sarg);
			if (at == RAT_IPV4) fnt = RFN_RNDADDR4;
			else if (at == RAT_IPV6) fnt = RFN_RNDADDR6;
		}

		if (ras_bind_random(fnt, -1, 0, &sa) == NO) {
			fprintf(stderr, "rndaddr: %s: invalid specification string\n", sarg);
			return 2;
		}

		memset(res, 0, sizeof(res));
		switch (sa.atype) {
			case RAT_IPV6:
				if (inet_ntop(AF_INET6, &sa.inet6, res, sizeof(res)) == NULL) {
					fprintf(stderr, "rndaddr: %s: error decoding IPv6 address\n", sarg);
					return 3;
				}
				break;
			case RAT_IPV4:
				if (inet_ntop(AF_INET, &sa.inet4, res, sizeof(res)) == NULL) {
					fprintf(stderr, "rndaddr: %s: error decoding IPv4 address\n", sarg);
					return 3;
				}
				break;
			default:
				fprintf(stderr, "rndaddr: %s: unknown IP address type\n", sarg);
				return 255;
		}

		printf("%s\n", res);
	} while (--n > 0);

	return 0;
}
