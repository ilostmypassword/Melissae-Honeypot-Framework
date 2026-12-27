#ifndef ATTEMPT_H
#define ATTEMPT_H

#include <stddef.h>
#include <string.h>

/* Written by texts.sh, with texts.txt */
#include "texts.h"

#define ATTEMPT_USER_MAX 256
#define ATTEMPT_SECRET_MAX 128
#define ATTEMPT_LEN (2 * (ATTEMPT_USER_MAX + ATTEMPT_SECRET_MAX) + 32)

static inline char
attempt_digit(unsigned char n)
{
	return n < 10 ? '0' + n : 'a' + n - 10;
}

static inline char *
attempt_hex(char *out, const char *in, size_t max)
{
	size_t i;

	for (i = 0; i < max && in[i] != '\0'; i++) {
		*out++ = attempt_digit((unsigned char)in[i] >> 4);
		*out++ = attempt_digit((unsigned char)in[i] & 15);
	}
	*out = '\0';
	return out;
}

static inline void
attempt_format(char out[ATTEMPT_LEN], const char *user, const char *secret)
{
	strcpy(out, TEXT(USER));
	out = attempt_hex(out + strlen(out), user, ATTEMPT_USER_MAX);
	if (secret == NULL)
		return;
	strcpy(out, TEXT(SECRET));
	attempt_hex(out + strlen(out), secret, ATTEMPT_SECRET_MAX);
}

#endif
