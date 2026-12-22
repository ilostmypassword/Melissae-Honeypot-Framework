#ifndef ATTEMPT_H
#define ATTEMPT_H

#include <stddef.h>
#include <string.h>

#define ATTEMPT_USER_MAX 256
#define ATTEMPT_SECRET_MAX 128
#define ATTEMPT_LEN (2 * (ATTEMPT_USER_MAX + ATTEMPT_SECRET_MAX) + 32)

static inline char *
attempt_hex(char *out, const char *in, size_t max)
{
	static const char digits[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < max && in[i] != '\0'; i++) {
		*out++ = digits[(unsigned char)in[i] >> 4];
		*out++ = digits[(unsigned char)in[i] & 15];
	}
	*out = '\0';
	return out;
}

static inline void
attempt_format(char out[ATTEMPT_LEN], const char *user, const char *secret)
{
	strcpy(out, "user=");
	out = attempt_hex(out + 5, user, ATTEMPT_USER_MAX);
	if (secret == NULL)
		return;
	strcpy(out, " secret=");
	attempt_hex(out + 8, secret, ATTEMPT_SECRET_MAX);
}

#endif
