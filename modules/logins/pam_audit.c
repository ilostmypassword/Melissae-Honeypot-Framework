#include <syslog.h>

#include <security/pam_ext.h>
#include <security/pam_modules.h>

#include "attempt.h"

int
pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	const char *user = NULL, *secret = NULL;
	const void *host = NULL;
	char attempt[ATTEMPT_LEN];
	int with_secret = argc > 0 && strcmp(argv[0], "full") == 0;

	(void)flags;
	if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || user == NULL ||
	    pam_get_authtok(pamh, PAM_AUTHTOK, &secret, NULL) != PAM_SUCCESS || secret == NULL ||
	    pam_get_item(pamh, PAM_RHOST, &host) != PAM_SUCCESS || host == NULL)
		return PAM_IGNORE;
	attempt_format(attempt, user, with_secret ? secret : NULL);
	pam_syslog(pamh, LOG_NOTICE, "attempt from=%.45s %s", (const char *)host, attempt);
	return PAM_IGNORE;
}

int
pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)pamh;
	(void)flags;
	(void)argc;
	(void)argv;
	return PAM_IGNORE;
}
