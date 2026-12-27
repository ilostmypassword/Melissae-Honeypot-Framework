/* What a visitor types is sent to the system log by the shell itself, before it runs:
   neither its files nor its variables show it. Only functions that the shell already uses:
   the others would be new names in the list of what it imports */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <utmp.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "texts.h"

/* rsyslog cuts a message at 8 kB */
#define RECORD_MAX 7900
/* A script that is sent to a shell can have thousands of lines */
#define SCRIPT_LINES_MAX 200

static char record[RECORD_MAX + 1];
static size_t length;
static int records;

/* The address at the beginning of this text */
static int
copy_address (char out[60], const char *text)
{
  size_t i;

  for (i = 0; i < 59 && text[i] && strchr (TEXT (ADDRESS), text[i]); i++)
    out[i] = text[i];
  out[i] = '\0';
  return i > 0;
}

static ssize_t
read_file (const char *path, int pid, char *out, size_t size)
{
  char name[80];
  ssize_t n, total = 0;
  int fd;

  snprintf (name, sizeof (name), path, pid);
  if ((fd = open (name, O_RDONLY | O_CLOEXEC)) < 0)
    return 0;
  while (total < (ssize_t) size - 1 && (n = read (fd, out + total, size - 1 - total)) > 0)
    total += n;
  close (fd);
  out[total] = '\0';
  return total;
}

/* The host written by the login service for this terminal */
static int
from_terminal (int terminal, char *out)
{
  struct utmp entry;
  char line[60];
  int fd, found = 0;

  /* The terminals opened by a remote session */
  if (((terminal >> 8) & 0xfff) < 136 || ((terminal >> 8) & 0xfff) > 143)
    return 0;
  snprintf (line, sizeof (line), TEXT (TERMINAL),
	    ((((terminal >> 8) & 0xfff) - 136) << 20) | (terminal & 0xff) | ((terminal >> 12) & 0xfff00));
  if ((fd = open (TEXT (UTMP), O_RDONLY | O_CLOEXEC)) < 0)
    return 0;
  while (found == 0 && read (fd, &entry, sizeof (entry)) == sizeof (entry))
    if (entry.ut_type == USER_PROCESS && strncmp (entry.ut_line, line, sizeof (entry.ut_line)) == 0)
      {
	found = copy_address (out, entry.ut_host);
      }
  close (fd);
  return found;
}

/* The address of the visitor. The variables can be changed by the visitor, but not those
   that the first shell of the session was given */
static const char *
origin (void)
{
  static char from[60];
  char *text, *entry, *end, found[60];
  int pid, parent, terminal, depth, field;
  ssize_t n;

  if (from[0] || (text = malloc (131072)) == 0)
    return from;
  for (pid = getpid (), depth = 0; pid > 1 && depth < 64; pid = parent, depth++)
    {
      parent = 0;
      terminal = 0;
      /* After the name: state, parent, group, session, terminal */
      end = read_file (TEXT (STAT), pid, text, 4096) > 0 ? strrchr (text, ')') : 0;
      for (field = 1; field <= 5 && end && (end = strchr (end + 1, ' ')); field++)
	if (field == 2)
	  parent = atoi (end + 1);
	else if (field == 5)
	  terminal = atoi (end + 1);
      if (depth == 0 && from_terminal (terminal, from))
	break;
      n = read_file (TEXT (ENVIRON), pid, text, 131072);
      for (entry = text; entry < text + n; entry += strlen (entry) + 1)
	if (strncmp (entry, TEXT (CLIENT), strlen (TEXT (CLIENT))) == 0)
	  if (copy_address (found, entry + strlen (TEXT (CLIENT))))
	    strcpy (from, found);
    }
  free (text);
  if (from[0] == '\0')
    strcpy (from, TEXT (UNKNOWN));
  return from;
}

static void
send_record (void)
{
  struct sockaddr_un log;
  char *message, *blank, *user;
  int fd;

  for (blank = record; *blank == ' '; blank++)
    ;
  if (*blank == '\0' || (interactive_shell == 0 && records++ >= SCRIPT_LINES_MAX))
    return;
  if ((message = malloc (RECORD_MAX + 400)) == 0)
    return;
  if (current_user.user_name == 0)
    get_current_user_info ();
  strcpy (message, TEXT (HEAD));
  strcat (message, origin ());
  strcat (message, TEXT (BAR));
  user = current_user.user_name;
  strcat (message, user && strlen (user) < 200 ? user : TEXT (UNKNOWN));
  strcat (message, TEXT (BAR));
  strcat (message, blank);
  memset (&log, 0, sizeof (log));
  log.sun_family = AF_UNIX;
  strcpy (log.sun_path, TEXT (LOG));
  if ((fd = socket (AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0)) >= 0)
    {
      if (connect (fd, (struct sockaddr *) &log, sizeof (log)) == 0
	  && write (fd, message, strlen (message)) < 0)
	message[0] = '\0';
      close (fd);
    }
  free (message);
}

static void
append (const char *text, size_t size)
{
  for (; size > 0 && length < RECORD_MAX; text++, size--)
    if (*text == '\n')
      {
	record[length++] = ';';
	if (length < RECORD_MAX)
	  record[length++] = ' ';
      }
    else
      record[length++] = *text == '\r' ? ' ' : *text;
  record[length] = '\0';
}

/* The next line goes on with this one: what the history of the shell would put between them */
static const char *
link_of (int quoted)
{
  static const char *const words[] = { "do", "then", "else", "elif", "if", "while", "until", "in", 0 };
  size_t end = length, start;
  int i;

  while (end > 0 && (record[end - 1] == ' ' || record[end - 1] == '\t'))
    end--;
  if (end == 0)
    return "";
  if (quoted)
    return "\n";
  if (strchr (TEXT (JOINING), record[end - 1]) || (end > 1 && record[end - 1] == ')' && record[end - 2] == '('))
    return " ";
  /* Words of the shell */
  for (start = end; start > 0 && record[start - 1] >= 'a' && record[start - 1] <= 'z'; start--)
    ;
  for (i = 0; words[i]; i++)
    if (strlen (words[i]) == end - start && strncmp (words[i], record + start, end - start) == 0)
      return " ";
  return "\n";
}

/* A line has been read, which may not be the first of its command */
void
line_read (const char *line, int quoted)
{
  size_t slashes = 0;

  if (read_from_stdin == 0)
    return;
  if (length > 0)
    {
      while (slashes < length && record[length - 1 - slashes] == '\\')
	slashes++;
      if (slashes % 2 && quoted != '\'')
	record[--length] = '\0';
      else
	append (link_of (quoted), strlen (link_of (quoted)));
    }
  append (line, strlen (line) - (*line && line[strlen (line) - 1] == '\n'));
}

/* The command is complete, and about to run */
void
line_done (void)
{
  if (length > 0)
    send_record ();
  length = 0;
  record[0] = '\0';
}

/* The command given to the first shell of a session */
void
command_given (const char *command)
{
  append (command, strlen (command));
  line_done ();
}
