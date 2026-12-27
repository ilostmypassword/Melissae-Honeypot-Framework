/* Not among the names that the program exports */
#pragma GCC visibility push(hidden)
extern void line_read (const char *, int);
extern void line_done (void);
extern void command_given (const char *);
#pragma GCC visibility pop
extern int read_from_stdin;
