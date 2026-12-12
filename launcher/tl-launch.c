/*
 * tl-launch: Landlock launcher for Tripline (TRIP-6).
 *
 *   tl-launch --rules FILE -- CMD [ARGS...]
 *
 * Reads a rules file (format in docs/LAUNCHER.md), filters the environment,
 * and in enforce mode confines itself with Landlock before execve(CMD).
 * Fails closed: any parse error or Landlock failure in enforce mode exits 126
 * without running CMD.
 *
 * The Landlock UAPI is defined locally (TL_ prefix) so the build does not depend
 * on the kernel headers in the build image; only the syscall numbers are taken
 * from <sys/syscall.h> with the stable numbers as fallback.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#define __NR_landlock_add_rule 445
#define __NR_landlock_restrict_self 446
#endif
#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif

#define EXIT_FAIL_CLOSED 126
#define EXIT_NOTFOUND 127

#define TL_CREATE_RULESET_VERSION (1U << 0)
#define TL_RULE_PATH_BENEATH 1
#define TL_RULE_NET_PORT 2

#define FS_EXECUTE (1ULL << 0)
#define FS_WRITE_FILE (1ULL << 1)
#define FS_READ_FILE (1ULL << 2)
#define FS_READ_DIR (1ULL << 3)
#define FS_REMOVE_DIR (1ULL << 4)
#define FS_REMOVE_FILE (1ULL << 5)
#define FS_MAKE_CHAR (1ULL << 6)
#define FS_MAKE_DIR (1ULL << 7)
#define FS_MAKE_REG (1ULL << 8)
#define FS_MAKE_SOCK (1ULL << 9)
#define FS_MAKE_FIFO (1ULL << 10)
#define FS_MAKE_BLOCK (1ULL << 11)
#define FS_MAKE_SYM (1ULL << 12)
#define FS_REFER (1ULL << 13)    /* ABI 2 */
#define FS_TRUNCATE (1ULL << 14) /* ABI 3 */
#define FS_IOCTL_DEV (1ULL << 15) /* ABI 5 */
#define NET_BIND_TCP (1ULL << 0)
#define NET_CONNECT_TCP (1ULL << 1) /* ABI 4 */
#define SCOPE_ABSTRACT_UNIX (1ULL << 0) /* ABI 6 */
#define SCOPE_SIGNAL (1ULL << 1)

struct tl_ruleset_attr {
	uint64_t handled_access_fs;
	uint64_t handled_access_net;
	uint64_t scoped;
};
struct tl_path_beneath_attr {
	uint64_t allowed_access;
	int32_t parent_fd;
} __attribute__((packed));
struct tl_net_port_attr {
	uint64_t allowed_access;
	uint64_t port;
};

/* Rights a regular file (not a directory) may carry. */
#define FS_FILE_RIGHTS (FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV)

enum kind { R_READ, R_READFILE, R_LISTDIR, R_WRITE, R_EXEC, R_CONNECT, R_MKDIR };
struct rule {
	enum kind kind;
	char *path;
	unsigned port;
};

static void die(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
#include <stdarg.h>
static void die(const char *fmt, ...)
{
	va_list ap;
	fputs("tl-launch: error: ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	exit(EXIT_FAIL_CLOSED);
}

static int abi_version(void)
{
	return (int)syscall(__NR_landlock_create_ruleset, NULL, 0, TL_CREATE_RULESET_VERSION);
}

static uint64_t fs_handled_for_abi(int abi)
{
	uint64_t m = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_READ_DIR | FS_REMOVE_DIR |
		     FS_REMOVE_FILE | FS_MAKE_CHAR | FS_MAKE_DIR | FS_MAKE_REG | FS_MAKE_SOCK |
		     FS_MAKE_FIFO | FS_MAKE_BLOCK | FS_MAKE_SYM;
	if (abi >= 2) m |= FS_REFER;
	if (abi >= 3) m |= FS_TRUNCATE;
	if (abi >= 5) m |= FS_IOCTL_DEV;
	return m;
}

/* ---- rules file parsing ---- */

static struct rule *rules;
static size_t nrules, caprules;
static char **envkeep;
static size_t nenv, capenv;
static int audit_mode, mode_seen;

static void *xrealloc(void *p, size_t n)
{
	p = realloc(p, n);
	if (!p) die("out of memory");
	return p;
}

static void add_rule(enum kind k, const char *path, unsigned port)
{
	if (nrules == caprules) {
		caprules = caprules ? caprules * 2 : 64;
		rules = xrealloc(rules, caprules * sizeof(*rules));
	}
	rules[nrules].kind = k;
	rules[nrules].path = path ? strdup(path) : NULL;
	rules[nrules].port = port;
	nrules++;
}

static void add_env(const char *name)
{
	if (nenv == capenv) {
		capenv = capenv ? capenv * 2 : 32;
		envkeep = xrealloc(envkeep, capenv * sizeof(*envkeep));
	}
	envkeep[nenv++] = strdup(name);
}

static void parse_rules(const char *file)
{
	FILE *f = fopen(file, "r");
	if (!f) die("cannot open rules file %s: %s", file, strerror(errno));
	char *line = NULL;
	size_t cap = 0;
	ssize_t len;
	int lineno = 0;
	while ((len = getline(&line, &cap, f)) >= 0) {
		lineno++;
		if (len > 0 && line[len - 1] == '\n') line[--len] = 0;
		if (strlen(line) != (size_t)len) die("%s:%d: NUL byte in line", file, lineno);
		if (len == 0 || line[0] == '#') continue;
		char *sp = strchr(line, ' ');
		if (!sp || sp == line || !sp[1]) die("%s:%d: malformed line", file, lineno);
		*sp = 0;
		const char *dir = line, *arg = sp + 1;
		if (strchr(arg, '\r') || strchr(arg, '\t')) die("%s:%d: control character in argument", file, lineno);
		if (!strcmp(dir, "mode")) {
			if (mode_seen) die("%s:%d: duplicate mode", file, lineno);
			mode_seen = 1;
			if (!strcmp(arg, "enforce")) audit_mode = 0;
			else if (!strcmp(arg, "audit")) audit_mode = 1;
			else die("%s:%d: unknown mode '%s'", file, lineno, arg);
		} else if (!strcmp(dir, "env")) {
			if (strchr(arg, '=') || strchr(arg, ' ')) die("%s:%d: bad env name", file, lineno);
			add_env(arg);
		} else if (!strcmp(dir, "connect")) {
			char *end;
			errno = 0;
			unsigned long p = strtoul(arg, &end, 10);
			if (*arg < '0' || *arg > '9' || *end || errno || p < 1 || p > 65535)
				die("%s:%d: bad port '%s'", file, lineno, arg);
			add_rule(R_CONNECT, NULL, (unsigned)p);
		} else {
			enum kind k;
			if (!strcmp(dir, "read")) k = R_READ;
			else if (!strcmp(dir, "readfile")) k = R_READFILE;
			else if (!strcmp(dir, "listdir")) k = R_LISTDIR;
			else if (!strcmp(dir, "write")) k = R_WRITE;
			else if (!strcmp(dir, "exec")) k = R_EXEC;
			else if (!strcmp(dir, "mkdir")) k = R_MKDIR;
			else die("%s:%d: unknown directive '%s'", file, lineno, dir);
			if (arg[0] != '/') die("%s:%d: path must be absolute", file, lineno);
			add_rule(k, arg, 0);
		}
	}
	free(line);
	fclose(f);
}

/* ---- Landlock ---- */

/* mkdir -p, as the server's own uid and before the restriction: a Landlock rule needs an existing
 * path, so a directory the server created itself must exist before a rule can be attached to it. */
static void make_dirs(const char *path)
{
	char *p = strdup(path);
	if (!p) die("out of memory");
	for (char *s = p + 1;; s++) {
		char c = *s;
		if (c && c != '/') continue;
		*s = 0;
		if (mkdir(p, 0755) && errno != EEXIST) {
			fprintf(stderr, "tl-launch: warning: cannot create %s: %s\n", p, strerror(errno));
			break;
		}
		/* never build through a symlink the image shipped: each component must be a real directory */
		struct stat st;
		if (lstat(p, &st) || !S_ISDIR(st.st_mode)) {
			fprintf(stderr, "tl-launch: warning: not creating %s: %s is not a plain directory\n", path, p);
			break;
		}
		*s = c;
		if (!c) break;
	}
	free(p);
}

static void enforce(int abi)
{
	if (abi < 1) die("Landlock unavailable (version query returned %d: %s)", abi, strerror(errno));
	struct tl_ruleset_attr attr = { 0 };
	attr.handled_access_fs = fs_handled_for_abi(abi);
	if (abi >= 4) attr.handled_access_net = NET_CONNECT_TCP;
	if (abi >= 6) attr.scoped = SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL;
	int rs = (int)syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr), 0);
	if (rs < 0) die("landlock_create_ruleset: %s", strerror(errno));

	for (size_t i = 0; i < nrules; i++)
		if (rules[i].kind == R_MKDIR) make_dirs(rules[i].path);

	for (size_t i = 0; i < nrules; i++) {
		struct rule *r = &rules[i];
		if (r->kind == R_MKDIR) continue;
		if (r->kind == R_CONNECT) {
			if (abi < 4) {
				fprintf(stderr, "tl-launch: warning: abi %d cannot restrict TCP connect; 'connect %u' not enforced\n", abi, r->port);
				continue;
			}
			struct tl_net_port_attr np = { NET_CONNECT_TCP, r->port };
			if (syscall(__NR_landlock_add_rule, rs, TL_RULE_NET_PORT, &np, 0))
				die("add_rule connect %u: %s", r->port, strerror(errno));
			continue;
		}
		int fd = open(r->path, O_PATH | O_CLOEXEC); /* follows symlinks: rule applies to the real file */
		if (fd < 0) {
			fprintf(stderr, "tl-launch: warning: skipping rule, cannot open %s: %s\n", r->path, strerror(errno));
			continue;
		}
		struct stat st;
		if (fstat(fd, &st)) die("fstat %s: %s", r->path, strerror(errno));
		int isdir = S_ISDIR(st.st_mode);
		uint64_t acc;
		switch (r->kind) {
		case R_READ: acc = FS_READ_FILE | FS_READ_DIR; break;
		case R_READFILE: acc = FS_READ_FILE; break;
		case R_LISTDIR: acc = FS_READ_DIR; break;
		case R_EXEC: acc = FS_EXECUTE | FS_READ_FILE; break; /* ELF exec needs read on binary and ld.so (verified) */
		default: /* R_WRITE */
			acc = FS_WRITE_FILE | FS_TRUNCATE | FS_IOCTL_DEV;
			if (isdir)
				acc |= FS_REMOVE_DIR | FS_REMOVE_FILE | FS_MAKE_CHAR | FS_MAKE_DIR | FS_MAKE_REG |
				       FS_MAKE_SOCK | FS_MAKE_FIFO | FS_MAKE_BLOCK | FS_MAKE_SYM | FS_REFER;
			break;
		}
		if (!isdir) acc &= FS_FILE_RIGHTS;
		acc &= attr.handled_access_fs; /* drop rights this kernel does not know */
		if (!acc) {
			close(fd);
			continue;
		}
		struct tl_path_beneath_attr pb = { acc, fd };
		if (syscall(__NR_landlock_add_rule, rs, TL_RULE_PATH_BENEATH, &pb, 0))
			die("add_rule %s: %s", r->path, strerror(errno));
		close(fd);
	}

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) die("prctl(NO_NEW_PRIVS): %s", strerror(errno));
	if (syscall(__NR_landlock_restrict_self, rs, 0)) die("landlock_restrict_self: %s", strerror(errno));
	close(rs);
}

/* ---- exec ---- */

extern char **environ;

int main(int argc, char **argv)
{
	if (argc < 5 || strcmp(argv[1], "--rules") || strcmp(argv[3], "--")) {
		fputs("usage: tl-launch --rules FILE -- CMD [ARGS...]\n", stderr);
		return EXIT_FAIL_CLOSED;
	}
	const char *rulesfile = argv[2];
	char **cmd = &argv[4];

	parse_rules(rulesfile);
	int abi = abi_version();

	/* Environment: keep only allow-listed names, copied from the original environ. */
	char **newenv = xrealloc(NULL, (nenv + 1) * sizeof(char *));
	size_t kept = 0;
	for (size_t i = 0; i < nenv; i++) {
		size_t nl = strlen(envkeep[i]);
		for (char **e = environ; e && *e; e++) {
			if (!strncmp(*e, envkeep[i], nl) && (*e)[nl] == '=') {
				newenv[kept++] = *e;
				break;
			}
		}
	}
	newenv[kept] = NULL;
	const char *origpath = getenv("PATH"); /* original PATH, used for command lookup only */
	char *pathcopy = strdup(origpath ? origpath : "/usr/local/bin:/usr/bin:/bin");

	fprintf(stderr, "tl-launch: mode=%s abi=%d rules=%zu env_kept=%zu\n",
		audit_mode ? "audit" : "enforce", abi, nrules, kept);

	if (!audit_mode) enforce(abi);

	if (strchr(cmd[0], '/')) {
		execve(cmd[0], cmd, newenv);
	} else {
		int err = ENOENT;
		for (char *save, *d = strtok_r(pathcopy, ":", &save); d; d = strtok_r(NULL, ":", &save)) {
			char buf[4096];
			snprintf(buf, sizeof buf, "%s/%s", *d ? d : ".", cmd[0]);
			execve(buf, cmd, newenv);
			if (errno != ENOENT && errno != ENOTDIR) err = errno;
		}
		errno = err;
	}
	fprintf(stderr, "tl-launch: exec %s failed: %s\n", cmd[0], strerror(errno));
	return errno == ENOENT ? EXIT_NOTFOUND : EXIT_FAIL_CLOSED;
}
