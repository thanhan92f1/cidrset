/*
 * cidrmatch - print input lines whose address falls inside any of the given
 * CIDR blocks (grep-like).
 *
 * SPDX-License-Identifier: MIT
 */
#include <cidrset/cidrset.h>

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EXIT_MATCH 0
#define EXIT_NOMATCH 1
#define EXIT_TROUBLE 2

struct options {
    int invert;
    int count;
    int print_prefix;
    int aggregate;
    unsigned parse_flags;
    unsigned long field; /* 0 = whole line */
    char delim;          /* '\0' = runs of blanks */
};

struct line_buf {
    char *data;
    size_t cap;
};

static const char usage_text[] =
    "Usage: cidrmatch [OPTIONS] -f BLOCKS [FILE...]\n"
    "Print lines of FILE (or standard input) whose address is inside any of\n"
    "the CIDR blocks.\n"
    "\n"
    "Blocks:\n"
    "  -f FILE   read blocks from FILE, one per line ('#' starts a comment,\n"
    "            text after the first field is ignored); '-' is stdin\n"
    "  -b CIDR   add a single block (repeatable)\n"
    "  -L        lenient: accept blocks with host bits set (192.0.2.1/24)\n"
    "  -A        print the aggregated block list and exit\n"
    "\n"
    "Matching:\n"
    "  -k N      take the address from field N (default 1; 0 = whole line)\n"
    "  -d C      fields are separated by character C (default: blanks)\n"
    "  -v        select lines that do NOT match\n"
    "  -c        print only the number of selected lines\n"
    "  -p        prefix each selected line with the matched block and a tab\n"
    "\n"
    "  -h        show this help\n"
    "  -V        show the version\n"
    "\n"
    "IPv4-mapped IPv6 (::ffff:192.0.2.1) is treated as IPv4 and a field in\n"
    "square brackets ([2001:db8::1]) is unwrapped. Exit status: 0 if a line\n"
    "was selected, 1 if none, 2 on error.\n";

static void die_usage(const char *msg, char opt)
{
    if (opt != '\0') {
        fprintf(stderr, "cidrmatch: %s -- '%c'\n", msg, opt);
    } else {
        fprintf(stderr, "cidrmatch: %s\n", msg);
    }
    fputs("Try 'cidrmatch -h' for more information.\n", stderr);
}

/* Reads one line without its line terminator ("\n" or "\r\n").
 * Returns 1 for a line, 0 at end of input, -1 on error. */
static int read_line(FILE *fp, struct line_buf *lb, size_t *len_out)
{
    size_t len = 0;

    if (lb->cap == 0u) {
        lb->data = (char *)malloc(256);
        if (lb->data == NULL) {
            return -1;
        }
        lb->cap = 256;
    }
    for (;;) {
        if (fgets(lb->data + len, (int)(lb->cap - len), fp) == NULL) {
            if (ferror(fp)) {
                return -1;
            }
            if (len == 0u) {
                return 0;
            }
            break;
        }
        len += strlen(lb->data + len);
        if (len > 0u && lb->data[len - 1u] == '\n') {
            break;
        }
        if (len + 1u == lb->cap) {
            char *bigger;
            if (lb->cap > (size_t)INT_MAX / 2u) {
                errno = ERANGE;
                return -1;
            }
            bigger = (char *)realloc(lb->data, lb->cap * 2u);
            if (bigger == NULL) {
                return -1;
            }
            lb->data = bigger;
            lb->cap *= 2u;
        }
    }
    while (len > 0u &&
           (lb->data[len - 1u] == '\n' || lb->data[len - 1u] == '\r')) {
        len--;
    }
    lb->data[len] = '\0';
    *len_out = len;
    return 1;
}

static int is_blank(char c)
{
    return c == ' ' || c == '\t';
}

/* Locates field `field` (1-based; 0 = whole line). */
static int get_field(const char *line, size_t len, unsigned long field,
                     char delim, const char **start, size_t *flen)
{
    size_t i = 0;
    unsigned long cur = 1;

    if (field == 0u) {
        *start = line;
        *flen = len;
        return 1;
    }
    if (delim == '\0') {
        for (;;) {
            size_t s;
            while (i < len && is_blank(line[i])) {
                i++;
            }
            if (i >= len) {
                return 0;
            }
            s = i;
            while (i < len && !is_blank(line[i])) {
                i++;
            }
            if (cur == field) {
                *start = line + s;
                *flen = i - s;
                return 1;
            }
            cur++;
        }
    } else {
        size_t s = 0;
        for (i = 0; i <= len; i++) {
            if (i == len || line[i] == delim) {
                if (cur == field) {
                    *start = line + s;
                    *flen = i - s;
                    return 1;
                }
                cur++;
                s = i + 1u;
            }
        }
    }
    return 0;
}

/* Strips blanks and one pair of surrounding square brackets. */
static void trim_field(const char **start, size_t *len)
{
    const char *s = *start;
    size_t n = *len;

    while (n > 0u && is_blank(s[0])) {
        s++;
        n--;
    }
    while (n > 0u && is_blank(s[n - 1u])) {
        n--;
    }
    if (n >= 2u && s[0] == '[' && s[n - 1u] == ']') {
        s++;
        n -= 2u;
    }
    *start = s;
    *len = n;
}

static int add_block(cidr_set *set, const char *text, size_t len,
                     unsigned flags, const char *where, unsigned long lineno)
{
    cidr_prefix p;
    int rc = cidr_prefix_parse(text, len, &p, flags | CIDR_PARSE_V4MAPPED);

    if (rc == CIDR_OK) {
        rc = cidr_set_insert(set, &p, 0);
        if (rc == CIDR_REPLACED) {
            rc = CIDR_OK;
        }
    }
    if (rc != CIDR_OK) {
        if (where != NULL) {
            fprintf(stderr, "cidrmatch: %s:%lu: %s: '%.*s'\n", where, lineno,
                    cidr_strerror(rc), (int)len, text);
        } else {
            fprintf(stderr, "cidrmatch: %s: '%.*s'\n", cidr_strerror(rc),
                    (int)len, text);
        }
        return -1;
    }
    return 0;
}

static int load_blocks(cidr_set *set, const char *path, unsigned flags,
                       struct line_buf *lb)
{
    int use_stdin = strcmp(path, "-") == 0;
    FILE *fp = use_stdin ? stdin : fopen(path, "r");
    unsigned long lineno = 0;
    size_t len = 0;
    int status = 0;
    int rc;

    if (fp == NULL) {
        fprintf(stderr, "cidrmatch: %s: %s\n", path, strerror(errno));
        return -1;
    }
    while ((rc = read_line(fp, lb, &len)) == 1) {
        const char *s = lb->data;
        char *hash = strchr(lb->data, '#');
        size_t n;

        lineno++;
        if (hash != NULL) {
            *hash = '\0';
            len = (size_t)(hash - lb->data);
        }
        if (!get_field(s, len, 1, '\0', &s, &n)) {
            continue; /* blank or comment-only line */
        }
        if (add_block(set, s, n, flags, path, lineno) != 0) {
            status = -1;
            break;
        }
    }
    if (rc < 0) {
        fprintf(stderr, "cidrmatch: %s: read error\n", path);
        status = -1;
    }
    if (!use_stdin) {
        fclose(fp);
    }
    return status;
}

static int print_block(const cidr_prefix *p, uintptr_t value, void *ctx)
{
    char buf[CIDR_PREFIX_STRLEN];

    (void)value;
    (void)ctx;
    if (cidr_prefix_format(p, buf, sizeof buf) > 0u) {
        puts(buf);
    }
    return 0;
}

static int match_stream(FILE *fp, const char *name, const cidr_set *set,
                        const struct options *o, struct line_buf *lb,
                        unsigned long long *selected)
{
    size_t len = 0;
    int rc;
    cidr_prefix m;

    memset(&m, 0, sizeof m);

    while ((rc = read_line(fp, lb, &len)) == 1) {
        const char *field = NULL;
        size_t flen = 0;
        int matched = 0;

        if (get_field(lb->data, len, o->field, o->delim, &field, &flen)) {
            cidr_addr a;
            trim_field(&field, &flen);
            if (cidr_addr_parse(field, flen, &a, CIDR_PARSE_V4MAPPED) ==
                CIDR_OK) {
                matched = cidr_set_lookup(set, &a, &m, NULL) == 1;
            }
        }
        if (matched == o->invert) {
            continue;
        }
        (*selected)++;
        if (o->count) {
            continue;
        }
        if (o->print_prefix && matched) {
            char buf[CIDR_PREFIX_STRLEN];
            if (cidr_prefix_format(&m, buf, sizeof buf) > 0u) {
                fputs(buf, stdout);
            }
            putchar('\t');
        } else if (o->print_prefix) {
            putchar('\t');
        }
        fwrite(lb->data, 1, len, stdout);
        putchar('\n');
    }
    if (rc < 0) {
        fprintf(stderr, "cidrmatch: %s: read error\n", name);
        return -1;
    }
    return 0;
}

static int parse_field_number(const char *s, unsigned long *out)
{
    unsigned long v = 0;
    size_t i;

    if (s[0] == '\0') {
        return -1;
    }
    for (i = 0; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9' || v > 1000000ul) {
            return -1;
        }
        v = v * 10u + (unsigned long)(s[i] - '0');
    }
    *out = v;
    return 0;
}

int main(int argc, char **argv)
{
    struct options o;
    struct line_buf lb;
    const char **block_files;
    const char **block_args;
    int nfiles = 0;
    int nargs = 0;
    int i;
    int status = EXIT_NOMATCH;
    int trouble = 0;
    int stdin_used_for_blocks = 0;
    unsigned long long selected = 0;
    cidr_set *set;

    memset(&o, 0, sizeof o);
    memset(&lb, 0, sizeof lb);
    o.field = 1;

    block_files = (const char **)calloc((size_t)argc + 1u, sizeof *block_files);
    block_args = (const char **)calloc((size_t)argc + 1u, sizeof *block_args);
    set = cidr_set_new();
    if (block_files == NULL || block_args == NULL || set == NULL) {
        fputs("cidrmatch: out of memory\n", stderr);
        status = EXIT_TROUBLE;
        goto done;
    }

    for (i = 1; i < argc; i++) {
        const char *arg = argv[i];
        int j;
        int took_value = 0;

        if (arg[0] != '-' || arg[1] == '\0') {
            break;
        }
        if (strcmp(arg, "--") == 0) {
            i++;
            break;
        }
        if (strcmp(arg, "--help") == 0) {
            fputs(usage_text, stdout);
            status = EXIT_MATCH;
            goto done;
        }
        if (strcmp(arg, "--version") == 0) {
            printf("cidrmatch %s\n", cidr_version());
            status = EXIT_MATCH;
            goto done;
        }
        for (j = 1; arg[j] != '\0' && !took_value; j++) {
            char c = arg[j];
            const char *value;

            switch (c) {
            case 'v':
                o.invert = 1;
                continue;
            case 'c':
                o.count = 1;
                continue;
            case 'p':
                o.print_prefix = 1;
                continue;
            case 'L':
                o.parse_flags |= CIDR_PARSE_LENIENT;
                continue;
            case 'A':
                o.aggregate = 1;
                continue;
            case 'h':
                fputs(usage_text, stdout);
                status = EXIT_MATCH;
                goto done;
            case 'V':
                printf("cidrmatch %s\n", cidr_version());
                status = EXIT_MATCH;
                goto done;
            case 'f':
            case 'b':
            case 'k':
            case 'd':
                break;
            default:
                die_usage("invalid option", c);
                status = EXIT_TROUBLE;
                goto done;
            }
            /* Options taking a value: "-fFILE" or "-f FILE". */
            if (arg[j + 1] != '\0') {
                value = arg + j + 1;
            } else if (i + 1 < argc) {
                i++;
                value = argv[i];
            } else {
                die_usage("option requires an argument", c);
                status = EXIT_TROUBLE;
                goto done;
            }
            took_value = 1;
            if (c == 'f') {
                block_files[nfiles++] = value;
            } else if (c == 'b') {
                block_args[nargs++] = value;
            } else if (c == 'k') {
                if (parse_field_number(value, &o.field) != 0) {
                    die_usage("invalid field number", c);
                    status = EXIT_TROUBLE;
                    goto done;
                }
            } else if (strcmp(value, "\\t") == 0) {
                o.delim = '\t';
            } else if (strlen(value) == 1u) {
                o.delim = value[0];
            } else {
                die_usage("delimiter must be a single character", c);
                status = EXIT_TROUBLE;
                goto done;
            }
        }
    }

    if (nfiles == 0 && nargs == 0) {
        die_usage("no blocks given (use -f FILE or -b CIDR)", '\0');
        status = EXIT_TROUBLE;
        goto done;
    }

    for (int k = 0; k < nfiles; k++) {
        if (strcmp(block_files[k], "-") == 0) {
            stdin_used_for_blocks = 1;
        }
        if (load_blocks(set, block_files[k], o.parse_flags, &lb) != 0) {
            trouble = 1;
        }
    }
    for (int k = 0; k < nargs; k++) {
        if (add_block(set, block_args[k], strlen(block_args[k]),
                      o.parse_flags, NULL, 0) != 0) {
            trouble = 1;
        }
    }
    if (trouble) {
        status = EXIT_TROUBLE;
        goto done;
    }

    if (o.aggregate) {
        if (cidr_set_aggregate(set) != CIDR_OK) {
            fputs("cidrmatch: out of memory\n", stderr);
            status = EXIT_TROUBLE;
            goto done;
        }
        (void)cidr_set_walk(set, print_block, NULL);
        status = EXIT_MATCH;
        goto done;
    }

    if (i >= argc) {
        if (stdin_used_for_blocks) {
            die_usage("standard input already used for blocks", '\0');
            status = EXIT_TROUBLE;
            goto done;
        }
        if (match_stream(stdin, "(standard input)", set, &o, &lb,
                         &selected) != 0) {
            trouble = 1;
        }
    }
    for (; i < argc; i++) {
        const char *path = argv[i];
        int use_stdin = strcmp(path, "-") == 0;
        FILE *fp = use_stdin ? stdin : fopen(path, "r");

        if (fp == NULL) {
            fprintf(stderr, "cidrmatch: %s: %s\n", path, strerror(errno));
            trouble = 1;
            continue;
        }
        if (match_stream(fp, use_stdin ? "(standard input)" : path, set, &o,
                         &lb, &selected) != 0) {
            trouble = 1;
        }
        if (!use_stdin) {
            fclose(fp);
        }
    }
    if (o.count) {
        printf("%llu\n", selected);
    }
    if (fflush(stdout) != 0) {
        trouble = 1;
    }
    if (trouble) {
        status = EXIT_TROUBLE;
    } else {
        status = selected > 0u ? EXIT_MATCH : EXIT_NOMATCH;
    }

done:
    cidr_set_free(set);
    free(lb.data);
    free((void *)block_files);
    free((void *)block_args);
    return status;
}
