// SPDX-License-Identifier: GPL-2.0
/*
 * syn_monitor.c - userspace controller and rate calculator for
 *                 syn-rate-monitor.
 *
 * BIG PICTURE
 * -----------
 * The XDP program (xdp_prog_kern.c) only increments per-CPU counters in
 * `syn_count_map`. This process does everything else:
 *
 *   1. Load and attach the XDP program to one interface (`-d <ifname>`).
 *   2. Find `syn_count_map` in the loaded BPF object and validate its
 *      metadata against struct syn_key/syn_count and SYN_MAP_MAX_ENTRIES.
 *   3. Take a baseline snapshot of every source's cumulative SYN count.
 *   4. Every interval (default 1 s), take another snapshot, sum per-CPU
 *      values for each source, compute delta = current - previous, and
 *      rate = delta / actual elapsed time.
 *   5. Sort sources by rate and print a summary plus every source above
 *      `--threshold` (and, with `-v`, sources at or below it as `ok`).
 *   6. On Ctrl-C/SIGTERM, stop sampling and detach the XDP program cleanly.
 *
 * The snapshot structures are kept sorted by key so that each interval's
 * lookup of the previous count is a binary search instead of a hash/linear
 * scan. The previous and current snapshot objects are swapped each interval
 * to reuse allocations.
 *
 * DATA FLOW
 * ---------
 *   raw SYN -> XDP map (cumulative per CPU) -> snapshot -> sorted samples
 *           -> delta/rate -> rate_list (sorted by rate) -> terminal rows
 */
#define _GNU_SOURCE

/*
 * Standard headers:
 *   arpa/inet.h   inet_ntop for printing IPv4/IPv6 addresses
 *   errno.h       errno handling for map and file APIs
 *   getopt.h      long/short command-line parsing
 *   linux/bpf.h   BPF map type/update flags used by the expected metadata
 *   net/if.h      if_nametoindex for resolving -d
 *   signal.h      SIGINT/SIGTERM handling and sig_atomic_t stop flag
 *   time.h        CLOCK_MONOTONIC interval timing
 *
 * libbpf/libxdp headers:
 *   bpf/bpf.h               map lookup/iteration APIs (bpf_map_*)
 *   bpf/libbpf.h            libbpf_num_possible_cpus, object/map APIs
 *   xdp/libxdp.h            xdp_program attach/detach/close and errors
 *
 * Project headers:
 *   ../common/common_defines.h        struct config / exit codes
 *   ../common/common_user_bpf_xdp.h   load_bpf_and_xdp_attach, do_unload,
 *                                     check_map_fd_info helpers
 *   common_kern_user.h                shared map key/value and constants
 */
#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <linux/bpf.h>
#include <net/if.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <xdp/libxdp.h>

#include "../common/common_defines.h"
#include "../common/common_user_bpf_xdp.h"
#include "common_kern_user.h"

/*
 * Timing conversion constant. `struct timespec` from clock_gettime() and
 * nanosleep() uses seconds + nanoseconds; monitor loops use 64-bit ns to
 * avoid floating-point rounding in deadlines.
 */
#define NANOSECONDS_PER_SECOND 1000000000ULL

/*
 * SECTION: monitor configuration
 * ------------------------------
 * `cfg` holds the common loader/unloader options (interface, filename,
 * program section, attach mode, unload flags). The three fields after it are
 * monitor-specific:
 *   interval        seconds between map snapshots (must be > 0)
 *   threshold       SYN/s value above which a source is SUSPICIOUS
 *   verbose_sources print `ok` rows as well as `SUSPICIOUS` rows
 *   quiet           suppress banner, baseline line and interval summary
 *
 * EXPERIMENT: change the defaults here if you always want a different
 * interval/threshold, or adjust the parsing limits in main().
 */
struct monitor_opts {
	struct config cfg;
	double interval;
	double threshold;
	bool verbose_sources;
	bool quiet;
};

/*
 * SECTION: snapshot data structures
 * ---------------------------------
 * A snapshot is a list of `source_sample` entries: one per map key at the
 * time of sampling, holding the SUM over all CPUs of its cumulative counter.
 * The list is sorted by syn_key after collection so previous values can be
 * found by binary search.
 *
 * `rate_entry` is one active source in a reporting interval after computing
 * its delta and rate. `rate_list` is sorted by descending rate for printing.
 *
 * The dynamic arrays grow by doubling in sample_set_add/rate_list_add. This
 * lets the monitor handle any number of active sources up to the map's max
 * entries without fixing a compile-time array size.
 */
struct source_sample {
	struct syn_key key;
	__u64 packets;
};

struct sample_set {
	struct source_sample *items;
	size_t count;
	size_t cap;
};

struct rate_entry {
	struct syn_key key;
	__u64 packets;
	double rate;
};

struct rate_list {
	struct rate_entry *items;
	size_t count;
	size_t cap;
};

/*
 * Signal flag set by handle_signal() and polled by the sleep loop / main
 * loop. sig_atomic_t is the C type guaranteed safe to assign in a signal
 * handler; `volatile` prevents the compiler from caching it in a register.
 */
static volatile sig_atomic_t stop_requested;

/*
 * SECTION: signal handling
 * ------------------------
 * SIGINT (Ctrl-C) and SIGTERM are converted into a flag instead of exiting
 * immediately from inside the handler. The main loop notices the flag, stops
 * sleeping, and falls through to the cleanup path that detaches the XDP
 * program and frees buffers. The signal number itself is not needed.
 */
static void handle_signal(int sig)
{
	(void)sig;
	stop_requested = 1;
}

/*
 * SECTION: usage text
 * -------------------
 * Printed for `-h` on stdout and for argument errors on stderr. Keep this in
 * sync with the option table in main() and with README.md if you add options.
 */
static void usage(FILE *stream, const char *prog)
{
	fprintf(stream,
		"Usage: %s -d <ifname> [options]\n"
		"\n"
		"XDP per-source TCP SYN rate monitor. The kernel program counts\n"
		"SYNs in a per-CPU hash map; this process samples the map, computes\n"
		"per-source rates, and prints sources above the threshold.\n"
		"\n"
		"Required:\n"
		"  -d, --dev <ifname>         Attach XDP and monitor this interface\n"
		"\n"
		"Options:\n"
		"  -i, --interval <seconds>   Sampling interval (default: 1.0)\n"
		"  -t, --threshold <SYN/s>    Alert when rate > threshold (default: 100)\n"
		"  -v, --verbose              Also print sources below the threshold\n"
		"  -q, --quiet                Suppress banner and per-interval summary\n"
		"  -f, --filename <file>      BPF ELF file (default: xdp_prog_kern.o)\n"
		"  -p, --progname <name>      Program section (default: xdp_syn_monitor)\n"
		"  -S, --skb-mode             Attach in generic/SKB mode\n"
		"  -N, --native-mode          Attach in native/driver mode\n"
		"  -A, --auto-mode            Auto-select attach mode (default)\n"
		"  -U, --unload <id>          Unload the XDP program with this ID\n"
		"      --unload-all           Unload all XDP programs from --dev\n"
		"  -h, --help                 Show this help\n",
		prog);
}

/*
 * SECTION: numeric option parsing
 * -------------------------------
 * parse_double_option() parses interval/threshold with strtod and rejects:
 *   - empty/non-numeric strings or trailing junk (`*end != '\0'`),
 *   - NaN and negative values (`!(val >= 0.0)` is true for NaN),
 *   - zero when not explicitly allowed (interval must be > 0).
 * strtod accepts infinity; the interval is later bounded by 86400 s and
 * threshold infinity is harmless (nothing would be flagged).
 */
static int parse_double_option(const char *name, const char *arg,
			       bool allow_zero, double *out)
{
	char *end = NULL;
	double val;

	errno = 0;
	val = strtod(arg, &end);
	if (errno || end == arg || *end != '\0' || !(val >= 0.0)) {
		fprintf(stderr, "ERR: invalid %s value: '%s'\n", name, arg);
		return -1;
	}
	if (!allow_zero && !(val > 0.0)) {
		fprintf(stderr, "ERR: %s must be greater than zero\n", name);
		return -1;
	}
	*out = val;
	return 0;
}

/*
 * parse_u32_option() is used for the XDP program ID passed to `-U`. Base 0
 * lets the user write decimal, hex (0x...) or octal; the value must fit in
 * 32 bits. Trailing characters and overflow are rejected.
 */
static int parse_u32_option(const char *name, const char *arg, __u32 *out)
{
	char *end = NULL;
	unsigned long val;

	errno = 0;
	val = strtoul(arg, &end, 0);
	if (errno || end == arg || *end != '\0' || val > UINT32_MAX) {
		fprintf(stderr, "ERR: invalid %s value: '%s'\n", name, arg);
		return -1;
	}
	*out = (__u32)val;
	return 0;
}

/*
 * SECTION: monotonic timing
 * -------------------------
 * CLOCK_MONOTONIC never jumps when wall-clock time is adjusted, so it is the
 * right clock for measuring elapsed intervals. Return nanoseconds as u64.
 */
static __u64 monotonic_ns(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		perror("ERR: clock_gettime");
		exit(EXIT_FAILURE);
	}
	return (__u64)ts.tv_sec * NANOSECONDS_PER_SECOND + (__u64)ts.tv_nsec;
}

/*
 * Sleep until an absolute monotonic deadline, waking early if a signal sets
 * stop_requested. nanosleep() may return EINTR when a signal arrives; the
 * loop simply checks the flag and recomputes remaining time until either the
 * deadline passes or the user asked to stop.
 *
 * Deadlines are absolute (chosen by the caller as previous snapshot time +
 * interval), so processing/printing time does not slowly lengthen the sampling
 * period.
 */
static void sleep_until(__u64 deadline_ns)
{
	while (!stop_requested) {
		__u64 now = monotonic_ns();
		__u64 remaining;
		struct timespec req;

		if (now >= deadline_ns)
			break;

		remaining = deadline_ns - now;
		req.tv_sec = (time_t)(remaining / NANOSECONDS_PER_SECOND);
		req.tv_nsec = (long)(remaining % NANOSECONDS_PER_SECOND);

		if (nanosleep(&req, NULL) == -1 && errno != EINTR) {
			perror("ERR: nanosleep");
			break;
		}
	}
}

/*
 * SECTION: key ordering and snapshot sorting
 * ------------------------------------------
 * `syn_key_compare` defines a total order over keys: family first (IPv4=4
 * before IPv6=6), then the raw 16 address bytes with memcmp (IPv4 keys have
 * zeroed upper bytes). This ordering is used both to sort snapshots and to
 * binary-search a key in the sorted previous snapshot.
 *
 * `source_sample_compare` sorts snapshot items by key.
 * `rate_entry_compare` sorts report rows by descending rate, then by key for
 * deterministic output when two sources have the same rate.
 */
static int syn_key_compare(const struct syn_key *a, const struct syn_key *b)
{
	if (a->family != b->family)
		return a->family < b->family ? -1 : 1;
	return memcmp(a->addr, b->addr, sizeof(a->addr));
}

static int source_sample_compare(const void *pa, const void *pb)
{
	const struct source_sample *a = pa;
	const struct source_sample *b = pb;

	return syn_key_compare(&a->key, &b->key);
}

/* Comparator for qsort(): higher rate first, then key order for ties. */
static int rate_entry_compare(const void *pa, const void *pb)
{
	const struct rate_entry *a = pa;
	const struct rate_entry *b = pb;

	if (a->rate < b->rate)
		return 1;
	if (a->rate > b->rate)
		return -1;
	return syn_key_compare(&a->key, &b->key);
}

/*
 * Sorts a snapshot in place after collection. Keeping snapshots key-sorted is
 * what allows calculate_rates() to use sample_set_find()'s binary search.
 */
static void sort_samples(struct sample_set *set)
{
	if (set->count > 1)
		qsort(set->items, set->count, sizeof(set->items[0]),
		      source_sample_compare);
}

/*
 * SECTION: dynamic list helpers
 * -----------------------------
 * sample_set_add() appends one snapshot entry, growing the backing array by
 * doubling from 128 when full. rate_list_add() does the same for report rows,
 * starting at 64. Relies on realloc; returns -1 on allocation failure so the
 * caller can abort cleanly.
 */
static int sample_set_add(struct sample_set *set, const struct syn_key *key,
			  __u64 packets)
{
	if (set->count == set->cap) {
		size_t new_cap = set->cap ? set->cap * 2 : 128;
		struct source_sample *new_items;

		new_items = realloc(set->items,
				    new_cap * sizeof(*new_items));
		if (!new_items)
			return -1;
		set->items = new_items;
		set->cap = new_cap;
	}

	set->items[set->count].key = *key;
	set->items[set->count].packets = packets;
	set->count++;
	return 0;
}

/* Dynamic append helper for report rows (same doubling growth strategy). */
static int rate_list_add(struct rate_list *list, const struct syn_key *key,
			 __u64 packets, double rate)
{
	if (list->count == list->cap) {
		size_t new_cap = list->cap ? list->cap * 2 : 64;
		struct rate_entry *new_items;

		new_items = realloc(list->items,
				    new_cap * sizeof(*new_items));
		if (!new_items)
			return -1;
		list->items = new_items;
		list->cap = new_cap;
	}

	list->items[list->count].key = *key;
	list->items[list->count].packets = packets;
	list->items[list->count].rate = rate;
	list->count++;
	return 0;
}

/*
 * Binary search for a key in a sorted snapshot. Returns the cumulative packet
 * count for that source, or 0 if the key was not present in the previous
 * snapshot (new source, or old entry disappeared and was recreated).
 */
static __u64 sample_set_find(const struct sample_set *set,
			     const struct syn_key *key)
{
	size_t lo = 0;
	size_t hi = set->count;

	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		int cmp = syn_key_compare(&set->items[mid].key, key);

		if (cmp < 0)
			lo = mid + 1;
		else if (cmp > 0)
			hi = mid;
		else
			return set->items[mid].packets;
	}

	return 0;
}

/*
 * SECTION: snapshot collection from the BPF map
 * ---------------------------------------------
 * WHAT
 *   Walk every key in syn_count_map, read its per-CPU values, sum them into
 *   one cumulative count, and append (key, total) to `set`.
 *
 * HOW
 *   bpf_map_get_next_key(fd, prev_key, next_key) returns the next key after
 *   prev_key, or NULL as prev_key to start at the first key. It returns -1/
 *   ENOENT when there are no more keys; that is the normal loop termination.
 *   The previous key is copied forward so iteration works even if the key
 *   set changes between calls.
 *
 * PER-CPU VALUES
 *   bpf_map_lookup_elem() on a per-CPU map writes one value per POSSIBLE CPU
 *   into the caller's buffer, each padded to `stride` bytes (rounded up to
 *   8 bytes by the caller). The buffer is zeroed before each lookup so CPUs
 *   that were not online or have no value contribute zero. `nr_cpus` comes
 *   from libbpf_num_possible_cpus() in main(), not from sysconf online CPUs.
 *
 * NOTE
 *   If a key disappears between get_next_key() and lookup_elem(), lookup
 *   returns ENOENT; we skip that key and continue with it as the previous key.
 *   No keys are deleted by the XDP program, so this is only defensive.
 */
static int collect_snapshot(int map_fd, struct sample_set *set,
			    void *pcpu_values, int nr_cpus, size_t stride)
{
	struct syn_key prev_key;
	struct syn_key next_key;
	bool have_prev = false;

	/* Reset the snapshot list to empty while keeping its capacity. */
	set->count = 0;

	for (;;) {
		int i;
		__u64 total = 0;

		/* Advance the map iterator; ENOENT means end of iteration. */
		if (bpf_map_get_next_key(map_fd,
					 have_prev ? &prev_key : NULL,
					 &next_key) != 0) {
			if (errno == ENOENT)
				return 0;
			fprintf(stderr, "ERR: bpf_map_get_next_key: %s\n",
				strerror(errno));
			return -1;
		}

		/* Zero the per-CPU buffer so skipped CPU slots read as 0. */
		memset(pcpu_values, 0, (size_t)nr_cpus * stride);
		if (bpf_map_lookup_elem(map_fd, &next_key, pcpu_values) != 0) {
			if (errno == ENOENT) {
				prev_key = next_key;
				have_prev = true;
				continue;
			}
			fprintf(stderr, "ERR: bpf_map_lookup_elem: %s\n",
				strerror(errno));
			return -1;
		}

		/*
		 * For a per-CPU map, the buffer layout is an array of nr_cpus
		 * values with `stride` bytes between consecutive CPU slots.
		 * Sum the `syn_packets` field from every CPU slot to get the
		 * source's total cumulative SYN count.
		 */
		for (i = 0; i < nr_cpus; i++) {
			const char *base = pcpu_values;
			const struct syn_count *value =
				(const void *)(base + (size_t)i * stride);

			total += value->syn_packets;
		}

		if (sample_set_add(set, &next_key, total) != 0) {
			fprintf(stderr, "ERR: out of memory\n");
			return -1;
		}

		prev_key = next_key;
		have_prev = true;
	}
}

/*
 * SECTION: address formatting
 * ---------------------------
 * Convert the raw bytes in syn_key.addr to a printable string. The family
 * field selects IPv4 (4-byte in_addr) or IPv6 (16-byte in6_addr). `buf` must
 * be at least INET6_ADDRSTRLEN (46) bytes for the longest IPv6 form. Unknown
 * family values are printed with their number rather than crashing.
 */
static void format_source(const struct syn_key *key, char *buf, size_t len)
{
	if (key->family == SYN_FAMILY_IPV4) {
		struct in_addr addr;

		memcpy(&addr, key->addr, sizeof(addr));
		if (!inet_ntop(AF_INET, &addr, buf, (socklen_t)len))
			snprintf(buf, len, "IPv4-unprintable");
	} else if (key->family == SYN_FAMILY_IPV6) {
		struct in6_addr addr;

		memcpy(&addr, key->addr, sizeof(addr));
		if (!inet_ntop(AF_INET6, &addr, buf, (socklen_t)len))
			snprintf(buf, len, "IPv6-unprintable");
	} else {
		snprintf(buf, len, "unknown-family-%u", key->family);
	}
}

/*
 * SECTION: delta and rate calculation
 * -----------------------------------
 * WHAT
 *   Compare the current snapshot (`cur`) with the previous snapshot (`prev`)
 *   and build the per-window `rates` list for sources that saw any traffic.
 *
 * FOR EACH SOURCE IN `cur`
 *   - Look up its cumulative count in `prev` (0 if new/missing).
 *   - If current >= previous, delta = current - previous.
 *     If current < previous, treat current as the delta (counter reset or
 *     entry deleted/recreated); this favors showing the new count rather
 *     than dropping it or underflowing an unsigned subtraction.
 *   - Skip zero-delta sources: they are not "active" in this window.
 *   - rate = delta / elapsed seconds (actual measured window length).
 *   - Add delta to the total packet count; increment `suspicious` when the
 *     rate is STRICTLY greater than `threshold`.
 *
 * The resulting list is sorted by rate descending so print_interval() shows
 * the busiest source first. Returns -1 only on allocation failure.
 */
static int calculate_rates(const struct sample_set *prev,
			   const struct sample_set *cur, double elapsed,
			   double threshold, struct rate_list *rates,
			   __u64 *total_packets, size_t *suspicious)
{
	size_t i;

	/* Reset the output list for this interval. */
	rates->count = 0;
	*total_packets = 0;
	*suspicious = 0;

	for (i = 0; i < cur->count; i++) {
		const struct source_sample *sample = &cur->items[i];
		__u64 prev_packets = sample_set_find(prev, &sample->key);
		__u64 delta;
		double rate;

		/* unsigned-safe delta, including reset/missing-entry case */
		if (sample->packets >= prev_packets)
			delta = sample->packets - prev_packets;
		else
			delta = sample->packets;

		/* A source with no new SYNs in this window is not reported. */
		if (!delta)
			continue;

		rate = (double)delta / elapsed;
		if (rate_list_add(rates, &sample->key, delta, rate) != 0) {
			fprintf(stderr, "ERR: out of memory\n");
			return -1;
		}

		*total_packets += delta;
		if (rate > threshold)
			(*suspicious)++;
	}

	/* Busiest source first; key comparison breaks ties deterministically. */
	if (rates->count > 1)
		qsort(rates->items, rates->count, sizeof(rates->items[0]),
		      rate_entry_compare);

	return 0;
}

/*
 * SECTION: per-interval report formatting
 * ---------------------------------------
 * Output format:
 *   - Unless quiet, one summary line with uptime, actual window length,
 *     total packets and aggregate rate, active source count, suspicious count.
 *   - One row per active source that should be displayed. A row is skipped if
 *     it is at/below threshold and verbose_sources (`-v`) is false. `-q`
 *     suppresses only the summary/banner, not source rows.
 *   - Each row shows verdict (`SUSPICIOUS` or `ok`), formatted address,
 *     packets in this window (delta, not cumulative), rate, and a marker for
 *     suspicious sources.
 *   - fflush(stdout) ensures output appears even when stdout is a pipe/file.
 */
static void print_interval(const struct rate_list *rates, double uptime,
			   double elapsed, __u64 total_packets,
			   size_t suspicious, double threshold,
			   bool verbose_sources, bool quiet)
{
	size_t i;

	/* Summary line: suppressed by -q, independent of source row output. */
	if (!quiet) {
		printf("[%8.3fs] window=%.3fs total=%llu (%0.2f SYN/s) "
		       "active=%zu suspicious=%zu\n",
		       uptime, elapsed, (unsigned long long)total_packets,
		       elapsed > 0.0 ? (double)total_packets / elapsed : 0.0,
		       rates->count, suspicious);
	}

	/* Rows are already sorted by descending rate. */
	for (i = 0; i < rates->count; i++) {
		const struct rate_entry *entry = &rates->items[i];
		bool is_suspicious = entry->rate > threshold;
		char addr[INET6_ADDRSTRLEN];

		/* Hide ok sources unless verbose; always show suspicious ones. */
		if (!is_suspicious && !verbose_sources)
			continue;

		format_source(&entry->key, addr, sizeof(addr));
		printf("  %-10s %-39s %8llu pkts %10.2f SYN/s%s\n",
		       is_suspicious ? "SUSPICIOUS" : "ok", addr,
		       (unsigned long long)entry->packets, entry->rate,
		       is_suspicious ? "  <-- SYN flood suspect" : "");
	}

	fflush(stdout);
}

/*
 * SECTION: cleanup - detach the XDP program
 * -----------------------------------------
 * Called from the `out:` cleanup path for both normal exit (Ctrl-C/SIGTERM)
 * and error exits after a successful load. `program` is NULL if loading never
 * succeeded, in which case there is nothing to do.
 *
 * xdp_program__is_attached() asks libxdp which attach mode is active on the
 * interface (native, SKB/generic, or UNSPEC if not attached). If attached, we
 * detach with that mode and free the libxdp program handle. Detach failures
 * are warnings: the process is already shutting down and the user can clear a
 * stale program with --unload-all.
 */
static void detach_program(struct xdp_program *program, struct config *cfg)
{
	enum xdp_attach_mode mode;
	int err;

	if (!program)
		return;

	mode = xdp_program__is_attached(program, cfg->ifindex);
	if (mode != XDP_MODE_UNSPEC) {
		err = xdp_program__detach(program, cfg->ifindex, mode, 0);
		if (err) {
			char errmsg[1024];

			libxdp_strerror(err, errmsg, sizeof(errmsg));
			fprintf(stderr,
				"WARN: could not detach XDP program from %s: %s\n",
				cfg->ifname, errmsg);
		}
	}

	xdp_program__close(program);
}

/*
 * SECTION: signal handler installation
 * ------------------------------------
 * Register handle_signal() for SIGINT (Ctrl-C) and SIGTERM. Stops the monitor
 * gracefully so the detach path in main() runs; without a handler SIGINT
 * would terminate the process immediately and could leave the XDP program
 * attached. The handler itself only sets stop_requested (async-signal-safe).
 */
static int install_signal_handlers(void)
{
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = handle_signal;
	sigemptyset(&sa.sa_mask);

	if (sigaction(SIGINT, &sa, NULL) != 0 ||
	    sigaction(SIGTERM, &sa, NULL) != 0) {
		perror("ERR: sigaction");
		return -1;
	}
	return 0;
}

/*
 * SECTION: main - parse options, load XDP, sample loop, cleanup
 * -------------------------------------------------------------
 * Program lifecycle:
 *   1. Set defaults and parse command line (including -h and unload modes).
 *   2. Validate interface, required -d, interval bounds and unload mode.
 *   3. Load and attach the XDP program via the shared libxdp helper.
 *   4. Find syn_count_map and verify its type/key/value/max_entries.
 *   5. Determine possible CPU count and allocate a per-CPU read buffer.
 *   6. Install signal handlers, print banner, capture baseline snapshot.
 *   7. Loop: sleep to deadline, capture current snapshot, sort, calculate
 *      rates, print, swap snapshots, advance deadline.
 *   8. On stop or error, free buffers and detach the program in `out:`.
 */
int main(int argc, char **argv)
{
	/*
	 * Long-only option value for --unload-all. getopt_long requires
	 * custom integer values to be outside the range of character codes
	 * already used by the short options.
	 */
	enum {
		OPT_UNLOAD_ALL = 1000,
	};

	/*
	 * Map between long option names and short option characters. `d`,
	 * `i`, `t`, `f`, `p` and `U` take arguments; flags and mode switches
	 * do not. Keep this table, the getopt short string, usage(), and the
	 * comments in README.md in sync when adding options.
	 */
	static const struct option long_options[] = {
		{ "help",        no_argument,       NULL, 'h' },
		{ "dev",         required_argument, NULL, 'd' },
		{ "interval",    required_argument, NULL, 'i' },
		{ "threshold",   required_argument, NULL, 't' },
		{ "filename",    required_argument, NULL, 'f' },
		{ "progname",    required_argument, NULL, 'p' },
		{ "skb-mode",    no_argument,       NULL, 'S' },
		{ "native-mode", no_argument,       NULL, 'N' },
		{ "auto-mode",   no_argument,       NULL, 'A' },
		{ "unload",      required_argument, NULL, 'U' },
		{ "unload-all",  no_argument,       NULL, OPT_UNLOAD_ALL },
		{ "verbose",     no_argument,       NULL, 'v' },
		{ "quiet",       no_argument,       NULL, 'q' },
		{ 0, 0, NULL, 0 },
	};

	/*
	 * Default configuration:
	 *   ifindex -1 means "not set yet"; -d must supply a real interface.
	 *   attach_mode UNSPEC lets libxdp choose native/generic.
	 *   interval 1.0 s, threshold 100 SYN/s, verbose and quiet false.
	 */
	struct monitor_opts opts = {
		.cfg = {
			.ifindex = -1,
			.attach_mode = XDP_MODE_UNSPEC,
		},
		.interval = 1.0,
		.threshold = 100.0,
	};
	/*
	 * `info` receives the kernel's description of syn_count_map;
	 * `expected` lists the properties we require. check_map_fd_info()
	 * compares key_size, value_size, max_entries and type so a mismatch
	 * between the loaded object, this binary and the shared header is
	 * reported before sampling produces nonsense.
	 */
	struct bpf_map_info info = {};
	struct bpf_map_info expected = {
		.type = BPF_MAP_TYPE_PERCPU_HASH,
		.key_size = sizeof(struct syn_key),
		.value_size = sizeof(struct syn_count),
		.max_entries = SYN_MAP_MAX_ENTRIES,
	};

	/*
	 * Runtime resources:
	 *   program/obj/map  libxdp and libbpf handles (program is closed and
	 *                    detached in out: via detach_program())
	 *   prev/cur         two sorted snapshots swapped every interval
	 *   rates            current interval's sorted rate rows
	 *   pcpu_values      buffer for one per-CPU map lookup:
	 *                    nr_cpus values at `stride` bytes each
	 *   info_len         in/out size for bpf_obj_get_info_by_fd()
	 *   prev_ts/start_ts monotonic timestamps for interval measurement
	 *   deadline         absolute time of next snapshot
	 *   ret              EXIT_OK / EXIT_FAIL / EXIT_FAIL_BPF for cleanup
	 */
	struct xdp_program *program = NULL;
	struct bpf_object *obj;
	struct bpf_map *map;
	struct sample_set prev = { 0 }, cur = { 0 };
	struct rate_list rates = { 0 };
	void *pcpu_values = NULL;
	__u32 info_len = sizeof(info);
	size_t stride;
	size_t suspicious;
	__u64 prev_ts, deadline, interval_ns, start_ts;
	__u64 total_packets;
	int nr_cpus;
	int map_fd;
	int opt;
	int ret = EXIT_FAIL;
	int err;

	/*
	 * Defaults for the shared loader config before parsing flags. These
	 * strings are copied into fixed-size buffers in struct config; the
	 * option handlers below check lengths before copying user input.
	 */
	strncpy(opts.cfg.filename, "xdp_prog_kern.o",
		sizeof(opts.cfg.filename) - 1);
	strncpy(opts.cfg.progname, "xdp_syn_monitor",
		sizeof(opts.cfg.progname) - 1);

	/*
	 * SECTION: option parsing
	 * -----------------------
	 * Short option string "hd:i:t:f:p:SNAU:vq" lists every option that
	 * takes no long-only counterpart; ':' after a letter means it takes
	 * an argument. --unload-all is handled via OPT_UNLOAD_ALL.
	 */
	while ((opt = getopt_long(argc, argv, "hd:i:t:f:p:SNAU:vq",
				  long_options, NULL)) != -1) {
		switch (opt) {
		case 'h':
			/* Print usage to stdout and exit successfully. */
			usage(stdout, argv[0]);
			return EXIT_OK;
		case 'd':
			/*
			 * Store the interface name in cfg, resolve it to a
			 * kernel ifindex now, and reject unknown/overlong
			 * names before loading anything. ifindex 0 means
			 * if_nametoindex() failed.
			 */
			if (strlen(optarg) >= sizeof(opts.cfg.ifname_buf)) {
				fprintf(stderr, "ERR: interface name too long\n");
				return EXIT_FAIL_OPTION;
			}
			strcpy(opts.cfg.ifname_buf, optarg);
			opts.cfg.ifname = opts.cfg.ifname_buf;
			opts.cfg.ifindex = (int)if_nametoindex(opts.cfg.ifname);
			if (!opts.cfg.ifindex) {
				fprintf(stderr,
					"ERR: unknown interface '%s': %s\n",
					optarg, strerror(errno));
				return EXIT_FAIL_OPTION;
			}
			break;
		case 'i':
			/* Sampling interval in seconds; zero not allowed. */
			if (parse_double_option("interval", optarg, false,
						&opts.interval) != 0)
				return EXIT_FAIL_OPTION;
			break;
		case 't':
			/* Threshold in SYN/s; zero is allowed (flag any rate>0). */
			if (parse_double_option("threshold", optarg, true,
						&opts.threshold) != 0)
				return EXIT_FAIL_OPTION;
			break;
		case 'f':
			/* Override the BPF ELF filename loaded by libxdp. */
			if (strlen(optarg) >= sizeof(opts.cfg.filename)) {
				fprintf(stderr, "ERR: filename too long\n");
				return EXIT_FAIL_OPTION;
			}
			strncpy(opts.cfg.filename, optarg,
				sizeof(opts.cfg.filename) - 1);
			opts.cfg.filename[sizeof(opts.cfg.filename) - 1] = '\0';
			break;
		case 'p':
			/* Override the BPF program section name to attach. */
			if (strlen(optarg) >= sizeof(opts.cfg.progname)) {
				fprintf(stderr, "ERR: progname too long\n");
				return EXIT_FAIL_OPTION;
			}
			strncpy(opts.cfg.progname, optarg,
				sizeof(opts.cfg.progname) - 1);
			opts.cfg.progname[sizeof(opts.cfg.progname) - 1] = '\0';
			break;
		case 'S':
			/* Force generic/SKB attachment mode. */
			opts.cfg.attach_mode = XDP_MODE_SKB;
			break;
		case 'N':
			/* Force native driver attachment mode. */
			opts.cfg.attach_mode = XDP_MODE_NATIVE;
			break;
		case 'A':
			/* Auto-select attachment mode (libxdp default). */
			opts.cfg.attach_mode = XDP_MODE_UNSPEC;
			break;
		case 'U':
			/* Unload one specific program ID instead of monitoring. */
			opts.cfg.do_unload = true;
			if (parse_u32_option("unload id", optarg,
					     &opts.cfg.prog_id) != 0)
				return EXIT_FAIL_OPTION;
			break;
		case OPT_UNLOAD_ALL:
			/* Unload every XDP program from the interface. */
			opts.cfg.unload_all = true;
			break;
		case 'v':
			/* Show ok rows in addition to suspicious rows. */
			opts.verbose_sources = true;
			break;
		case 'q':
			/* Suppress banner, baseline and summary line. */
			opts.quiet = true;
			break;
		default:
			/* Unknown option: getopt already printed the reason. */
			usage(stderr, argv[0]);
			return EXIT_FAIL_OPTION;
		}
	}

	/*
	 * SECTION: post-parse validation
	 * ------------------------------
	 * Reject stray positional arguments and require -d. ifindex remains
	 * -1 if -d was never supplied; an unknown interface was already
	 * rejected in the 'd' case via if_nametoindex().
	 */
	if (optind < argc) {
		fprintf(stderr, "ERR: unexpected argument: '%s'\n",
			argv[optind]);
		usage(stderr, argv[0]);
		return EXIT_FAIL_OPTION;
	}

	if (opts.cfg.ifindex == -1) {
		fprintf(stderr, "ERR: required option --dev <ifname> missing\n");
		usage(stderr, argv[0]);
		return EXIT_FAIL_OPTION;
	}

	/*
	 * SECTION: unload mode
	 * --------------------
	 * -U <id> and --unload-all do not load or sample; they call the
	 * common do_unload() helper to detach program(s) from the selected
	 * interface and exit. This can be used if a previous monitor died
	 * without running its detach path. --unload-all removes every XDP
	 * program from the interface, not just syn_monitor's.
	 */
	if (opts.cfg.do_unload || opts.cfg.unload_all) {
		err = do_unload(&opts.cfg);
		if (err) {
			fprintf(stderr, "ERR: unloading XDP program failed\n");
			return EXIT_FAIL_BPF;
		}
		if (!opts.quiet) {
			printf("Unloaded XDP program from %s\n", opts.cfg.ifname);
			fflush(stdout);
		}
		return EXIT_OK;
	}

	/*
	 * Convert interval to nanoseconds once for all later deadlines.
	 * Very large values are rejected; a positive interval that rounds
	 * down to 0 ns (extremely small fractional value) is also rejected
	 * so the monitor cannot spin at zero delay.
	 */
	if (opts.interval > 86400.0) {
		fprintf(stderr, "ERR: interval is too large\n");
		return EXIT_FAIL_OPTION;
	}
	interval_ns = (__u64)(opts.interval * (double)NANOSECONDS_PER_SECOND);
	if (!interval_ns) {
		fprintf(stderr, "ERR: interval is too small\n");
		return EXIT_FAIL_OPTION;
	}

	/*
	 * SECTION: load and attach the XDP program
	 * ----------------------------------------
	 * load_bpf_and_xdp_attach() opens opts.cfg.filename, selects the
	 * program section named by opts.cfg.progname, loads the BPF object
	 * into the kernel and attaches it to opts.cfg.ifindex using the
	 * chosen attach mode. On return, `program` owns the loaded object and
	 * its maps; the `out:` path detaches/closes it.
	 */
	program = load_bpf_and_xdp_attach(&opts.cfg);
	if (!program) {
		fprintf(stderr, "ERR: failed to load and attach XDP program\n");
		return EXIT_FAIL_BPF;
	}

	/*
	 * SECTION: find and validate syn_count_map
	 * ----------------------------------------
	 * Find the map by its name in the loaded BPF object (the same name
	 * used in xdp_prog_kern.c), get its file descriptor, ask the kernel
	 * for its metadata, and compare against `expected`. This protects
	 * syn_monitor from sampling a map with a different layout than the
	 * struct syn_key/syn_count definitions compiled into this process.
	 */
	obj = xdp_program__bpf_obj(program);
	map = bpf_object__find_map_by_name(obj, "syn_count_map");
	if (!map) {
		fprintf(stderr, "ERR: map 'syn_count_map' not found in %s\n",
			opts.cfg.filename);
		ret = EXIT_FAIL_BPF;
		goto out;
	}
	map_fd = bpf_map__fd(map);
	if (map_fd < 0) {
		fprintf(stderr, "ERR: invalid map fd\n");
		ret = EXIT_FAIL_BPF;
		goto out;
	}
	if (bpf_obj_get_info_by_fd(map_fd, &info, &info_len) != 0) {
		fprintf(stderr, "ERR: bpf_obj_get_info_by_fd: %s\n",
			strerror(errno));
		ret = EXIT_FAIL_BPF;
		goto out;
	}
	if (check_map_fd_info(&info, &expected) != 0) {
		fprintf(stderr, "ERR: map metadata mismatch\n");
		ret = EXIT_FAIL_BPF;
		goto out;
	}

	/*
	 * SECTION: per-CPU buffer setup
	 * ------------------------------
	 * Per-CPU map lookup needs one value slot for every POSSIBLE CPU, not
	 * just online CPUs: libbpf_num_possible_cpus() returns the maximum CPU
	 * index count used by the kernel for such maps. Each value is padded
	 * to an 8-byte stride; sizeof(struct syn_count) is already 8, so
	 * stride is normally 8, but rounding keeps the code correct if the
	 * value struct grows or changes alignment.
	 *
	 * calloc zeroes all slots; collect_snapshot() also zeroes before each
	 * lookup. pcpu_values is freed on every exit path through out:.
	 */
	nr_cpus = libbpf_num_possible_cpus();
	if (nr_cpus < 1) {
		fprintf(stderr, "ERR: libbpf_num_possible_cpus failed: %d\n",
			nr_cpus);
		ret = EXIT_FAIL_BPF;
		goto out;
	}
	stride = ((sizeof(struct syn_count) + 7U) / 8U) * 8U;
	pcpu_values = calloc((size_t)nr_cpus, stride);
	if (!pcpu_values) {
		fprintf(stderr, "ERR: out of memory\n");
		ret = EXIT_FAIL;
		goto out;
	}

	/*
	 * Install signal handlers before entering the long-running loop so
	 * Ctrl-C/SIGTERM exit through cleanup instead of killing the process
	 * without detaching the XDP program.
	 */
	if (install_signal_handlers() != 0) {
		ret = EXIT_FAIL;
		goto out;
	}

	/*
	 * SECTION: banner
	 * ---------------
	 * Informational startup lines, suppressed by -q. They go to stdout
	 * and are flushed so they appear before the first interval report even
	 * when output is redirected.
	 */
	if (!opts.quiet) {
		printf("Attached XDP program '%s' to %s (ifindex %d)\n",
		       opts.cfg.progname, opts.cfg.ifname, opts.cfg.ifindex);
		printf("Map '%s': max_entries=%u, per-CPU counters, CPUs=%d\n",
		       info.name, info.max_entries, nr_cpus);
		printf("Monitoring TCP SYN (SYN=1, ACK=0): interval=%.3fs, "
		       "threshold>%.2f SYN/s\n",
		       opts.interval, opts.threshold);
		fflush(stdout);
	}

	/*
	 * SECTION: baseline snapshot
	 * --------------------------
	 * Capture the current cumulative counts BEFORE reporting any interval.
	 * The first report's delta is therefore based on traffic counted after
	 * this point, not on historical packets that arrived earlier. The same
	 * snapshot also establishes the interval's starting timestamp.
	 *
	 * start_ts drives the [uptime] display; prev_ts drives the actual
	 * window length and the next deadline. Taking two monotonic reads back
	 * to back is intentional and negligible.
	 */
	start_ts = monotonic_ns();
	prev_ts = monotonic_ns();
	if (collect_snapshot(map_fd, &prev, pcpu_values, nr_cpus,
			     stride) != 0) {
		ret = EXIT_FAIL_BPF;
		goto out;
	}
	sort_samples(&prev);

	if (!opts.quiet) {
		printf("Baseline captured (%zu tracked sources). Starting monitor...\n",
		       prev.count);
		fflush(stdout);
	}

	/*
	 * First sleep target is one interval after the baseline timestamp.
	 */
	deadline = prev_ts + interval_ns;

	/*
	 * SECTION: monitoring loop
	 * ------------------------
	 * Each iteration:
	 *   1. Sleep until the absolute deadline (or until Ctrl-C wakes us).
	 *   2. Record current monotonic time, compute elapsed and uptime.
	 *   3. Snapshot and sort current map contents.
	 *   4. Compare with previous snapshot to compute rates and print rows.
	 *   5. Swap prev/cur buffers (no allocation/free per interval) and
	 *      schedule the next deadline from the time this snapshot was taken.
	 *
	 * Loop exits normally when stop_requested is set by the signal
	 * handler; errors jump to `out:` with a ret code.
	 */
	while (!stop_requested) {
		__u64 cur_ts;
		double elapsed;
		double uptime;

		/* Wait for the next sample time; Ctrl-C can break this early. */
		sleep_until(deadline);
		if (stop_requested)
			break;

		/*
		 * Measure actual window length from the previous snapshot,
		 * not from the requested interval: print/processing delays and
		 * scheduler latency are reflected in elapsed, so rate is
		 * delta/real_seconds. Clamp non-positive elapsed defensively.
		 * `uptime` is time since the monitor started (for display).
		 */
		cur_ts = monotonic_ns();
		elapsed = (double)(cur_ts - prev_ts) /
			  (double)NANOSECONDS_PER_SECOND;
		if (elapsed <= 0.0)
			elapsed = opts.interval;
		uptime = (double)(cur_ts - start_ts) /
			 (double)NANOSECONDS_PER_SECOND;

		/* Capture and sort the current snapshot (reuses cur capacity). */
		if (collect_snapshot(map_fd, &cur, pcpu_values, nr_cpus,
				     stride) != 0) {
			ret = EXIT_FAIL_BPF;
			goto out;
		}
		sort_samples(&cur);

		/* Compute deltas/rates against the previous sorted snapshot. */
		if (calculate_rates(&prev, &cur, elapsed, opts.threshold,
				    &rates, &total_packets, &suspicious) != 0) {
			ret = EXIT_FAIL;
			goto out;
		}
		print_interval(&rates, uptime, elapsed, total_packets,
			       suspicious, opts.threshold,
			       opts.verbose_sources, opts.quiet);

		/*
		 * Swap the two sample_set headers so the current snapshot
		 * becomes `prev` for the next interval, while the old `prev`
		 * storage becomes `cur` to be overwritten by the next
		 * collect_snapshot(). The backing arrays are preserved.
		 */
		{
			struct sample_set tmp = prev;

			prev = cur;
			cur = tmp;
		}
		prev_ts = cur_ts;
		deadline = cur_ts + interval_ns;
	}

	/*
	 * Normal loop exit (Ctrl-C/SIGTERM). The default ret from the top
	 * was EXIT_FAIL; a clean stop is EXIT_OK. Print a final line unless
	 * quiet so the user sees that detach is happening.
	 */
	ret = EXIT_OK;
	if (!opts.quiet && stop_requested) {
		printf("Stopping monitor...\n");
		fflush(stdout);
	}

	/*
	 * SECTION: cleanup path
	 * ---------------------
	 * Shared by normal exit and all goto out error paths. Free every
	 * heap allocation, detach and close the XDP program if it was loaded
	 * (detach_program handles NULL), and return the saved status.
	 * Note that maps are owned by the XDP object and are not pinned by
	 * this monitor; closing the program releases the map and counters.
	 */
out:
	free(prev.items);
	free(cur.items);
	free(rates.items);
	free(pcpu_values);
	detach_program(program, &opts.cfg);
	return ret;
}
