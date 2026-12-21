// SPDX-License-Identifier: GPL-2.0
/*
 * syn_monitor.c - minimal userspace monitor for syn-rate-monitor.
 *
 * BIG PICTURE
 * -----------
 * The XDP program (xdp_prog_kern.c) only increments per-CPU counters in
 * `syn_count_map`. This process does the rest:
 *
 *   1. Load and attach the XDP program to one interface (`-d <ifname>`).
 *   2. Find `syn_count_map` in the loaded BPF object.
 *   3. Take a baseline snapshot of every source's cumulative SYN count.
 *   4. Every interval, take another snapshot, sum per-CPU values for each
 *      source, and compute delta = current - previous.
 *   5. rate = delta / measured elapsed seconds; print sources above the
 *      threshold (and, with `-v`, lower-rate sources as `ok`).
 *   6. On Ctrl-C/SIGTERM, detach the XDP program cleanly.
 *
 * The two snapshot arrays are fixed at SYN_MAP_MAX_ENTRIES entries (the map's
 * own maximum), so this version needs no dynamic allocation per interval.
 * Snapshots are sorted by key and the previous count is found with bsearch().
 */

#define _GNU_SOURCE

/*
 * Standard headers:
 *   arpa/inet.h   inet_ntop for printing IPv4/IPv6 addresses
 *   errno.h       ENOENT/EINTR handling
 *   getopt.h      command-line parsing
 *   net/if.h      if_nametoindex for -d
 *   signal.h      SIGINT/SIGTERM handling
 *   time.h        CLOCK_MONOTONIC and nanosleep
 *
 * libbpf/libxdp headers:
 *   bpf/bpf.h     bpf_map_get_next_key, bpf_map_lookup_elem
 *   bpf/libbpf.h  object/map APIs and libbpf_num_possible_cpus
 *   xdp/libxdp.h  xdp_program attach/detach/close
 *
 * Project headers:
 *   ../common/common_defines.h       struct config and exit codes
 *   ../common/common_user_bpf_xdp.h  load_bpf_and_xdp_attach helper
 *   common_kern_user.h               shared map key/value and constants
 */
#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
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

#define NANOSECONDS_PER_SECOND 1000000000ULL

/*
 * SECTION: snapshot data structures
 * ---------------------------------
 * One `sample` is one source key plus its cumulative SYN count summed over
 * all CPUs. `rates` holds the current interval's active sources after the
 * delta and rate have been computed. Both arrays are allocated once with
 * SYN_MAP_MAX_ENTRIES slots and reused for the lifetime of the process.
 */
struct sample {
	struct syn_key key;
	__u64 packets;
};

struct rate {
	struct syn_key key;
	__u64 packets;
	double rate;
};

/*
 * SECTION: signal handling
 * ------------------------
 * SIGINT (Ctrl-C) and SIGTERM only set a flag. The main loop notices it,
 * stops sleeping, and runs the cleanup path that detaches the XDP program.
 * sig_atomic_t is the type guaranteed safe to assign inside a signal handler.
 */
static volatile sig_atomic_t stop_requested;

static void handle_signal(int sig)
{
	(void)sig;
	stop_requested = 1;
}

/*
 * SECTION: usage text
 * -------------------
 * Printed for `-h` and for argument errors. This intentionally documents
 * only the small option set this simplified monitor supports.
 */
static void usage(FILE *stream, const char *prog)
{
	fprintf(stream,
		"Usage: %s -d <ifname> [-i seconds] [-t SYN/s] [-v]\n"
		"\n"
		"XDP per-source TCP SYN rate monitor. The kernel program counts\n"
		"SYNs in a per-CPU hash map; this process samples the map, computes\n"
		"per-source rates, and prints sources above the threshold.\n"
		"\n"
		"Options:\n"
		"  -d, --dev <ifname>       Attach XDP and monitor this interface\n"
		"  -i, --interval <sec>     Sampling interval (default: 1.0)\n"
		"  -t, --threshold <SYN/s>  Alert when rate > threshold (default: 100)\n"
		"  -v, --verbose            Also print sources below the threshold\n"
		"  -h, --help               Show this help\n",
		prog);
}

/*
 * SECTION: numeric parsing
 * ------------------------
 * Parse a non-negative double and reject empty strings, trailing junk, NaN
 * and negative values. `must_be_positive` additionally rejects zero (used
 * for the interval). strtod is locale-independent for the decimal point in
 * the C locale used here.
 */
static int parse_double(const char *name, const char *arg,
			bool must_be_positive, double *out)
{
	char *end = NULL;
	double value;

	errno = 0;
	value = strtod(arg, &end);
	if (errno || end == arg || *end != '\0' || !(value >= 0.0)) {
		fprintf(stderr, "ERR: invalid %s value: '%s'\n", name, arg);
		return -1;
	}
	if (must_be_positive && !(value > 0.0)) {
		fprintf(stderr, "ERR: %s must be greater than zero\n", name);
		return -1;
	}
	*out = value;
	return 0;
}

/*
 * SECTION: monotonic time
 * -----------------------
 * CLOCK_MONOTONIC never jumps when wall-clock time is adjusted, so it is the
 * right clock for measuring sampling windows and uptime.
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
 * key_compare - decides the order of two source keys.
 * IPv4 comes before IPv6; within the same family, compare the address bytes.
 * Returns negative if a < b, positive if a > b, and 0 if they are equal.
 * (pad is always zero, so it is not compared.)
 * ALL FUNCTIONS USED IN PRODUCING THE PROGRAM'S FINAL REPORT.
 */
static int key_compare(const struct syn_key *a, const struct syn_key *b)
{
	if (a->family != b->family)
		return a->family < b->family ? -1 : 1;
	return memcmp(a->addr, b->addr, sizeof(a->addr));
}

/*
 * sample_compare - qsort() helper for snapshot entries.
 * qsort() passes pointers to two `struct sample` elements; compare their keys
 * so the snapshot array is sorted by source address.
 */
static int sample_compare(const void *pa, const void *pb)
{
	const struct sample *a = pa;
	const struct sample *b = pb;

	return key_compare(&a->key, &b->key);
}

/*
 * sample_key_compare - bsearch() helper for finding a source in a snapshot.
 * `key` is the syn_key we are looking for; `elem` is a `struct sample` from
 * the sorted previous snapshot. Compare the search key with the sample's key.
 */
static int sample_key_compare(const void *key, const void *elem)
{
	const struct syn_key *k = key;
	const struct sample *s = elem;

	return key_compare(k, &s->key);
}

/*
 * rate_compare - qsort() helper for report rows.
 * Put the highest SYN/s rate first (descending order). If two rates are equal,
 * fall back to key_compare() so the output order is deterministic.
 */
static int rate_compare(const void *pa, const void *pb)
{
	const struct rate *a = pa;
	const struct rate *b = pb;

	if (a->rate < b->rate)
		return 1;
	if (a->rate > b->rate)
		return -1;
	return key_compare(&a->key, &b->key);
}

/*
 * SECTION: snapshot collection
 * ----------------------------
 * WHEN THIS RUNS
 *   This is userspace code, called once per sampling interval (and once for
 *   the baseline), NOT once per received SYN. The per-SYN work happens in
 *   the XDP program, which increments the source's per-CPU counter in the
 *   map. This function only reads the map's current state.
 *
 * WHAT IT DOES
 *   Walk every source key in syn_count_map, read its per-CPU counters, sum
 *   them into one cumulative total for that source, and append
 *   (key, total) to `samples`. It does not update the map and does not
 *   compute rates; main() later subtracts the previous snapshot to get the
 *   new SYN count (delta) for the interval.
 *
 * HOW IT ITERATES
 *   bpf_map_get_next_key(fd, prev, next) returns the key after `prev`, or the
 *   first key when `prev` is NULL. It fails with ENOENT when iteration is done.
 *
 * PER-CPU VALUES
 *   For a per-CPU map, bpf_map_lookup_elem() writes one value per POSSIBLE CPU
 *   into `pcpu`, with `stride` bytes between slots. The buffer is zeroed before
 *   each lookup so unused CPU slots contribute zero. Summing the `syn_packets`
 *   field over all slots gives the source's total cumulative count.
 */
static int collect_snapshot(int map_fd, struct sample *samples,
			    size_t *count, void *pcpu, int nr_cpus,
			    size_t stride)
{
	struct syn_key prev_key;
	struct syn_key next_key;
	bool have_prev = false;

	*count = 0;

	for (;;) {
		__u64 total = 0;
		int i;

		if (bpf_map_get_next_key(map_fd,
					 have_prev ? &prev_key : NULL,
					 &next_key) != 0) {
			if (errno == ENOENT)
				return 0;
			perror("ERR: bpf_map_get_next_key");
			return -1;
		}

		memset(pcpu, 0, (size_t)nr_cpus * stride);
		if (bpf_map_lookup_elem(map_fd, &next_key, pcpu) != 0) {
			if (errno == ENOENT) {
				/* Key disappeared between iteration calls. */
				prev_key = next_key;
				have_prev = true;
				continue;
			}
			perror("ERR: bpf_map_lookup_elem");
			return -1;
		}

		for (i = 0; i < nr_cpus; i++) {
			const char *base = pcpu;
			const struct syn_count *value =
				(const void *)(base + (size_t)i * stride);

			// Sum the per-CPU counters into one total for this source.
			total += value->syn_packets;
		}


		// Check that we don't exceed the maximum number of entries defined for the map.
		if (*count >= SYN_MAP_MAX_ENTRIES) {
			fprintf(stderr, "ERR: more map keys than expected\n");
			return -1;
		}

		//Increase the count of samples and store the key and total packets for this IP source.
		samples[*count].key = next_key;
		samples[*count].packets = total;
		(*count)++;

		prev_key = next_key;
		have_prev = true;
	}
}

/*
 * SECTION: address formatting
 * ---------------------------
 * Convert syn_key.addr to text. `family` selects IPv4 or IPv6; `buf` must be
 * at least INET6_ADDRSTRLEN bytes. inet_ntop() can read the raw array
 * directly because the address bytes are already in network order.
 */
static void format_source(const struct syn_key *key, char *buf, size_t len)
{
	if (key->family == SYN_FAMILY_IPV4) {
		if (!inet_ntop(AF_INET, key->addr, buf, (socklen_t)len))
			snprintf(buf, len, "IPv4-unprintable");
	} else if (key->family == SYN_FAMILY_IPV6) {
		if (!inet_ntop(AF_INET6, key->addr, buf, (socklen_t)len))
			snprintf(buf, len, "IPv6-unprintable");
	} else {
		snprintf(buf, len, "unknown-family-%u", key->family);
	}
}

/*
 * SECTION: cleanup - detach the XDP program
 * -----------------------------------------
 * Called on every exit path after a successful load. libxdp reports which
 * attach mode is active; if anything is attached, detach it and close the
 * program handle. Detach failures are only warnings because the process is
 * already shutting down.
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
 * SECTION: main - parse, attach, sample, report, cleanup
 * ------------------------------------------------------
 * Lifecycle:
 *   1. Parse -d/-i/-t/-v and validate the interface and interval.
 *   2. Load and attach xdp_prog_kern.o.
 *   3. Find syn_count_map and determine the per-CPU read layout.
 *   4. Allocate the two snapshot arrays, the report array and the per-CPU
 *      buffer; install signal handlers; capture the baseline snapshot.
 *   5. Loop: sleep, snapshot, compute deltas/rates, print, swap snapshots.
 *   6. On stop or error, free buffers and detach the XDP program.
 */
int main(int argc, char **argv)
{
	static const struct option long_options[] = {
		{ "help",      no_argument,       NULL, 'h' },
		{ "dev",       required_argument, NULL, 'd' },
		{ "interval",  required_argument, NULL, 'i' },
		{ "threshold", required_argument, NULL, 't' },
		{ "verbose",   no_argument,       NULL, 'v' },
		{ 0, 0, NULL, 0 },
	};

	/* Loader config shared with the tutorial's common attach helper. */
	struct config cfg = {
		.ifindex = -1,
		.attach_mode = XDP_MODE_UNSPEC,
	};
	double interval = 1.0;
	double threshold = 100.0;
	bool verbose = false;

	/* Runtime handles and buffers. */
	struct xdp_program *program = NULL;
	struct bpf_object *obj;
	struct bpf_map *map;
	struct sample *prev = NULL;
	struct sample *cur = NULL;
	struct rate *rates = NULL;
	void *pcpu_values = NULL;
	size_t prev_count = 0;
	size_t cur_count = 0;
	size_t stride;
	__u64 interval_ns;
	__u64 start_ts;
	__u64 prev_ts;
	int nr_cpus;
	int map_fd;
	int opt;
	int ret = EXIT_FAIL;

	strncpy(cfg.filename, "xdp_prog_kern.o", sizeof(cfg.filename) - 1);
	strncpy(cfg.progname, "xdp_syn_monitor", sizeof(cfg.progname) - 1);

	/*
	 * SECTION: option parsing
	 * -----------------------
	 * getopt_long uses the long_options table above. Each case validates
	 * its value before anything is loaded, so bad input fails cheaply.
	 */
	while ((opt = getopt_long(argc, argv, "hd:i:t:v", long_options,
				  NULL)) != -1) {
		switch (opt) {
		case 'h':
			usage(stdout, argv[0]);
			return EXIT_OK;
		case 'd':
			if (strlen(optarg) >= sizeof(cfg.ifname_buf)) {
				fprintf(stderr, "ERR: interface name too long\n");
				return EXIT_FAIL_OPTION;
			}
			strcpy(cfg.ifname_buf, optarg);
			cfg.ifname = cfg.ifname_buf;
			cfg.ifindex = (int)if_nametoindex(cfg.ifname);
			if (!cfg.ifindex) {
				fprintf(stderr, "ERR: unknown interface '%s'\n",
					optarg);
				return EXIT_FAIL_OPTION;
			}
			break;
		case 'i':
			if (parse_double("interval", optarg, true,
					 &interval) != 0)
				return EXIT_FAIL_OPTION;
			break;
		case 't':
			if (parse_double("threshold", optarg, false,
					 &threshold) != 0)
				return EXIT_FAIL_OPTION;
			break;
		case 'v':
			verbose = true;
			break;
		default:
			usage(stderr, argv[0]);
			return EXIT_FAIL_OPTION;
		}
	}

	/*
	 * SECTION: argument validation
	 * ----------------------------
	 * Reject positional arguments and require -d. Convert the interval to
	 * nanoseconds once and reject values that are too large or round to
	 * zero nanoseconds.
	 */
	if (optind < argc) {
		fprintf(stderr, "ERR: unexpected argument: '%s'\n",
			argv[optind]);
		return EXIT_FAIL_OPTION;
	}
	if (cfg.ifindex == -1) {
		fprintf(stderr, "ERR: required option --dev <ifname> missing\n");
		usage(stderr, argv[0]);
		return EXIT_FAIL_OPTION;
	}
	if (interval > 86400.0) {
		fprintf(stderr, "ERR: interval is too large\n");
		return EXIT_FAIL_OPTION;
	}
	interval_ns = (__u64)(interval * (double)NANOSECONDS_PER_SECOND);
	if (!interval_ns) {
		fprintf(stderr, "ERR: interval is too small\n");
		return EXIT_FAIL_OPTION;
	}


	
	/*
	 * SECTION: load and attach
	 * ------------------------
	 * load_bpf_and_xdp_attach() opens cfg.filename, loads the program
	 * section named cfg.progname, and attaches it to cfg.ifindex using
	 * libxdp's auto mode. The returned handle owns the object and maps.
	 */
	program = load_bpf_and_xdp_attach(&cfg);
	if (!program) {
		fprintf(stderr, "ERR: failed to load and attach XDP program\n");
		return EXIT_FAIL_BPF;
	}

	/*
	 * SECTION: find syn_count_map
	 * ---------------------------
	 * The map is looked up by the same name used in xdp_prog_kern.c. Its
	 * fd is all userspace needs for iteration and per-CPU lookups.
	 */
	obj = xdp_program__bpf_obj(program);
	map = bpf_object__find_map_by_name(obj, "syn_count_map");
	if (!map) {
		fprintf(stderr, "ERR: map 'syn_count_map' not found in %s\n",
			cfg.filename);
		ret = EXIT_FAIL_BPF;
		goto out;
	}
	map_fd = bpf_map__fd(map);
	if (map_fd < 0) {
		fprintf(stderr, "ERR: invalid map fd\n");
		ret = EXIT_FAIL_BPF;
		goto out;
	}

	/*
	 * SECTION: buffer allocation
	 * --------------------------
	 * Allocate the memory the monitor needs before sampling starts. Nothing
	 * is read from the map here; this is only setting up reusable buffers.
	 *
	 * nr_cpus / pcpu_values:
	 *   Per-CPU lookup needs one slot per POSSIBLE CPU, not just online
	 *   CPUs. bpf_map_lookup_elem() copies one counter per CPU into the
	 *   buffer, so its size is nr_cpus * stride.
	 *
	 * stride:
	 *   Each CPU's value slot is padded up to a multiple of 8 bytes.
	 *   sizeof(struct syn_count) is already 8, so stride is 8 today; the
	 *   rounding keeps this correct if the value struct grows.
	 *
	 * Reading one source's per-CPU buffer looks like:
	 *   slot 0: CPU 0's counter
	 *   slot 1: CPU 1's counter
	 *   slot 2: CPU 2's counter
	 *   ...
	 * collect_snapshot() sums these slots into one total for that source.
	 *
	 * prev:
	 *   The previous snapshot: one (key, cumulative packets) per source.
	 * cur:
	 *   The current snapshot, taken each interval.
	 * rates:
	 *   The report rows for the current interval: (key, delta packets, rate).
	 * Each array can hold at most SYN_MAP_MAX_ENTRIES entries because the
	 * map itself can hold at most that many distinct sources.
	 *
	 * calloc() zeroes the memory. If any allocation fails, exit through the
	 * cleanup path instead of using a NULL buffer later.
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
	prev = calloc(SYN_MAP_MAX_ENTRIES, sizeof(*prev));
	cur = calloc(SYN_MAP_MAX_ENTRIES, sizeof(*cur));
	rates = calloc(SYN_MAP_MAX_ENTRIES, sizeof(*rates));
	if (!pcpu_values || !prev || !cur || !rates) {
		fprintf(stderr, "ERR: out of memory\n");
		goto out;
	}

	/*
	 * SECTION: signal handlers
	 * ------------------------
	 * Install handlers before the long-running loop so Ctrl-C/SIGTERM
	 * interrupt nanosleep() and reach the detach path.
	 */
	{
		struct sigaction sa;

		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = handle_signal;
		sigemptyset(&sa.sa_mask);
		if (sigaction(SIGINT, &sa, NULL) != 0 ||
		    sigaction(SIGTERM, &sa, NULL) != 0) {
			perror("ERR: sigaction");
			goto out;
		}
	}

	/*
	 * SECTION: banner and baseline
	 * ----------------------------
	 * The baseline captures cumulative counts BEFORE the first report, so
	 * earlier traffic does not appear as a first-interval spike. The same
	 * timestamp starts the uptime display and the first window.
	 */
	printf("Attached XDP program '%s' to %s (ifindex %d)\n",
	       cfg.progname, cfg.ifname, cfg.ifindex);
	printf("Monitoring TCP SYN (SYN=1, ACK=0): interval=%.3fs, "
	       "threshold>%.2f SYN/s, CPUs=%d\n",
	       interval, threshold, nr_cpus);

	start_ts = monotonic_ns();
	prev_ts = start_ts;
	// Collect the baseline snapshot of all sources and sort it by key for bsearch().
	if (collect_snapshot(map_fd, prev, &prev_count, pcpu_values,
			     nr_cpus, stride) != 0) {
		ret = EXIT_FAIL_BPF;
		goto out;
	}
	qsort(prev, prev_count, sizeof(*prev), sample_compare);
	printf("Baseline captured (%zu tracked sources). Starting monitor...\n",
	       prev_count);
	fflush(stdout);

	/*
	 * SECTION: monitoring loop
	 * ------------------------
	 * Each iteration sleeps for one interval, snapshots the map, computes
	 * each source's delta from the sorted previous snapshot, and prints
	 * rows above the threshold. The `prev` and `cur` pointers are swapped
	 * so the arrays are reused without reallocation.
	 *
	 * elapsed is measured between snapshot times, not assumed from the
	 * requested interval, so processing delays do not distort the rate.
	 */
	while (!stop_requested) {
		struct timespec req;
		__u64 cur_ts;
		double elapsed;
		double uptime;
		size_t rate_count = 0;
		size_t suspicious = 0;
		__u64 total_packets = 0;
		size_t i;

		req.tv_sec = (time_t)(interval_ns / NANOSECONDS_PER_SECOND);
		req.tv_nsec = (long)(interval_ns % NANOSECONDS_PER_SECOND);
		if (nanosleep(&req, NULL) != 0 && errno != EINTR) {
			perror("ERR: nanosleep");
			goto out;
		}
		if (stop_requested)
			break;

		cur_ts = monotonic_ns();
		elapsed = (double)(cur_ts - prev_ts) /
			  (double)NANOSECONDS_PER_SECOND;
		if (elapsed <= 0.0)
			elapsed = interval;
		uptime = (double)(cur_ts - start_ts) /
			 (double)NANOSECONDS_PER_SECOND;
		prev_ts = cur_ts;

		if (collect_snapshot(map_fd, cur, &cur_count, pcpu_values,
				     nr_cpus, stride) != 0) {
			ret = EXIT_FAIL_BPF;
			goto out;
		}
		qsort(cur, cur_count, sizeof(*cur), sample_compare);

		/*
		 * Compare every current source with its previous cumulative
		 * count. If current < previous (a reset or recreated entry),
		 * treat the current value as the delta instead of underflowing
		 * an unsigned subtraction. Zero deltas are not "active".
		 */
		for (i = 0; i < cur_count; i++) {
			const struct sample *s = &cur[i];
			const struct sample *p;
			__u64 prev_packets;
			__u64 delta;

			p = bsearch(&s->key, prev, prev_count,
				    sizeof(*prev), sample_key_compare);
			prev_packets = p ? p->packets : 0;
			delta = s->packets >= prev_packets ?
				s->packets - prev_packets : s->packets;
			if (!delta)
				continue;

			rates[rate_count].key = s->key;
			rates[rate_count].packets = delta;
			rates[rate_count].rate = (double)delta / elapsed;
			if (rates[rate_count].rate > threshold)
				suspicious++;
			rate_count++;
			total_packets += delta;
		}

		/* Busiest source first. */
		qsort(rates, rate_count, sizeof(*rates), rate_compare);

		printf("[%8.3fs] window=%.3fs total=%llu (%0.2f SYN/s) "
		       "active=%zu suspicious=%zu\n",
		       uptime, elapsed,
		       (unsigned long long)total_packets,
		       elapsed > 0.0 ?
			       (double)total_packets / elapsed : 0.0,
		       rate_count, suspicious);

		for (i = 0; i < rate_count; i++) {
			const struct rate *r = &rates[i];
			bool is_suspicious = r->rate > threshold;
			char addr[INET6_ADDRSTRLEN];

			if (!is_suspicious && !verbose)
				continue;

			format_source(&r->key, addr, sizeof(addr));
			printf("  %-10s %-39s %8llu pkts %10.2f SYN/s%s\n",
			       is_suspicious ? "SUSPICIOUS" : "ok", addr,
			       (unsigned long long)r->packets, r->rate,
			       is_suspicious ?
				       "  <-- SYN flood suspect" : "");
		}
		fflush(stdout);

		/* Make this snapshot the baseline for the next interval. */
		{
			struct sample *tmp_samples = prev;
			size_t tmp_count = prev_count;

			prev = cur;
			prev_count = cur_count;
			cur = tmp_samples;
			cur_count = tmp_count;
		}
	}

	printf("Stopping monitor...\n");
	ret = EXIT_OK;

	/*
	 * SECTION: cleanup
	 * ----------------
	 * Shared by normal exit and error paths after attach. Free the heap
	 * buffers and detach/close the XDP program. The map is owned by the
	 * program and is not pinned, so closing it releases all counters.
	 */
out:
	free(prev);
	free(cur);
	free(rates);
	free(pcpu_values);
	detach_program(program, &cfg);
	return ret;
}
