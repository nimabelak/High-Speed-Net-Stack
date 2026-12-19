// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE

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

#define NANOSECONDS_PER_SECOND 1000000000ULL

struct monitor_opts {
	struct config cfg;
	double interval;
	double threshold;
	bool verbose_sources;
	bool quiet;
};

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

static volatile sig_atomic_t stop_requested;

static void handle_signal(int sig)
{
	(void)sig;
	stop_requested = 1;
}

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

static __u64 monotonic_ns(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		perror("ERR: clock_gettime");
		exit(EXIT_FAILURE);
	}
	return (__u64)ts.tv_sec * NANOSECONDS_PER_SECOND + (__u64)ts.tv_nsec;
}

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

static void sort_samples(struct sample_set *set)
{
	if (set->count > 1)
		qsort(set->items, set->count, sizeof(set->items[0]),
		      source_sample_compare);
}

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

static int collect_snapshot(int map_fd, struct sample_set *set,
			    void *pcpu_values, int nr_cpus, size_t stride)
{
	struct syn_key prev_key;
	struct syn_key next_key;
	bool have_prev = false;

	set->count = 0;

	for (;;) {
		int i;
		__u64 total = 0;

		if (bpf_map_get_next_key(map_fd,
					 have_prev ? &prev_key : NULL,
					 &next_key) != 0) {
			if (errno == ENOENT)
				return 0;
			fprintf(stderr, "ERR: bpf_map_get_next_key: %s\n",
				strerror(errno));
			return -1;
		}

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

static int calculate_rates(const struct sample_set *prev,
			   const struct sample_set *cur, double elapsed,
			   double threshold, struct rate_list *rates,
			   __u64 *total_packets, size_t *suspicious)
{
	size_t i;

	rates->count = 0;
	*total_packets = 0;
	*suspicious = 0;

	for (i = 0; i < cur->count; i++) {
		const struct source_sample *sample = &cur->items[i];
		__u64 prev_packets = sample_set_find(prev, &sample->key);
		__u64 delta;
		double rate;

		if (sample->packets >= prev_packets)
			delta = sample->packets - prev_packets;
		else
			delta = sample->packets;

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

	if (rates->count > 1)
		qsort(rates->items, rates->count, sizeof(rates->items[0]),
		      rate_entry_compare);

	return 0;
}

static void print_interval(const struct rate_list *rates, double uptime,
			   double elapsed, __u64 total_packets,
			   size_t suspicious, double threshold,
			   bool verbose_sources, bool quiet)
{
	size_t i;

	if (!quiet) {
		printf("[%8.3fs] window=%.3fs total=%llu (%0.2f SYN/s) "
		       "active=%zu suspicious=%zu\n",
		       uptime, elapsed, (unsigned long long)total_packets,
		       elapsed > 0.0 ? (double)total_packets / elapsed : 0.0,
		       rates->count, suspicious);
	}

	for (i = 0; i < rates->count; i++) {
		const struct rate_entry *entry = &rates->items[i];
		bool is_suspicious = entry->rate > threshold;
		char addr[INET6_ADDRSTRLEN];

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

int main(int argc, char **argv)
{
	enum {
		OPT_UNLOAD_ALL = 1000,
	};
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
	struct monitor_opts opts = {
		.cfg = {
			.ifindex = -1,
			.attach_mode = XDP_MODE_UNSPEC,
		},
		.interval = 1.0,
		.threshold = 100.0,
	};
	struct bpf_map_info info = {};
	struct bpf_map_info expected = {
		.type = BPF_MAP_TYPE_PERCPU_HASH,
		.key_size = sizeof(struct syn_key),
		.value_size = sizeof(struct syn_count),
		.max_entries = SYN_MAP_MAX_ENTRIES,
	};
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

	strncpy(opts.cfg.filename, "xdp_prog_kern.o",
		sizeof(opts.cfg.filename) - 1);
	strncpy(opts.cfg.progname, "xdp_syn_monitor",
		sizeof(opts.cfg.progname) - 1);

	while ((opt = getopt_long(argc, argv, "hd:i:t:f:p:SNAU:vq",
				  long_options, NULL)) != -1) {
		switch (opt) {
		case 'h':
			usage(stdout, argv[0]);
			return EXIT_OK;
		case 'd':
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
			if (parse_double_option("interval", optarg, false,
						&opts.interval) != 0)
				return EXIT_FAIL_OPTION;
			break;
		case 't':
			if (parse_double_option("threshold", optarg, true,
						&opts.threshold) != 0)
				return EXIT_FAIL_OPTION;
			break;
		case 'f':
			if (strlen(optarg) >= sizeof(opts.cfg.filename)) {
				fprintf(stderr, "ERR: filename too long\n");
				return EXIT_FAIL_OPTION;
			}
			strncpy(opts.cfg.filename, optarg,
				sizeof(opts.cfg.filename) - 1);
			opts.cfg.filename[sizeof(opts.cfg.filename) - 1] = '\0';
			break;
		case 'p':
			if (strlen(optarg) >= sizeof(opts.cfg.progname)) {
				fprintf(stderr, "ERR: progname too long\n");
				return EXIT_FAIL_OPTION;
			}
			strncpy(opts.cfg.progname, optarg,
				sizeof(opts.cfg.progname) - 1);
			opts.cfg.progname[sizeof(opts.cfg.progname) - 1] = '\0';
			break;
		case 'S':
			opts.cfg.attach_mode = XDP_MODE_SKB;
			break;
		case 'N':
			opts.cfg.attach_mode = XDP_MODE_NATIVE;
			break;
		case 'A':
			opts.cfg.attach_mode = XDP_MODE_UNSPEC;
			break;
		case 'U':
			opts.cfg.do_unload = true;
			if (parse_u32_option("unload id", optarg,
					     &opts.cfg.prog_id) != 0)
				return EXIT_FAIL_OPTION;
			break;
		case OPT_UNLOAD_ALL:
			opts.cfg.unload_all = true;
			break;
		case 'v':
			opts.verbose_sources = true;
			break;
		case 'q':
			opts.quiet = true;
			break;
		default:
			usage(stderr, argv[0]);
			return EXIT_FAIL_OPTION;
		}
	}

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

	if (opts.interval > 86400.0) {
		fprintf(stderr, "ERR: interval is too large\n");
		return EXIT_FAIL_OPTION;
	}
	interval_ns = (__u64)(opts.interval * (double)NANOSECONDS_PER_SECOND);
	if (!interval_ns) {
		fprintf(stderr, "ERR: interval is too small\n");
		return EXIT_FAIL_OPTION;
	}

	program = load_bpf_and_xdp_attach(&opts.cfg);
	if (!program) {
		fprintf(stderr, "ERR: failed to load and attach XDP program\n");
		return EXIT_FAIL_BPF;
	}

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

	if (install_signal_handlers() != 0) {
		ret = EXIT_FAIL;
		goto out;
	}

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

	deadline = prev_ts + interval_ns;

	while (!stop_requested) {
		__u64 cur_ts;
		double elapsed;
		double uptime;

		sleep_until(deadline);
		if (stop_requested)
			break;

		cur_ts = monotonic_ns();
		elapsed = (double)(cur_ts - prev_ts) /
			  (double)NANOSECONDS_PER_SECOND;
		if (elapsed <= 0.0)
			elapsed = opts.interval;
		uptime = (double)(cur_ts - start_ts) /
			 (double)NANOSECONDS_PER_SECOND;

		if (collect_snapshot(map_fd, &cur, pcpu_values, nr_cpus,
				     stride) != 0) {
			ret = EXIT_FAIL_BPF;
			goto out;
		}
		sort_samples(&cur);

		if (calculate_rates(&prev, &cur, elapsed, opts.threshold,
				    &rates, &total_packets, &suspicious) != 0) {
			ret = EXIT_FAIL;
			goto out;
		}
		print_interval(&rates, uptime, elapsed, total_packets,
			       suspicious, opts.threshold,
			       opts.verbose_sources, opts.quiet);

		{
			struct sample_set tmp = prev;

			prev = cur;
			cur = tmp;
		}
		prev_ts = cur_ts;
		deadline = cur_ts + interval_ns;
	}

	ret = EXIT_OK;
	if (!opts.quiet && stop_requested) {
		printf("Stopping monitor...\n");
		fflush(stdout);
	}

out:
	free(prev.items);
	free(cur.items);
	free(rates.items);
	free(pcpu_values);
	detach_program(program, &opts.cfg);
	return ret;
}
