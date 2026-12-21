# DNSgauge

DNSgauge is a command-line tool that helps an individual client answer a practical question:

`Which DNS resolver is best for this machine, on this network, right now?`

It benchmarks your current resolver alongside curated public candidates, uses a client-representative workload, validates suspicious answers against a baseline set, and recommends the resolver that best balances correctness, reliability, and tail latency.

## What Changed

DNSgauge no longer presents itself as an “absolute fastest DNS benchmark.” It is now opinionated about measurement truth:

- Correctness matters more than raw speed.
- NXDOMAIN rewriting and suspicious answers are penalized heavily.
- Cold and warm behavior are shown separately.
- The current machine setup is inspected before recommendations are made.
- Workloads come from browser history, system caches, a public corpus, or a user-supplied file.

## Features

- `recommend`, `bench`, and `inspect` subcommands
- UDP, DoH, DoT, DoH3 (HTTP/3) and DoQ (DNS over QUIC) benchmarking
- macOS, Linux, and Windows resolver discovery
- Current resolver inclusion by default
- IPv4 and IPv6 UDP defaults (IPv6 ones are included in `--family auto` only when an IPv6 test query gets a reply)
- Correctness-aware scoring with baseline comparison
- Controlled NXDOMAIN cases to catch rewrite behavior
- Cold vs warm pass reporting
- Table and JSON output formats
- Manual switch guidance for macOS, Linux, and Windows: exact commands for the active interface, printed and never run

## Installation

Requires Python 3.10+ (Homebrew handles this for you).

### Homebrew
```bash
brew install themorgantown/dnsgauge/dnsgauge
```

### pipx
macOS / Linux:
```bash
python3 -m pip install --user pipx
python3 -m pipx ensurepath
pipx install .
```

Windows PowerShell:
```powershell
py -m pip install --user pipx
py -m pipx ensurepath
pipx install .
```

### uv
```bash
uv tool install .
```

### DoH3 and DoQ
DoH3 and DoQ need the optional `aioquic` package. Without it, DNSgauge skips those two protocols and prints a note.
```bash
pipx install '.[quic]'      # or: uv tool install '.[quic]', pip install '.[quic]'
```
The Homebrew formula does not include `aioquic` yet, so Homebrew installs test UDP, DoH and DoT only.

### Source Install
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

## Usage

### Default Recommendation
```bash
dnsgauge
```

### Inspect Current Setup Only
```bash
dnsgauge inspect
```

### Raw Benchmark Data
```bash
dnsgauge bench --format json
```

### Use a Custom Workload File
```bash
dnsgauge recommend --workload file --domains-file ./domains.txt
```
One domain per line; `#` starts a comment.

### Force IPv6-Only Testing Where Available
```bash
dnsgauge recommend --family ipv6
```

### Test Only Some Transports
```bash
dnsgauge recommend --protocols dot,doh3,doq
```

### Browser-History-Based Workload
```bash
dnsgauge recommend --workload browser
```

## Commands

### `dnsgauge recommend`
Recommendation-oriented output. Prints:

- current setup
- ranked resolver table
- best recommendation
- confidence level
- caveats
- OS-specific switch guidance

### `dnsgauge bench`
Benchmark-oriented output. Same measurements, but optimized for comparison and JSON export.

### `dnsgauge compare A.json B.json [--format table|json]`
Compares two JSON reports from `bench` or `recommend --format json`, matching resolvers by `resolver_id`. Shows score, p95 and correctness for A and B with deltas (B minus A). Resolvers present in only one file are marked missing. A missing, invalid or wrong `schema_version` file prints an error and exits with status 2.

### `dnsgauge inspect`
Shows detected interfaces, system resolvers, resolver family, and notes like split-DNS, VPN interface or local stub detection when available. A VPN is guessed from the interface name of a configured resolver (for example `utun`, `wg`, `tailscale`); split DNS is not detected on Windows.

## Important Flags

| Flag | Meaning |
| :--- | :--- |
| `--workload {auto,browser,system,public,file}` | Choose where test domains come from (default `public`). `auto` and `browser` read local browser history and send those hostnames to every tested resolver |
| `--no-dnssec-check` | Skip the DNSSEC probe (one extra query per resolver for `dnssec-failed.org`, which a validating resolver answers with SERVFAIL) |
| `--domains-file PATH` | Use an exact domain list |
| `--family {auto,ipv4,ipv6,both}` | `ipv4`/`ipv6` pin every transport to that family (DoH then ignores proxy environment variables). `auto` (default) adds the IPv6 UDP defaults only when a 1s test query to `2606:4700:4700::1111` gets a reply; `both` always adds them |
| `--dot HOST[:PORT]` | Add a custom DoT server (also `tls://HOST[:PORT]`). Repeatable. Shown as provider `Custom`, id `custom-dot-N` |
| `--doh3 URL` | Add a custom DoH3 endpoint (`https://...`). Repeatable. Needs the `quic` extra; skipped without it |
| `--doq HOST[:PORT]` | Add a custom DoQ server (also `quic://HOST[:PORT]`). Repeatable. Needs the `quic` extra; skipped without it |
| `--providers LIST` | Only test these providers, comma-separated and case-insensitive, for example `cloudflare,quad9,current,custom`. `current` is your system resolver(s). Unknown names are rejected with the valid list |
| `--protocols LIST` | Transports to test, comma-separated: `udp,doh,dot,doh3,doq` (default: all) |
| `--bootstrap-mode {measure,separate,skip}` | Time the hostname lookup for DoH, DoT, DoH3 and DoQ and report it separately (`separate`, default), or `skip` it. `measure` is kept and now does the same as `separate`: the lookup time is no longer added to any query latency |
| `--correctness-baseline VALUE` | Add a baseline resolver id or provider name |
| `--include-current` / `--no-current` | Include or skip current system resolvers |
| `--format {table,json}` | Human or machine-readable output |
| `--verbose` | Table only: add jitter, setup ms, DNSSEC, timeout %, filtered % and policy columns (the table always shows p50) |
| `--output PATH` | Write the table or JSON report to `PATH` instead of stdout; prints `wrote PATH` to stderr |
| `--quiet` | Suppress the progress line and informational notes (including `wrote PATH`); errors still print |
| `--passes N` | Number of passes; pass 1 is cold, later passes are warm |
| `--pace-ms N` | Delay between queries to the same resolver, to reduce load bias (default 40) |
| `--workers N` | Resolvers benchmarked in parallel (default 4; 1 is sequential). Each resolver's queries stay sequential |
| `--max-consecutive-failures N` | Stop querying a resolver after N transport failures in a row (default 5; 0 disables) |
| `--seed N` | Reproducible workload and per-resolver query order |

## How DNSgauge Decides

### 1. Workload Selection
Default workload mode is `public`: a built-in corpus of popular domains, plus controlled NXDOMAIN test cases added automatically.

Opt in to other sources with `--workload browser` (browser history), `--workload auto` (browser history if readable, else the public corpus), `--workload system`, or `--domains-file`.

### Answer validation
- HTTPS/SVCB answers are compared on priority, target and the `alpn`, `port`, `no-default-alpn` and `mandatory` params only; `ipv4hint`, `ipv6hint` and `ech` vary by CDN location and are ignored.
- A/AAAA answers made only of unspecified, loopback, private, CGNAT (100.64/10) or link-local addresses are `blocked` (a sinkhole) when a baseline answered with a public address. If the baseline is private too, nothing is flagged.
- Each default resolver has a filtering `policy` (`unfiltered`, `malware`, `adblock`; current and custom resolvers are `unknown`). For `malware` and `adblock` resolvers, `blocked` and NXDOMAIN answers for names a baseline resolves are counted in `filtered_pct`, not `suspicious_pct`, and add a caveat like `blocked 12% of queries (adblock policy)`. They still do not count as correct.
- After its queries each resolver gets one `dnssec-failed.org` A query. SERVFAIL sets `dnssec_validating` to true, NOERROR to false (with a caveat), timeout or error to null. The probe is not part of any statistic and is skipped when the circuit breaker opened.
- JSON results add `policy`, `filtered_pct` and `dnssec_validating`; each measurement adds `policy`.

### 2. Correctness Validation
DNSgauge does not treat “a response arrived” as enough.

It compares each resolver against a correctness baseline and looks for:

- NXDOMAIN rewriting
- unexpected `SERVFAIL`
- empty answers where the baseline has data
- `HTTPS` / `SVCB` answer mismatches

### 3. Scoring
Resolvers are ranked with correctness first:

- answer correctness
- transport success / reachability
- semantic success
- p95 and p99 latency
- p50 latency and jitter

The score is out of 100.

A fast resolver that rewrites answers should not beat a slightly slower resolver that behaves correctly.

## Output Notes

### Current Setup
Printed before results to avoid benchmarking without context. This section attempts to detect:

- active interface
- configured resolvers
- resolver family
- local stubs and caches
- split-DNS and VPN hints

### Cold vs Warm
- `Cold`: pass 1
- `Warm`: passes 2+

If you only run one pass, warm metrics are intentionally blank.

Each resolver runs all of pass 1 before pass 2, in its own shuffled order.

### Setup Time, Reconnects and Skipped Queries
- DoH, DoT, DoH3 and DoQ get one unscored `. NS` query first. Its latency, TCP/TLS/QUIC handshake included, is the JSON field `setup_ms` (`null` if it failed, and for UDP). Cold and warm latencies therefore exclude the handshake. `bootstrap_ms` (hostname lookup) is reported next to it.
- A DoT, DoH3 or DoQ connection the server closed while idle is reopened, and only the successful attempt is timed. JSON counts these in `reconnects` (per resolver) and flags the query with `reconnected`. DoH reconnects happen inside the HTTP client and are not counted.
- After `--max-consecutive-failures` transport failures in a row, the resolver's remaining queries are recorded as failed with `semantic_kind: "skipped"`, so totals stay comparable. JSON sets `circuit_open` and a caveat says so.

### Keep vs Switch
If your current resolver has at least 99% correctness, a p95 within 5 ms of the best resolver and a score within 3 points of it, `recommend` tells you to keep it and prints no switch steps. Table output shows `Keep current:` instead of `Winner:`; JSON sets `recommendation.keep_current` to `true`, `winner` to the current resolver and `switch_steps` to `[]`.

### Recommendation Confidence
Confidence is based on:

- correctness level
- score margin over the runner-up (`high` needs at least 4 points)
- sample quality

## Privacy

Browser-history workload mode reads history locally:

- the opt-in `auto` and `browser` workloads read recent browser-history hostnames when they can (Chrome, Edge, Brave, Safari and Firefox on macOS)
- each hostname is sent to every tested resolver, and a notice is printed when this happens; the default `public` workload avoids it
- DNSgauge does not upload browsing history anywhere else
- no telemetry is sent
- if history cannot be read, DNSgauge falls back to the public corpus

## Cross-Platform Notes

### macOS
- Resolver discovery uses `scutil --dns`
- Switch guidance prints a `networksetup -setdnsservers "<service>" <ip>` command; the service name is looked up from the active device with `networksetup -listallhardwareports` (falls back to `Wi-Fi`)

### Linux
- Resolver discovery prefers `resolvectl status`
- Falls back to `/etc/resolv.conf`
- Switch guidance prints `resolvectl dns <interface> <ip>` and an `nmcli` line for a persistent change; the NetworkManager connection name is left for you to fill in

### Windows
- Resolver discovery uses PowerShell `Get-DnsClientServerAddress`
- Switch guidance prints a `Set-DnsClientServerAddress -InterfaceAlias "<alias>"` command
- Cache-based workloads use `Get-DnsClientCache` when available

## Development

Code lives in the `src/dnsgauge/` package (`models`, `system`, `workload`, `transports`, `runner`, `scoring`, `render`, `cli`); tests are in `tests/`.

```bash
uv pip install -e '.[quic,dev]'
```

### Tests
```bash
python3 -m unittest discover -s tests -p 'test_*.py'
```

### Lint
```bash
ruff check src tests
ruff format --check src tests
mypy src
```

### Basic Smoke Runs
```bash
python3 -m dnsgauge inspect
python3 -m dnsgauge recommend --domains 2 --passes 1
python3 -m dnsgauge bench --format json --domains 1 --passes 1
```

### Releasing
1. Bump `version` in `pyproject.toml` and merge to `main`.
2. Push a tag: `git tag v1.3.0 && git push origin v1.3.0`.

The `Release` workflow runs CI, publishes the GitHub release, and updates `url` and `sha256` in `Formula/dnsgauge.rb`. Prerelease tags (`v1.3.0-rc1`) skip the formula update. To rerun only the formula update, run the "Sync Homebrew Formula" workflow by hand with the tag.

### Homebrew Formula
- `scripts/test_homebrew.sh` installs the working tree through a temporary `local/test` tap, then runs `brew test` and `brew audit`.
- `scripts/update_resources.sh` refreshes the formula's `resource` blocks after dependency changes.
- If Homebrew reports `Formulae found in multiple taps`, remove the test tap: `brew uninstall --force local/test/dnsgauge; brew untap local/test`.

## Limitations

- Resolvers run in parallel, so on a slow or saturated link they can affect each other's latency; use `--workers 1` to rule that out.
- Bootstrap timing looks up each endpoint hostname once per run; transports that share a hostname report the same value. IP-literal endpoints have no bootstrap time.
- DoH bootstrap timing is measured separately, but transport stacks can still behave differently in real applications.
- Answer correctness uses conservative heuristics to avoid false positives, especially for CDN-heavy `A` and `AAAA` records.
- System-wide custom DoH configuration is still OS-specific; DNSgauge only prints manual guidance.
- DoT, DoH3 and DoQ defaults cover only providers that served each protocol when last checked: DoT for all six; DoH3 for all except OpenDNS; DoQ for Quad9, AdGuard and NextDNS.
- DoT, DoH3 and DoQ keep one connection per resolver open for the run, as DoH already does: the priming query pays for the TLS or QUIC handshake, and later queries reuse the connection. A connection the server closed while idle is reopened once. A DoH3 or DoQ connect tries one address per IP family and splits `--timeout` between them.

## License

MIT License.
