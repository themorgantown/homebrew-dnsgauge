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
- Manual switch guidance for macOS, Linux, and Windows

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

### `dnsgauge inspect`
Shows detected interfaces, system resolvers, resolver family, and notes like split-DNS, VPN interface or local stub detection when available. A VPN is guessed from the interface name of a configured resolver (for example `utun`, `wg`, `tailscale`); split DNS is not detected on Windows.

## Important Flags

| Flag | Meaning |
| :--- | :--- |
| `--workload {auto,browser,system,public,file}` | Choose where test domains come from |
| `--domains-file PATH` | Use an exact domain list |
| `--family {auto,ipv4,ipv6,both}` | `ipv4`/`ipv6` pin every transport to that family (DoH then ignores proxy environment variables). `auto` (default) adds the IPv6 UDP defaults only when a 1s test query to `2606:4700:4700::1111` gets a reply; `both` always adds them |
| `--protocols LIST` | Transports to test, comma-separated: `udp,doh,dot,doh3,doq` (default: all) |
| `--bootstrap-mode {measure,separate,skip}` | Control how hostname bootstrap resolution is handled for DoH, DoT, DoH3 and DoQ |
| `--correctness-baseline VALUE` | Add a baseline resolver id or provider name |
| `--include-current` / `--no-current` | Include or skip current system resolvers |
| `--format {table,json}` | Human or machine-readable output |
| `--passes N` | Number of passes; pass 1 is cold, later passes are warm |
| `--pace-ms N` | Delay between queries to reduce load bias |

## How DNSgauge Decides

### 1. Workload Selection
Default workload mode is `auto`.

Priority:
1. Browser history, if recent domains can be read locally
2. Public fallback corpus
3. Controlled NXDOMAIN test cases added automatically

You can override this with `--workload system`, `--workload public`, or `--domains-file`.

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

### Recommendation Confidence
Confidence is based on:

- correctness level
- score margin over the runner-up (`high` needs at least 4 points)
- sample quality

## Privacy

Browser-history workload mode reads history locally:

- the default `auto` workload reads recent browser-history hostnames when it can (Chrome, Edge, Brave, Safari and Firefox on macOS)
- each hostname is sent to every tested resolver, and a notice is printed when this happens; use `--workload public` to avoid it
- DNSgauge does not upload browsing history anywhere else
- no telemetry is sent
- if history cannot be read, DNSgauge falls back to the public corpus

## Cross-Platform Notes

### macOS
- Resolver discovery uses `scutil --dns`
- Manual switch guidance targets System Settings DNS configuration

### Linux
- Resolver discovery prefers `resolvectl status`
- Falls back to `/etc/resolv.conf`
- Switch guidance is generic because Linux network stacks vary by distro and desktop

### Windows
- Resolver discovery uses PowerShell `Get-DnsClientServerAddress`
- Cache-based workloads use `Get-DnsClientCache` when available

## Development

### Tests
```bash
python3 -m unittest discover -s tests -p 'test_*.py'
```

### Basic Smoke Runs
```bash
python3 -m src.dnsgauge inspect
python3 -m src.dnsgauge recommend --domains 2 --passes 1
python3 -m src.dnsgauge bench --format json --domains 1 --passes 1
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

- Bootstrap timing looks up each endpoint hostname once per run; transports that share a hostname report the same value. IP-literal endpoints have no bootstrap time.
- DoH bootstrap timing is measured separately, but transport stacks can still behave differently in real applications.
- Answer correctness uses conservative heuristics to avoid false positives, especially for CDN-heavy `A` and `AAAA` records.
- System-wide custom DoH configuration is still OS-specific; DNSgauge only prints manual guidance.
- DoT, DoH3 and DoQ defaults cover only providers that served each protocol when last checked: DoT for all six; DoH3 for all except OpenDNS; DoQ for Quad9, AdGuard and NextDNS.
- DoT, DoH3 and DoQ keep one connection per resolver open for the run, as DoH already does: the first query to each resolver includes the TLS or QUIC handshake, and later queries reuse the connection. A connection the server closed while idle is reopened once. A DoH3 or DoQ connect tries one address per IP family and splits `--timeout` between them.

## License

MIT License.
