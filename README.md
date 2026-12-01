# reconkit

An interactive, scope-guarded reconnaissance and scanning toolkit for
authorised security testing. One Python file, plain text reports you can
attach to a ticket.

```
reconkit[example.com]> dns example.com
reconkit[example.com]> tls example.com
reconkit[example.com]> http https://example.com
reconkit[example.com]> ports example.com
reconkit[example.com]> brief what should I check next?
reconkit[example.com]> report
```

## Why another recon tool

- **Scope gate first.** Nothing is scanned until you run `authorize <target>`.
  Every network module checks that gate, so a typo in a hostname fails closed.
- **Passive before active.** DNS, WHOIS and TLS inspection are quiet. Port
  scanning, path probing and subdomain brute force are explicit, bounded and
  threaded by a fixed worker count.
- **Readable by humans.** Interactive shell for exploring, `-c` for scripting,
  Markdown + JSON reports for the write-up.
- **No surprises.** Standard library plus [dnspython](https://www.dnspython.org/).
  No telemetry, no shelling out. The only key is an optional RouterPlus key for
  `brief`, and without it nothing leaves your machine.

## Install

```bash
git clone https://github.com/om7833007-cell/reconkit.git && cd reconkit
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
chmod +x reconkit.py
```

Python 3.9+. Without dnspython the tool still runs, but `dns` is limited to
A/AAAA lookups and `subs` is unavailable.

## Use

Interactive shell:

```bash
./reconkit.py
```

Pre-authorise, then run commands non-interactively:

```bash
./reconkit.py -a example.com -c "dns example.com" -c "http https://example.com"
```

| Command | What it does |
|---|---|
| `authorize <target[,target]>` | Declare the scope you are permitted to test (a domain also covers its subdomains) |
| `status` | Scope, settings and how many results are buffered |
| `dns <domain>` | A, AAAA, MX, NS, TXT, CNAME, SOA, CAA |
| `whois <domain>` | Registration summary via IANA + registry referral |
| `tls <host[:port]>` | Verified certificate, chain result, protocol, cipher, SANs |
| `http <url>` | Status, redirect chain, title, server, present/missing security headers |
| `harvest <url>` | Email addresses and links found on a page |
| `ports <host> [--all]` | TCP connect scan: top 63 ports, or 1-1024 with `--all` |
| `paths <url>` | Probe `wordlists/paths.txt`, ignoring catch-all servers |
| `subs <domain>` | Resolve `wordlists/subdomains.txt` against the domain |
| `brief [question]` | Ask an LLM for a triage summary of the collected results |
| `report [path]` | Write `reports/<target>-<timestamp>.md` and `.json` |
| `set <timeout\|threads> <n>` | Tune the scanner |
| `help`, `clear`, `quit` | Shell maintenance |

Options: `--timeout` (default 5s), `--threads` (default 24), `--version`.
`NO_COLOR=1` disables colour.

## AI brief (RouterPlus)

`brief` sends the results already collected in the session to an LLM through
[RouterPlus](https://app.routerplus.com) and prints a short triage summary. It
needs the `openai` package and a key in the environment:

```bash
export ROUTERPLUS_API_KEY=tm_vk_...      # https://app.routerplus.com/console/keys
export ROUTERPLUS_MODEL=gpt-4o-mini      # optional, any id from the model catalog
./reconkit.py -a example.com -c "dns example.com" -c "brief"
```

Copy `.env.example` to `.env` to keep the values out of your shell history
(`.env` is git-ignored). The client is the OpenAI SDK pointed at
`https://api.routerplus.com/v1`. With `ROUTERPLUS_API_KEY` unset it falls back
to the SDK defaults, so `OPENAI_API_KEY` and `OPENAI_BASE_URL` keep working if
you would rather use your current provider. Nothing is sent to the gateway
until you run `brief`, and only the results in the session are sent.

## What it deliberately does not do

No exploitation, credential attacks, brute forcing of logins, fuzzing,
denial-of-service style flooding, or third-party API lookups beyond the
`brief` call you explicitly make. Missing security headers and exposed admin
paths are reported as observations, not as confirmed vulnerabilities —
corroborate them yourself before writing them up.

## Legal

Only use this against systems you own or have written authorisation to test.
The `authorize` gate records intent, it does not grant permission. Unauthorised
scanning is illegal in most jurisdictions and violates most providers' terms.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Tests run entirely against a local throwaway HTTP server — no external traffic.

## Licence

MIT, see [LICENSE](LICENSE).
