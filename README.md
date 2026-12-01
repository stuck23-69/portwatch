# portwatch

Watch one host and report which ports opened or closed since the last scan.

Each run saves the open ports and a timestamp in `portwatch.json` next to
`portwatch.py`. The file keeps the last 10 scans for each target. The next
run compares against the newest saved scan.

## Requirements

- Python 3
- `nmap` on `PATH`
- Root, or `CAP_NET_RAW`, for the default SYN scan (`-sS`)
- `requests` for `--ai` (`python3 -m pip install requests`)
- A local Ollama server and the `qwen2.5:1.5b` model for `--ai`
- Tor listening on `127.0.0.1:9050` for `--tor`

## Examples

```bash
sudo python3 portwatch.py 192.168.1.10
sudo python3 portwatch.py 192.168.1.10 --interval 300
sudo python3 portwatch.py 192.168.1.10 --ai
python3 portwatch.py 192.168.1.10 --tor
sudo python3 portwatch.py 192.168.1.10 --no-banner
```

`--interval` scans once, waits that many seconds, then scans again until you
press Ctrl+C. The flags can be combined.

## What the scan is

The default command is:

```text
nmap -Pn -sS -T4 -F TARGET
```

`-F` scans the top 100 ports. The script adds `-oG -` so it can read the
result. That does not change which ports are scanned.

Tor mode checks that `127.0.0.1:9050` speaks SOCKS5, then runs a TCP connect
scan through it:

```text
nmap -Pn -sT -T4 -F --proxies socks4://127.0.0.1:9050 TARGET
```

Nmap proxies connect scans with SOCKS4. Tor accepts SOCKS4 on its SOCKS5 port.
SYN packets cannot travel through a proxy. Nmap resolves hostnames on this
machine, then connects through Tor.

## Edit the script

The scan flags, Tor address, Ollama model, prompt, and animation frames are
at the top of `portwatch.py`.

To run without root, change `NMAP_FLAGS` from `-sS` to `-sT`.

The animation is eight ASCII frames. It clears the screen once, redraws each
frame at the top-left for about 0.1 seconds, and loops twice.

## History file

`portwatch.json` looks like this:

```json
{
  "version": 1,
  "targets": {
    "192.168.1.10": [
      {
        "time": "2026-12-01T01:20:00+06:00",
        "via": "direct",
        "ports": [
          {"port": 22, "proto": "tcp", "service": "ssh"}
        ]
      }
    ]
  }
}
```

Running with `sudo` creates that file as root. Later runs without `sudo` then
need permission to update it.

## When something is missing

- No `nmap`: the script says it is not installed or not on `PATH`.
- SYN scan without root: it tells you to re-run with `sudo`, or to switch `-sS` to `-sT`.
- `--tor` while Tor is down: it says nothing is listening on `127.0.0.1:9050`.
- `--ai` while Ollama is down, or the model is missing: it prints how to start Ollama or pull the model.
- A bad target or a bad `--interval`: it prints an error and exits.
