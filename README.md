# Ironveil Systems -- KeyCycle

![banner](banner.jpeg)

**Difficulty: Intermediate tier.** The third box of **Ironveil
Systems**, a new 8-tier reverse-engineering/cryptography game -- a
separate ladder from [The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating applied-crypto/RE audit of Ironveil's
proprietary, never-independently-reviewed in-house protocols, climbing
toward a full protocol-and-binary compromise in later tiers.

This box: a custom TCP service ("KeyCycle") that mints a one-time
admin bootstrap value from `rand()`, seeded from the server's own wall
clock at startup -- reverse-engineer the stripped binary to confirm
the seeding scheme, use the service's own reported uptime to pin down
roughly when it started, then replay the exact same seed-and-draw
sequence offline across a narrow time window until one candidate's
output is accepted. No cryptographic break required, no bytes of the
real admin token ever observed -- the seed is the whole vulnerability.
The recovered value leaks a credential, used for an SSH foothold and a
sudo/GTFOBins (`find`) privilege escalation. 10 real flags, no decoys.

> "Minted once, at boot, from the wall clock. Nothing about the value
> is secret. Only the second it was generated is -- and a service that
> announces its own uptime has already given that away too." — see
> [`STORY.md`](STORY.md) for the full case file.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/keycycled.c`, `docker/entrypoint.sh`,
the per-team `CTF_SECRET`/HMAC flag scheme) which the orchestrator
pulls in as a git submodule under its own
`boxes-src/ironveil-intermediate-keycycle/`.

To build and run it standalone for testing (from this repo's root):
```bash
docker build -t ctf-boxes/ironveil-intermediate-keycycle:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 7423:7423 -p 22:22 \
    ctf-boxes/ironveil-intermediate-keycycle:latest
```

You'll need a disassembler (Ghidra, radare2) or just `objdump`/`strings`
to confirm the seeding scheme, a small C program (or anything that can
call the real glibc `srand()`/`rand()` -- Python's own `random` module
is a different generator and will NOT reproduce the right values) to
replay candidate seeds, and a way to speak the raw TCP protocol (`nc`,
or a short script) to query the service and submit guesses.

## Flag format

`HLC{xxxxxxxxxx}` — submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- Some things in this box are honeypots — red herrings that cost you time,
  not flags. Nothing shaped like a flag is fake.
- Don't attack this box over a shared or public network.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
