# Case File 3: KeyCycle

VaultToken's trail led Wren Castellano one layer further into
Ironveil's internal tooling: KeyCycle, the service that hands every
other internal tool its short-lived credentials. No key to recover
here, either -- just a single bootstrap value, minted once when the
process starts and never touched again.

Wren asked the obvious question: minted from what? The answer was the
same one that shows up in half the "quick fix" tickets Ironveil never
filed -- the process seeds itself from the wall clock the moment it
boots. Nothing about the value itself is secret. Only the exact second
it was generated is, and a service that tells you its own uptime on
request has already given that away too.

Wren didn't need to break the generator. They needed a stopwatch and a
narrow enough window.
