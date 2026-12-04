# Changelog

## Unreleased

- Network Evidence is organised by host: a host's captures, analysis and timeline are one page, snapshots need no investigation, and each snapshot says what it was taken for.
- The files of one snapshot are merged into a single capture and analysed once.
- Packet history is set per host in Settings (default 15 minutes in full detail, 300 MB), applied by the collector and checked against its disk.
- Hosts are collected on their own schedule: offline hosts no longer delay the others, readings are at most a few seconds old, and each is stamped with when it was really taken.
- Container, VM and process changes show the moment the host confirms them; server outages and other failures have plain-language screens with the commands to fix them.
- The host installer no longer needs sudo; the build script pushes `latest` only from `main`.
- Added tshark-based TLS, certificate and QUIC parsing, dropped-packet reporting, real PDF reports and threat-feed matching (from the refactoring branch).

- Added the versioned host-agent `/v1` telemetry, health, capability, log, PCAP, and action contract while retaining legacy routes.
- Added independent category caching, stale status, bounded refresh waits, configurable row limits, and expanded normalized host telemetry.
- Added explicit log-redaction metadata, protected process termination checks, alert-triggered larger-snaplen capture, PCAP digests, packet metadata, and total-byte retention limits.
- Updated backend ingestion to prefer canonical agent responses with legacy fallback and to pass alert capture triggers.
