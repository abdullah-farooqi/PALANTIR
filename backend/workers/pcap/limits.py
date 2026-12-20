"""Per-run ceilings. Modules read them as limits.X so tests patch one place."""

# shortcut: fixed per-run ceilings, make them settings if real captures hit them.
_STREAM_BUDGET_BYTES = 256 * 1024 * 1024
# Unpacked gzip/deflate bodies of one run, together: a 514 KB capture of small bombs once grew to 574 MB.
_DECODED_BODY_BUDGET_BYTES = 128 * 1024 * 1024
_MAX_ARTIFACTS_PER_RUN = 20_000
_HEARTBEAT_SECONDS = 3.0
# Each flow costs ~1 KB and each TCP session ~4 KB, so a spoofed SYN flood must not grow them unbounded.
_MAX_FLOWS_PER_RUN = 200_000
_MAX_FILES_PER_FORM = 100
