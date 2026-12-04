-- How much packet history each host keeps (set in Settings). NULL means the default of 15 minutes / 300 MB.
ALTER TABLE monitored_nodes ADD COLUMN IF NOT EXISTS pcap_history_minutes INT;
ALTER TABLE monitored_nodes ADD COLUMN IF NOT EXISTS pcap_max_size_mb INT;
