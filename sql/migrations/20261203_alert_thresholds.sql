-- Sensible alert levels, and the network rules. The old CPU 5% / RAM 50% test levels raised
-- an alert, an investigation and a capture nearly every minute on an idle host.
-- Only rows still holding those old defaults change; a level someone set is kept.
UPDATE system_alert_thresholds SET warning_val = 80.0, critical_val = 95.0, updated_at = NOW()
 WHERE id = 'cpu' AND warning_val = 5.0 AND critical_val = 80.0;
UPDATE system_alert_thresholds SET warning_val = 85.0, critical_val = 95.0, updated_at = NOW()
 WHERE id = 'ram' AND warning_val = 50.0 AND critical_val = 85.0;

-- Only where defaults were never seeded: a default an operator deleted stays deleted (see sql/migrate.sh).
INSERT INTO system_alert_thresholds (id, name, chart, metric_key, units, warning_val, critical_val, description)
SELECT * FROM (VALUES
  ('packets', 'inbound_packet_rate', 'net.packets', 'rx_packets_per_sec', 'packets/s', 20000.0, 50000.0, 'Packets received per second on the busiest interface'),
  ('bandwidth', 'inbound_bandwidth', 'net.bandwidth', 'rx_mbit_per_sec', 'Mbit/s', 400.0, 800.0, 'Traffic received on the busiest interface'),
  ('half_open', 'half_open_connections', 'net.tcp_half_open', 'syn_recv', 'connections', 50.0, 100.0, 'TCP connections waiting for the client to finish the handshake (SYN flood)')
) AS defaults (id, name, chart, metric_key, units, warning_val, critical_val, description)
WHERE NOT EXISTS (SELECT 1 FROM palantir_schema_migrations WHERE version = 'seed-defaults')
ON CONFLICT (id) DO NOTHING;
