-- Earlier pipeline versions stored placeholder step durations and invented risk
-- factor titles. This removes exactly those values. Safe to run more than once.
UPDATE pcap_analysis_runs SET step_durations = '{}'::jsonb
WHERE step_durations = '{"validate": 1.2, "extract_flows": 4.8, "reassemble_sessions": 14.1, "extract_iocs": 6.3, "match_cve": 8.7, "score_severity": 3.9}'::jsonb;

UPDATE pcap_severity_scores SET top_risk_factors = COALESCE((
    SELECT jsonb_agg(factor) FROM jsonb_array_elements(top_risk_factors) AS factor
    WHERE factor->>'title' NOT LIKE '%external IPs on port 4444 (C2 beaconing suspect)'
      AND factor->>'title' NOT LIKE 'HTTP/2 Rapid Reset framing flood%'
), '[]'::jsonb)
WHERE top_risk_factors::text LIKE '%on port 4444 (C2 beaconing suspect)%'
   OR top_risk_factors::text LIKE '%HTTP/2 Rapid Reset framing flood%';
