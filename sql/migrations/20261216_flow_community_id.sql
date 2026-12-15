-- Community ID v1 of each TCP/UDP flow, so a flow can be looked up in Zeek, Suricata, Arkime or Wireshark.
ALTER TABLE pcap_flows ADD COLUMN IF NOT EXISTS community_id VARCHAR(64);
CREATE INDEX IF NOT EXISTS ix_pcap_flows_community_id ON pcap_flows (community_id);
