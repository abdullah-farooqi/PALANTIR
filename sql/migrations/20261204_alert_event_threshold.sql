-- Keep the level an alert crossed, so its history still makes sense after the rule is edited.
ALTER TABLE alert_events ADD COLUMN IF NOT EXISTS threshold DOUBLE PRECISION;
