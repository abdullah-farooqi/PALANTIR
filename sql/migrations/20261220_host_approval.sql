-- A host that enrolls itself with the install token waits here until an admin approves it; until then it is
-- inactive, so nothing polls it. Kept apart from a deactivated host (inactive, not pending), which an admin must
-- register again. Every host that already exists stays approved.
ALTER TABLE monitored_nodes ADD COLUMN IF NOT EXISTS pending_approval BOOLEAN NOT NULL DEFAULT FALSE;
