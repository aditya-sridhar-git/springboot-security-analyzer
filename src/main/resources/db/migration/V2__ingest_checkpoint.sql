-- How far each real audit feed has been read, so a restart resumes instead of re-reading.
-- Lives next to the alerts on purpose: wipe the alerts and the checkpoint goes with them,
-- and the next start backfills from scratch.
CREATE TABLE ingest_checkpoint (
    source      VARCHAR(256)             PRIMARY KEY,
    position    TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at  TIMESTAMP WITH TIME ZONE NOT NULL
);
