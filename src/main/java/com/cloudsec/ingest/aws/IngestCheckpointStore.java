package com.cloudsec.ingest.aws;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Remembers how far a real audit feed has been read, in PostgreSQL next to the alerts it produced.
 *
 * <p>Without it every start would replay the whole lookback, and each replay would raise the same
 * alerts again once their suppression windows had lapsed.
 */
@Component
@ConditionalOnProperty(prefix = "cloudsec.aws", name = "enabled", havingValue = "true")
public class IngestCheckpointStore {

    private final JdbcTemplate jdbc;

    public IngestCheckpointStore(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Optional<Instant> load(String source) {
        List<OffsetDateTime> rows = jdbc.query(
                "select position from ingest_checkpoint where source = ?",
                (rs, i) -> rs.getObject(1, OffsetDateTime.class),
                source);
        return rows.stream().findFirst().map(OffsetDateTime::toInstant);
    }

    public void save(String source, Instant position) {
        OffsetDateTime at = OffsetDateTime.ofInstant(position, ZoneOffset.UTC);
        jdbc.update("""
                insert into ingest_checkpoint (source, position, updated_at) values (?, ?, now())
                on conflict (source) do update set position = excluded.position, updated_at = now()
                """, source, at);
    }
}
