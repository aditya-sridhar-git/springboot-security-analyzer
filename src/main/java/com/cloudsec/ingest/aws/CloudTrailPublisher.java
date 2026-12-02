package com.cloudsec.ingest.aws;

import com.cloudsec.config.AnalyzerProperties;
import com.cloudsec.model.CloudAuditEvent;
import com.cloudsec.repository.AuditEventRepository;
import com.fasterxml.jackson.databind.JsonNode;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;

/**
 * Maps CloudTrail records and writes them to the events topic, dropping ones already published.
 *
 * <p>Both pollers can hand over the same record twice (LookupEvents windows overlap on purpose, SQS
 * delivers at least once), so a bounded set of recent event ids sits in front of Kafka. That set is
 * lost on restart, when the poller re-reads the overlap before its checkpoint, so the audit archive
 * is the second check.
 */
@Component
@ConditionalOnProperty(prefix = "cloudsec.aws", name = "enabled", havingValue = "true")
public class CloudTrailPublisher {

    private static final Logger log = LoggerFactory.getLogger(CloudTrailPublisher.class);
    private static final int RECENT_IDS = 20_000;

    private final CloudTrailRecordMapper mapper;
    private final KafkaTemplate<String, Object> kafka;
    private final AuditEventRepository archive;
    private final AnalyzerProperties analyzerProperties;
    private final Counter published;
    private final Counter skipped;
    private final AtomicReference<Instant> lastEventTime = new AtomicReference<>();

    private final Map<String, Boolean> recentIds = new LinkedHashMap<>() {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
            return size() > RECENT_IDS;
        }
    };

    public CloudTrailPublisher(CloudTrailRecordMapper mapper,
                               KafkaTemplate<String, Object> kafka,
                               AuditEventRepository archive,
                               AnalyzerProperties analyzerProperties,
                               MeterRegistry meters) {
        this.mapper = mapper;
        this.kafka = kafka;
        this.archive = archive;
        this.analyzerProperties = analyzerProperties;
        this.published = Counter.builder("cloudsec.aws.events.published")
                .description("CloudTrail records written to Kafka")
                .register(meters);
        this.skipped = Counter.builder("cloudsec.aws.events.skipped")
                .description("CloudTrail records dropped as duplicates or unmappable")
                .register(meters);
    }

    /** Returns true when the record was new and published. */
    public boolean publish(JsonNode record) {
        Optional<CloudAuditEvent> mapped = mapper.map(record);
        if (mapped.isEmpty() || !firstSighting(mapped.get().eventId()) || archived(mapped.get().eventId())) {
            skipped.increment();
            return false;
        }
        CloudAuditEvent event = mapped.get();
        // Keyed by principal so one identity stays on one partition and the stateful rules see
        // its events in order, exactly as the simulator does.
        kafka.send(analyzerProperties.eventsTopic(), event.principalId(), event);
        published.increment();
        lastEventTime.accumulateAndGet(event.eventTime(),
                (current, next) -> current == null || next.isAfter(current) ? next : current);
        return true;
    }

    /** Event time of the newest record seen, or null before the first one. */
    public Instant lastEventTime() {
        return lastEventTime.get();
    }

    public double publishedCount() {
        return published.count();
    }

    private boolean archived(String eventId) {
        try {
            return archive.existsById(eventId);
        } catch (RuntimeException e) {
            // Better a rare duplicate than a dropped event.
            log.debug("Archive check failed for {}: {}", eventId, e.toString());
            return false;
        }
    }

    private synchronized boolean firstSighting(String eventId) {
        return recentIds.put(eventId, Boolean.TRUE) == null;
    }
}
