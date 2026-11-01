package com.cloudsec.ingest.aws;

import com.cloudsec.config.AwsProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PreDestroy;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudtrail.CloudTrailClient;
import software.amazon.awssdk.services.cloudtrail.model.Event;
import software.amazon.awssdk.services.cloudtrail.model.LookupEventsRequest;
import software.amazon.awssdk.services.cloudtrail.model.LookupEventsResponse;

/**
 * Quick-start ingest: asks the CloudTrail API for recent management events.
 *
 * <p>Needs only {@code cloudtrail:LookupEvents} and no bucket, but the API is throttled to about two
 * requests a second and only covers management events from the last 90 days. Use the S3/SQS poller
 * for anything beyond a demo.
 */
@Component
@ConditionalOnExpression("'${cloudsec.aws.enabled:false}' == 'true' "
        + "and '${cloudsec.aws.mode:LOOKUP}'.equalsIgnoreCase('LOOKUP')")
public class CloudTrailLookupPoller {

    private static final Logger log = LoggerFactory.getLogger(CloudTrailLookupPoller.class);

    /** CloudTrail can surface an event minutes after its eventTime, so each query reaches back this far. */
    private static final Duration OVERLAP = Duration.ofMinutes(10);
    private static final int MAX_PAGES_PER_POLL = 20;

    private final CloudTrailClient client;
    private final CloudTrailPublisher publisher;
    private final ObjectMapper objectMapper;
    private Instant cursor;

    public CloudTrailLookupPoller(AwsProperties properties, CloudTrailPublisher publisher, ObjectMapper objectMapper) {
        this.client = CloudTrailClient.builder().region(Region.of(properties.region())).build();
        this.publisher = publisher;
        this.objectMapper = objectMapper;
        this.cursor = Instant.now().minus(properties.initialLookback());
        log.info("CloudTrail LookupEvents ingest active in {}, starting from {}", properties.region(), cursor);
    }

    @Scheduled(fixedDelayString = "${cloudsec.aws.poll-interval:30s}", initialDelay = 5_000)
    void poll() {
        Instant now = Instant.now();
        Instant start = cursor.minus(OVERLAP);
        try {
            List<JsonNode> records = fetch(start, now);
            // The API returns newest first; the stateful rules need events in the order they happened.
            records.sort(Comparator.comparing(r -> r.path("eventTime").asText()));
            long fresh = records.stream().filter(publisher::publish).count();
            cursor = now;
            if (fresh > 0) {
                log.info("CloudTrail lookup: {} new events since {}", fresh, start);
            }
        } catch (RuntimeException e) {
            // Throttling and expired credentials are routine; keep the cursor and retry next cycle.
            log.warn("CloudTrail lookup failed, will retry: {}", e.toString());
        }
    }

    private List<JsonNode> fetch(Instant start, Instant end) {
        List<JsonNode> records = new ArrayList<>();
        String token = null;
        for (int page = 0; page < MAX_PAGES_PER_POLL; page++) {
            LookupEventsResponse response = client.lookupEvents(LookupEventsRequest.builder()
                    .startTime(start)
                    .endTime(end)
                    .maxResults(50)
                    .nextToken(token)
                    .build());
            for (Event event : response.events()) {
                try {
                    records.add(objectMapper.readTree(event.cloudTrailEvent()));
                } catch (Exception e) {
                    log.warn("Unreadable CloudTrail event {}: {}", event.eventId(), e.toString());
                }
            }
            token = response.nextToken();
            if (token == null) {
                break;
            }
        }
        return records;
    }

    @PreDestroy
    void close() {
        client.close();
    }
}
