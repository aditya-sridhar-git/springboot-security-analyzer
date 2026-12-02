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
import java.util.Optional;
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
import software.amazon.awssdk.services.sts.StsClient;
import software.amazon.awssdk.services.sts.model.GetCallerIdentityResponse;

/**
 * Quick-start ingest: asks the CloudTrail API for recent management events.
 *
 * <p>Needs only {@code cloudtrail:LookupEvents} and no bucket, but the API is throttled to about two
 * requests a second and only covers management events from the last 90 days. Use the S3/SQS poller
 * for anything beyond a demo.
 *
 * <p>The read position is checkpointed in PostgreSQL per account and region: the first start
 * backfills {@code initial-lookback}, every later start resumes where the last one stopped.
 */
@Component
@ConditionalOnExpression("'${cloudsec.aws.enabled:false}' == 'true' "
        + "and '${cloudsec.aws.mode:LOOKUP}'.equalsIgnoreCase('LOOKUP')")
public class CloudTrailLookupPoller {

    private static final Logger log = LoggerFactory.getLogger(CloudTrailLookupPoller.class);

    /** CloudTrail can surface an event minutes after its eventTime, so each query reaches back this far. */
    private static final Duration OVERLAP = Duration.ofMinutes(10);
    /** LookupEvents serves at most 90 days. */
    private static final Duration MAX_LOOKBACK = Duration.ofDays(90);
    /** A safety bound, not a working limit: 100k events. A backfill is never silently truncated below it. */
    private static final int MAX_PAGES_PER_POLL = 2_000;

    private final AwsProperties properties;
    private final CloudTrailClient client;
    private final StsClient sts;
    private final CloudTrailPublisher publisher;
    private final IngestCheckpointStore checkpoints;
    private final ObjectMapper objectMapper;

    /** Resolved on the first successful poll, so missing credentials don't stop the app starting. */
    private String checkpointKey;
    private String ownArn;
    private Instant cursor;

    public CloudTrailLookupPoller(AwsProperties properties,
                                  CloudTrailPublisher publisher,
                                  IngestCheckpointStore checkpoints,
                                  ObjectMapper objectMapper) {
        Region region = Region.of(properties.region());
        this.properties = properties;
        this.client = CloudTrailClient.builder().region(region).build();
        this.sts = StsClient.builder().region(region).build();
        this.publisher = publisher;
        this.checkpoints = checkpoints;
        this.objectMapper = objectMapper;
        log.info("CloudTrail LookupEvents ingest active in {}", properties.region());
    }

    @Scheduled(fixedDelayString = "${cloudsec.aws.poll-interval:30s}", initialDelay = 5_000)
    void poll() {
        try {
            if (checkpointKey == null) {
                resolveStart();
            }
            Instant now = Instant.now();
            Instant start = cursor.minus(OVERLAP);
            Instant oldest = now.minus(MAX_LOOKBACK);
            if (start.isBefore(oldest)) {
                start = oldest;
            }

            List<JsonNode> records = fetch(start, now);
            int fetched = records.size();
            // Every poll is itself a LookupEvents call that CloudTrail records; republishing those
            // would bury the real activity, so drop the analyzer's own polls.
            records.removeIf(r -> isOwnLookup(r, ownArn));
            // The API returns newest first; the stateful rules need events in the order they happened.
            records.sort(Comparator.comparing((JsonNode r) -> r.path("eventTime").asText())
                    .thenComparing(r -> r.path("eventID").asText()));
            long fresh = records.stream().filter(publisher::publish).count();

            cursor = now;
            checkpoints.save(checkpointKey, now);
            if (fresh > 0) {
                log.info("CloudTrail lookup: {} new events since {} ({} fetched, {} own polls skipped)",
                        fresh, start, fetched, fetched - records.size());
            }
        } catch (RuntimeException e) {
            // Throttling and expired credentials are routine; keep the cursor and retry next cycle.
            log.warn("CloudTrail lookup failed, will retry: {}", e.toString());
        }
    }

    private void resolveStart() {
        GetCallerIdentityResponse identity = sts.getCallerIdentity();
        String key = "cloudtrail-lookup:" + identity.account() + ":" + properties.region();
        Optional<Instant> saved = checkpoints.load(key);
        Instant start = saved.orElseGet(() -> Instant.now().minus(properties.initialLookback()));
        log.info("CloudTrail ingest as {}: {} from {}", identity.arn(),
                saved.isPresent() ? "resuming from checkpoint" : "first run, backfilling", start);
        this.ownArn = identity.arn();
        this.cursor = start;
        this.checkpointKey = key;
    }

    /** True for a LookupEvents call made by this analyzer (its identity, through the Java SDK). */
    static boolean isOwnLookup(JsonNode record, String ownArn) {
        return ownArn != null
                && "LookupEvents".equals(record.path("eventName").asText())
                && "cloudtrail.amazonaws.com".equals(record.path("eventSource").asText())
                && ownArn.equals(record.path("userIdentity").path("arn").asText())
                && record.path("userAgent").asText().contains("aws-sdk-java");
    }

    private List<JsonNode> fetch(Instant start, Instant end) {
        List<JsonNode> records = new ArrayList<>();
        String token = null;
        int page = 0;
        do {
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
            page++;
        } while (token != null && page < MAX_PAGES_PER_POLL);
        if (token != null) {
            log.warn("CloudTrail lookup stopped after {} pages; events older than the oldest read were skipped", page);
        }
        return records;
    }

    @PreDestroy
    void close() {
        client.close();
        sts.close();
    }
}
