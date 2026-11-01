package com.cloudsec.ingest.aws;

import com.cloudsec.config.AwsProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PreDestroy;
import java.io.IOException;
import java.io.InputStream;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.zip.GZIPInputStream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import software.amazon.awssdk.core.sync.ResponseTransformer;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.DeleteMessageRequest;
import software.amazon.awssdk.services.sqs.model.Message;
import software.amazon.awssdk.services.sqs.model.ReceiveMessageRequest;

/**
 * Production ingest: S3 announces each delivered trail file on an SQS queue, and this reads and
 * publishes it.
 *
 * <p>Needs {@code s3:GetObject} on the trail bucket and {@code sqs:ReceiveMessage},
 * {@code sqs:DeleteMessage} on the queue. A message is deleted only after its file was fully
 * published, so a crash replays the file and the publisher's de-duplication absorbs it.
 */
@Component
@ConditionalOnExpression("'${cloudsec.aws.enabled:false}' == 'true' "
        + "and '${cloudsec.aws.mode:LOOKUP}'.equalsIgnoreCase('S3_SQS')")
public class CloudTrailS3Poller {

    private static final Logger log = LoggerFactory.getLogger(CloudTrailS3Poller.class);

    private final SqsClient sqs;
    private final S3Client s3;
    private final CloudTrailPublisher publisher;
    private final ObjectMapper objectMapper;
    private final String queueUrl;

    public CloudTrailS3Poller(AwsProperties properties, CloudTrailPublisher publisher, ObjectMapper objectMapper) {
        if (properties.queueUrl().isBlank()) {
            throw new IllegalStateException("cloudsec.aws.queue-url is required when cloudsec.aws.mode=S3_SQS");
        }
        Region region = Region.of(properties.region());
        this.sqs = SqsClient.builder().region(region).build();
        this.s3 = S3Client.builder().region(region).build();
        this.publisher = publisher;
        this.objectMapper = objectMapper;
        this.queueUrl = properties.queueUrl();
        log.info("CloudTrail S3/SQS ingest active in {}, queue {}", properties.region(), queueUrl);
    }

    @Scheduled(fixedDelay = 1000, initialDelay = 5_000)
    void poll() {
        try {
            var response = sqs.receiveMessage(ReceiveMessageRequest.builder()
                    .queueUrl(queueUrl)
                    .maxNumberOfMessages(10)
                    .waitTimeSeconds(20)
                    .build());
            for (Message message : response.messages()) {
                handle(message);
            }
        } catch (RuntimeException e) {
            log.warn("CloudTrail queue poll failed, will retry: {}", e.toString());
        }
    }

    private void handle(Message message) {
        try {
            JsonNode body = objectMapper.readTree(message.body());
            // A bucket notification routed through SNS wraps the S3 payload as a string.
            if (body.hasNonNull("Message")) {
                body = objectMapper.readTree(body.get("Message").asText());
            }
            long fresh = 0;
            for (JsonNode notification : body.path("Records")) {
                String bucket = notification.path("s3").path("bucket").path("name").asText(null);
                String key = notification.path("s3").path("object").path("key").asText(null);
                if (bucket != null && key != null) {
                    fresh += readFile(bucket, URLDecoder.decode(key, StandardCharsets.UTF_8));
                }
            }
            sqs.deleteMessage(DeleteMessageRequest.builder()
                    .queueUrl(queueUrl)
                    .receiptHandle(message.receiptHandle())
                    .build());
            if (fresh > 0) {
                log.info("CloudTrail S3: {} new events", fresh);
            }
        } catch (Exception e) {
            // Left on the queue; it becomes visible again and is retried, then dead-lettered if configured.
            log.warn("Could not process CloudTrail notification {}: {}", message.messageId(), e.toString());
        }
    }

    private long readFile(String bucket, String key) throws IOException {
        // Digest files prove log integrity; they carry no events.
        if (key.contains("CloudTrail-Digest") || !key.endsWith(".json.gz")) {
            return 0;
        }
        try (InputStream raw = s3.getObject(GetObjectRequest.builder().bucket(bucket).key(key).build(),
                ResponseTransformer.toInputStream());
             InputStream unzipped = new GZIPInputStream(raw)) {
            long fresh = 0;
            for (JsonNode record : objectMapper.readTree(unzipped).path("Records")) {
                if (publisher.publish(record)) {
                    fresh++;
                }
            }
            return fresh;
        }
    }

    @PreDestroy
    void close() {
        sqs.close();
        s3.close();
    }
}
