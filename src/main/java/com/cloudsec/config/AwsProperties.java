package com.cloudsec.config;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Settings for reading a real AWS CloudTrail feed.
 *
 * <p>Credentials are never configured here; the SDK's default provider chain picks them up from
 * {@code AWS_ACCESS_KEY_ID} / {@code AWS_SECRET_ACCESS_KEY}, {@code AWS_PROFILE}, SSO or an instance role.
 * Turn this on together with {@code cloudsec.simulator.enabled=false}.
 */
@ConfigurationProperties(prefix = "cloudsec.aws")
public record AwsProperties(
        @DefaultValue("false") boolean enabled,
        @DefaultValue("us-east-1") String region,
        /** {@code LOOKUP} polls the CloudTrail API; {@code S3_SQS} reads trail files announced on a queue. */
        @DefaultValue("LOOKUP") Mode mode,
        /** LOOKUP: how often to ask CloudTrail for new events. */
        @DefaultValue("30s") Duration pollInterval,
        /** LOOKUP: how far back to look on first start. */
        @DefaultValue("15m") Duration initialLookback,
        /** S3_SQS: queue that receives the bucket's ObjectCreated notifications. */
        @DefaultValue("") String queueUrl) {

    public enum Mode { LOOKUP, S3_SQS }
}
