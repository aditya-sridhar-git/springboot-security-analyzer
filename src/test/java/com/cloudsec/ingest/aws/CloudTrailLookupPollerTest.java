package com.cloudsec.ingest.aws;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

class CloudTrailLookupPollerTest {

    private static final String SELF = "arn:aws:iam::123456789012:user/analyzer";
    private final ObjectMapper json = new ObjectMapper();

    private JsonNode lookup(String arn, String userAgent) throws Exception {
        return json.readTree("""
                {"eventID":"e1","eventTime":"2026-12-02T16:00:00Z","eventSource":"cloudtrail.amazonaws.com",
                 "eventName":"LookupEvents","userAgent":"%s","userIdentity":{"type":"IAMUser","arn":"%s"}}
                """.formatted(userAgent, arn));
    }

    @Test
    void skipsTheAnalyzersOwnPolls() throws Exception {
        assertThat(CloudTrailLookupPoller.isOwnLookup(
                lookup(SELF, "aws-sdk-java/2.31.0 ua/2.1 os/Windows_11"), SELF)).isTrue();
    }

    @Test
    void keepsLookupsByAnyoneElseOrFromOtherTools() throws Exception {
        assertThat(CloudTrailLookupPoller.isOwnLookup(
                lookup("arn:aws:iam::123456789012:user/mallory", "aws-sdk-java/2.31.0"), SELF)).isFalse();
        assertThat(CloudTrailLookupPoller.isOwnLookup(lookup(SELF, "aws-cli/2.22.0"), SELF)).isFalse();
    }

    @Test
    void keepsEverythingBeforeTheIdentityIsKnown() throws Exception {
        assertThat(CloudTrailLookupPoller.isOwnLookup(lookup(SELF, "aws-sdk-java/2.31.0"), null)).isFalse();
    }
}
