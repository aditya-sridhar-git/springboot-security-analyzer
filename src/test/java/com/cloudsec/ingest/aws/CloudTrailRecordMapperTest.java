package com.cloudsec.ingest.aws;

import static org.assertj.core.api.Assertions.assertThat;

import com.cloudsec.model.CloudAuditEvent;
import com.cloudsec.model.Outcome;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

class CloudTrailRecordMapperTest {

    private final ObjectMapper json = new ObjectMapper();
    private final CloudTrailRecordMapper mapper = new CloudTrailRecordMapper();

    private CloudAuditEvent map(String record) throws Exception {
        JsonNode node = json.readTree(record);
        return mapper.map(node).orElseThrow();
    }

    @Test
    void failedConsoleLoginBecomesFailureWithoutAnErrorCode() throws Exception {
        CloudAuditEvent event = map("""
                {"eventID":"e1","eventTime":"2026-10-31T10:00:00Z","eventSource":"signin.amazonaws.com",
                 "eventName":"ConsoleLogin","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.9",
                 "userAgent":"Mozilla/5.0","recipientAccountId":"123456789012",
                 "userIdentity":{"type":"IAMUser","userName":"alice","arn":"arn:aws:iam::123456789012:user/alice"},
                 "responseElements":{"ConsoleLogin":"Failure"},
                 "additionalEventData":{"MFAUsed":"No"}}
                """);

        assertThat(event.outcome()).isEqualTo(Outcome.FAILURE);
        assertThat(event.actor()).isEqualTo("alice");
        assertThat(event.sourceIp()).isEqualTo("203.0.113.9");
        assertThat(event.mfaUsed()).isFalse();
    }

    @Test
    void rootIdentityIsRecognisedAndNamedRoot() throws Exception {
        CloudAuditEvent event = map("""
                {"eventID":"e2","eventTime":"2026-10-31T10:00:00Z","eventName":"ConsoleLogin",
                 "userIdentity":{"type":"Root","arn":"arn:aws:iam::123456789012:root","accountId":"123456789012"},
                 "additionalEventData":{"MFAUsed":"Yes"}}
                """);

        assertThat(event.isRootPrincipal()).isTrue();
        assertThat(event.actor()).isEqualTo("root");
        assertThat(event.mfaUsed()).isTrue();
        assertThat(event.accountId()).isEqualTo("123456789012");
    }

    @Test
    void errorCodeMarksFailureAndNullRequestParametersAreTolerated() throws Exception {
        CloudAuditEvent event = map("""
                {"eventID":"e3","eventTime":"2026-10-31T10:00:00Z","eventName":"DescribeInstances",
                 "errorCode":"AccessDenied","requestParameters":null,
                 "userIdentity":{"type":"AssumedRole","principalId":"AROAXYZ:session",
                   "sessionContext":{"sessionIssuer":{"userName":"deploy-role"}}}}
                """);

        assertThat(event.failed()).isTrue();
        assertThat(event.errorCode()).isEqualTo("AccessDenied");
        assertThat(event.actor()).isEqualTo("deploy-role");
        assertThat(event.requestParameters()).isEmpty();
    }

    @Test
    void securityGroupRuleIsLiftedToTheFlatNamesTheRulesRead() throws Exception {
        CloudAuditEvent event = map("""
                {"eventID":"e4","eventTime":"2026-10-31T10:00:00Z","eventName":"AuthorizeSecurityGroupIngress",
                 "userIdentity":{"type":"IAMUser","userName":"bob"},
                 "requestParameters":{"groupId":"sg-1","ipPermissions":{"items":[
                   {"ipProtocol":"tcp","fromPort":443,"toPort":443,"ipRanges":{"items":[{"cidrIp":"10.0.0.0/8"}]}},
                   {"ipProtocol":"tcp","fromPort":22,"toPort":22,"ipRanges":{"items":[{"cidrIp":"0.0.0.0/0"}]}}]}}}
                """);

        assertThat(event.param("cidrIp")).isEqualTo("0.0.0.0/0");
        assertThat(event.param("fromPort")).isEqualTo("22");
        assertThat(event.param("toPort")).isEqualTo("22");
        assertThat(event.param("ipProtocol")).isEqualTo("tcp");
        assertThat(event.param("groupId")).isEqualTo("sg-1");
    }

    @Test
    void iamSubjectBecomesTargetPrincipal() throws Exception {
        CloudAuditEvent event = map("""
                {"eventID":"e5","eventTime":"2026-10-31T10:00:00Z","eventName":"AttachUserPolicy",
                 "userIdentity":{"type":"IAMUser","userName":"mallory"},
                 "requestParameters":{"userName":"bob","policyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}}
                """);

        assertThat(event.param("targetPrincipal")).isEqualTo("bob");
        assertThat(event.param("policyArn")).endsWith("AdministratorAccess");
    }

    @Test
    void s3DataEventCarriesBytesAndBucketResource() throws Exception {
        CloudAuditEvent event = map("""
                {"eventID":"e6","eventTime":"2026-10-31T10:00:00Z","eventName":"GetObject",
                 "userIdentity":{"type":"IAMUser","userName":"etl"},
                 "requestParameters":{"bucketName":"data-lake","key":"a.csv"},
                 "additionalEventData":{"bytesTransferredOut":5368709120}}
                """);

        assertThat(event.bytesTransferred()).isEqualTo(5_368_709_120L);
        assertThat(event.resource()).isEqualTo("data-lake");
    }

    @Test
    void recordMissingItsIdentityFieldsIsSkippedNotThrown() throws Exception {
        assertThat(mapper.map(json.readTree("{\"eventName\":\"X\"}"))).isEmpty();
        assertThat(mapper.map(json.readTree("{\"eventID\":\"e\",\"eventName\":\"X\",\"eventTime\":\"garbage\"}")))
                .isEmpty();
    }
}
