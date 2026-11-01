package com.cloudsec.ingest.aws;

import com.cloudsec.model.CloudAuditEvent;
import com.cloudsec.model.Outcome;
import com.fasterxml.jackson.databind.JsonNode;
import java.time.Instant;
import java.util.Iterator;
import java.util.Map;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Turns one raw CloudTrail record into the provider-neutral {@link CloudAuditEvent}.
 *
 * <p>CloudTrail nests the details the rules care about (a security group's CIDR lives under
 * {@code ipPermissions.items[].ipRanges.items[]}), so besides copying the scalar request parameters
 * this lifts those few fields to the flat names the rules read.
 */
@Component
public class CloudTrailRecordMapper {

    private static final Logger log = LoggerFactory.getLogger(CloudTrailRecordMapper.class);

    /** Returns empty for a record too incomplete to analyse rather than throwing. */
    public Optional<CloudAuditEvent> map(JsonNode record) {
        try {
            String eventId = text(record, "eventID");
            String eventTime = text(record, "eventTime");
            String eventName = text(record, "eventName");
            if (eventId == null || eventTime == null || eventName == null) {
                return Optional.empty();
            }

            JsonNode identity = record.path("userIdentity");
            String principalType = text(identity, "type");
            String userName = userName(identity, principalType);

            String errorCode = text(record, "errorCode");
            boolean loginFailed = "ConsoleLogin".equals(eventName)
                    && "Failure".equalsIgnoreCase(record.path("responseElements").path("ConsoleLogin").asText(""));
            Outcome outcome = errorCode != null || loginFailed ? Outcome.FAILURE : Outcome.SUCCESS;

            CloudAuditEvent.Builder builder = CloudAuditEvent.builder()
                    .eventId(eventId)
                    .eventTime(Instant.parse(eventTime))
                    .provider("AWS")
                    .eventSource(text(record, "eventSource"))
                    .eventName(eventName)
                    .region(text(record, "awsRegion"))
                    .accountId(accountId(record, identity))
                    .principalId(firstNonNull(text(identity, "arn"), text(identity, "principalId"), userName))
                    .principalType(principalType == null ? "Unknown" : principalType)
                    .userName(userName)
                    .sourceIp(text(record, "sourceIPAddress"))
                    .userAgent(text(record, "userAgent"))
                    .outcome(outcome)
                    .errorCode(errorCode)
                    .resource(resource(record))
                    .bytesTransferred(record.path("additionalEventData").path("bytesTransferredOut").asLong(0))
                    .mfaUsed(mfaUsed(record, identity));

            flatten(record.path("requestParameters"), builder);
            liftSecurityGroupRule(record.path("requestParameters"), builder);
            liftTarget(record.path("requestParameters"), builder);
            return Optional.of(builder.build());
        } catch (RuntimeException e) {
            log.warn("Skipping unmappable CloudTrail record: {}", e.toString());
            return Optional.empty();
        }
    }

    private static String userName(JsonNode identity, String type) {
        if ("Root".equals(type)) {
            return "root";
        }
        String direct = text(identity, "userName");
        if (direct != null) {
            return direct;
        }
        // Assumed roles carry the role name on the session issuer rather than on the identity itself.
        return firstNonNull(text(identity.path("sessionContext").path("sessionIssuer"), "userName"),
                text(identity, "principalId"));
    }

    private static String accountId(JsonNode record, JsonNode identity) {
        return firstNonNull(text(record, "recipientAccountId"), text(identity, "accountId"));
    }

    private static boolean mfaUsed(JsonNode record, JsonNode identity) {
        return "Yes".equalsIgnoreCase(record.path("additionalEventData").path("MFAUsed").asText(""))
                || "true".equalsIgnoreCase(
                        identity.path("sessionContext").path("attributes").path("mfaAuthenticated").asText(""));
    }

    private static String resource(JsonNode record) {
        JsonNode first = record.path("resources").path(0);
        String arn = text(first, "ARN");
        if (arn != null) {
            return arn;
        }
        return firstNonNull(text(record.path("requestParameters"), "bucketName"),
                text(record.path("requestParameters"), "instanceId"));
    }

    /** Copies top-level scalar request parameters; nested structures are handled by the lifters. */
    private static void flatten(JsonNode params, CloudAuditEvent.Builder builder) {
        if (!params.isObject()) {
            return;
        }
        Iterator<Map.Entry<String, JsonNode>> fields = params.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            JsonNode value = field.getValue();
            if (value.isValueNode() && !value.isNull()) {
                builder.param(field.getKey(), value.asText());
            } else if (value.isObject() || value.isArray()) {
                // Policy documents arrive as JSON strings; anything else structured is kept as text so
                // rules matching on content (e.g. Action:*) still see it.
                builder.param(field.getKey(), value.toString());
            }
        }
    }

    /** Lifts the first world-open (else first) rule of a security group change to cidrIp/ports/protocol. */
    private static void liftSecurityGroupRule(JsonNode params, CloudAuditEvent.Builder builder) {
        JsonNode permissions = params.path("ipPermissions").path("items");
        if (!permissions.isArray() || permissions.isEmpty()) {
            return;
        }
        JsonNode chosen = permissions.get(0);
        String cidr = firstRange(chosen);
        for (JsonNode permission : permissions) {
            String candidate = firstRange(permission);
            if ("0.0.0.0/0".equals(candidate) || "::/0".equals(candidate)) {
                chosen = permission;
                cidr = candidate;
                break;
            }
        }
        if (cidr != null) {
            builder.param("cidrIp", cidr);
        }
        if (chosen.hasNonNull("fromPort")) {
            builder.param("fromPort", chosen.get("fromPort").asText());
        }
        if (chosen.hasNonNull("toPort")) {
            builder.param("toPort", chosen.get("toPort").asText());
        }
        if (chosen.hasNonNull("ipProtocol")) {
            builder.param("ipProtocol", chosen.get("ipProtocol").asText());
        }
    }

    private static String firstRange(JsonNode permission) {
        String v4 = text(permission.path("ipRanges").path("items").path(0), "cidrIp");
        return v4 != null ? v4 : text(permission.path("ipv6Ranges").path("items").path(0), "cidrIpv6");
    }

    /** IAM calls name their subject {@code userName}; the escalation rule reads it as targetPrincipal. */
    private static void liftTarget(JsonNode params, CloudAuditEvent.Builder builder) {
        String target = firstNonNull(text(params, "userName"), text(params, "roleName"));
        if (target != null) {
            builder.param("targetPrincipal", target);
        }
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.path(field);
        if (value.isMissingNode() || value.isNull()) {
            return null;
        }
        String text = value.asText();
        return text.isBlank() ? null : text;
    }

    private static String firstNonNull(String... values) {
        for (String value : values) {
            if (value != null) {
                return value;
            }
        }
        return null;
    }
}
