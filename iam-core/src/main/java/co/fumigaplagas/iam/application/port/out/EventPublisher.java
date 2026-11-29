package co.fumigaplagas.iam.application.port.out;

import java.util.Map;

/** ADR-005: eventos de iam (outbox). */
@FunctionalInterface
public interface EventPublisher {
    void publish(String type, Map<String, Object> data);
}
