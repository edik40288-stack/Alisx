# ALISX v9 Real Workflow Matrix

```json
{
  "engine": "ALISX Professional Real Workflow Matrix v9",
  "mode": "run",
  "actors": [
    "A",
    "B",
    "LOW",
    "NO_AUTH"
  ],
  "endpoints_from_capture": 16,
  "selected_targets": 16,
  "baseline_executed": 16,
  "checks_generated": 273,
  "checks_executed": 273,
  "findings": 155,
  "verified_findings": 155,
  "transport_errors": 0,
  "requests_sent": 599,
  "object_refs": 80,
  "object_refs_by_actor": {
    "A": 34,
    "B": 23,
    "LOW": 23
  },
  "family_counts": {
    "no_auth_access": 16,
    "cross_actor_same_resource": 20,
    "low_role_access": 12,
    "object_id_swap": 14,
    "object_id_swap_body": 6,
    "mass_assignment": 112,
    "price_amount_tamper": 14,
    "state_jump": 14,
    "method_override": 48,
    "credentialed_cors": 16,
    "graphql_introspection": 1
  },
  "finding_counts": {
    "no_auth_private_access": 8,
    "cross_actor_private_resource_access": 20,
    "low_role_private_resource_access": 12,
    "broken_object_level_authorization": 20,
    "mass_assignment_trusted_field": 57,
    "business_logic_price_amount_tamper": 9,
    "business_logic_state_jump": 12,
    "credentialed_cors_origin": 16,
    "graphql_schema_exposure": 1
  },
  "crash_count": 0,
  "quality_gate": {
    "passed": true,
    "fail_reasons": [],
    "response_body_endpoints": 16
  }
}
```

## Verified findings
- no_auth_private_access PATCH http://127.0.0.1:55201/api/orders/order-100 severity=critical
- cross_actor_private_resource_access PATCH http://127.0.0.1:55201/api/orders/order-100 severity=critical
- low_role_private_resource_access PATCH http://127.0.0.1:55201/api/orders/order-100 severity=high
- broken_object_level_authorization PATCH http://127.0.0.1:55201/api/orders/order-order-200 severity=critical
- broken_object_level_authorization PATCH http://127.0.0.1:55201/api/orders/order-100 severity=critical
- broken_object_level_authorization PATCH http://127.0.0.1:55201/api/orders/order-order-300 severity=critical
- broken_object_level_authorization PATCH http://127.0.0.1:55201/api/orders/order-100 severity=critical
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/orders/order-100 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/orders/order-100 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/orders/order-100 severity=high
- business_logic_price_amount_tamper PATCH http://127.0.0.1:55201/api/orders/order-100 severity=critical
- business_logic_state_jump PATCH http://127.0.0.1:55201/api/orders/order-100 severity=critical
- business_logic_state_jump PATCH http://127.0.0.1:55201/api/orders/order-100 severity=critical
- credentialed_cors_origin OPTIONS http://127.0.0.1:55201/api/orders/order-100 severity=medium
- no_auth_private_access PATCH http://127.0.0.1:55201/api/orders/order-200 severity=critical
- cross_actor_private_resource_access PATCH http://127.0.0.1:55201/api/orders/order-200 severity=critical
- low_role_private_resource_access PATCH http://127.0.0.1:55201/api/orders/order-200 severity=high
- broken_object_level_authorization PATCH http://127.0.0.1:55201/api/orders/order-200 severity=critical
- broken_object_level_authorization PATCH http://127.0.0.1:55201/api/orders/order-200 severity=critical
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/orders/order-200 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/orders/order-200 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/orders/order-200 severity=high
- business_logic_price_amount_tamper PATCH http://127.0.0.1:55201/api/orders/order-200 severity=critical
- business_logic_state_jump PATCH http://127.0.0.1:55201/api/orders/order-200 severity=critical
- business_logic_state_jump PATCH http://127.0.0.1:55201/api/orders/order-200 severity=critical
- credentialed_cors_origin OPTIONS http://127.0.0.1:55201/api/orders/order-200 severity=medium
- no_auth_private_access PATCH http://127.0.0.1:55201/api/orders/order-300 severity=critical
- cross_actor_private_resource_access PATCH http://127.0.0.1:55201/api/orders/order-300 severity=critical
- cross_actor_private_resource_access PATCH http://127.0.0.1:55201/api/orders/order-300 severity=critical
- broken_object_level_authorization PATCH http://127.0.0.1:55201/api/orders/order-300 severity=critical
- broken_object_level_authorization PATCH http://127.0.0.1:55201/api/orders/order-300 severity=critical
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/orders/order-300 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/orders/order-300 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/orders/order-300 severity=high
- business_logic_price_amount_tamper PATCH http://127.0.0.1:55201/api/orders/order-300 severity=critical
- business_logic_state_jump PATCH http://127.0.0.1:55201/api/orders/order-300 severity=critical
- business_logic_state_jump PATCH http://127.0.0.1:55201/api/orders/order-300 severity=critical
- credentialed_cors_origin OPTIONS http://127.0.0.1:55201/api/orders/order-300 severity=medium
- no_auth_private_access PATCH http://127.0.0.1:55201/api/users/100 severity=critical
- cross_actor_private_resource_access PATCH http://127.0.0.1:55201/api/users/100 severity=critical
- low_role_private_resource_access PATCH http://127.0.0.1:55201/api/users/100 severity=high
- broken_object_level_authorization PATCH http://127.0.0.1:55201/api/users/200 severity=critical
- broken_object_level_authorization PATCH http://127.0.0.1:55201/api/users/300 severity=critical
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/100 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/100 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/100 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/100 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/100 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/100 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/100 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/100 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/100 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/100 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/100 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/100 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/100 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/100 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/100 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/100 severity=high
- business_logic_price_amount_tamper PATCH http://127.0.0.1:55201/api/users/100 severity=critical
- business_logic_price_amount_tamper PATCH http://127.0.0.1:55201/api/users/100 severity=critical
- business_logic_state_jump PATCH http://127.0.0.1:55201/api/users/100 severity=critical
- business_logic_state_jump PATCH http://127.0.0.1:55201/api/users/100 severity=critical
- credentialed_cors_origin OPTIONS http://127.0.0.1:55201/api/users/100 severity=medium
- no_auth_private_access PATCH http://127.0.0.1:55201/api/users/200 severity=critical
- cross_actor_private_resource_access PATCH http://127.0.0.1:55201/api/users/200 severity=critical
- low_role_private_resource_access PATCH http://127.0.0.1:55201/api/users/200 severity=high
- broken_object_level_authorization PATCH http://127.0.0.1:55201/api/users/100 severity=critical
- broken_object_level_authorization PATCH http://127.0.0.1:55201/api/users/300 severity=critical
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/200 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/200 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/200 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/200 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/200 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/200 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/200 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/200 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/200 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/200 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/200 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/200 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/200 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/200 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/200 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/200 severity=high
- business_logic_price_amount_tamper PATCH http://127.0.0.1:55201/api/users/200 severity=critical
- business_logic_price_amount_tamper PATCH http://127.0.0.1:55201/api/users/200 severity=critical
- business_logic_state_jump PATCH http://127.0.0.1:55201/api/users/200 severity=critical
- business_logic_state_jump PATCH http://127.0.0.1:55201/api/users/200 severity=critical
- credentialed_cors_origin OPTIONS http://127.0.0.1:55201/api/users/200 severity=medium
- no_auth_private_access PATCH http://127.0.0.1:55201/api/users/300 severity=critical
- cross_actor_private_resource_access PATCH http://127.0.0.1:55201/api/users/300 severity=critical
- cross_actor_private_resource_access PATCH http://127.0.0.1:55201/api/users/300 severity=critical
- broken_object_level_authorization PATCH http://127.0.0.1:55201/api/users/100 severity=critical
- broken_object_level_authorization PATCH http://127.0.0.1:55201/api/users/200 severity=critical
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/300 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/300 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/300 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/300 severity=high
- mass_assignment_trusted_field PATCH http://127.0.0.1:55201/api/users/300 severity=high