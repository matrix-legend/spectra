# Complex Commerce Platform Scenario

This fixture models a larger multi-endpoint checkout domain and is used to exercise
enterprise commands in Spectra:

- baseline runtime traffic: `traffic-baseline.ndjson`
- drifted runtime traffic: `traffic-latest.ndjson`
- OpenAPI seed: `openapi.yaml`

The latest traffic introduces intentional behavior changes:

- checkout latency regression
- inventory endpoint no longer observed
- response shape changes for checkout
- new recommendation endpoint

