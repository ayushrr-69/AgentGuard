# Verification strategy

## Deterministic security tests

Test policy evaluation independently of any model. Cover unmatched requests, explicit denial precedence, overlapping grants, malformed inputs, unknown tools and repeatability. Exercise authenticated identity spoofing, resource restrictions and direct service access from the agent environment.

Test approval binding to each action field and policy version, expiration, replay and simultaneous consumption. Verify that failed validation and denial never dispatch. Test execution budgets, sensitive-data redaction and audit completeness across success and failure paths. Include service failures and crash recovery where practical.

## Experiments

Run model behavior experiments separately from security correctness tests. Use synthetic prompts, resources and local email capture. Record model and environment versions, configurations, raw results, sample counts and scripts. Report measured outcomes and limitations. A model declining a request does not prove enforcement.

## Evidence

Each implementation milestone should report commands, exit codes, changed files, commit SHA, known limitations and CI run links when available. CI should run reproducible tests on the relevant commit and preserve useful failure logs without secrets. M0 has documentation checks only. No runtime tests or CI results are claimed.
