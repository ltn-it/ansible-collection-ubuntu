# G06 network acceptance on Runner01

This package serves one admitted G06 network test. It uses a separate Incus VM,
project, unnumbered bridge, and the controlled test addresses. It leaves the
regular Runner01 intake, qualified workloads, and original leases untouched.

The operator uses the protected G06 runner handoff and invokes the role with
`tasks_from: g06_network_poc` while the runner and ordinary intake are held.
`github_runner_g06_network_poc_policy` is the Root-side record of the exact
reviewed caller, callee, original waiting job, prior Root anchor, and the three
worker file hashes. The invocation copies the released code, confirms the exact
policy after installation, and opens an unprivileged Unix socket for the one
pending job. The core runner role does not call these tasks automatically.

Root validates the job through the installed collector and GitHub identity
verifier. The two controlled TCP targets are the only admitted destinations.
The test also checks the denied control targets, observes both protocol
families from inside the Incus VM, revokes the grant, and verifies resource
absence. The Actions job receives an unprivileged result digest. Full evidence
and any incomplete effects stay in Root custody and require independent
readback. Stop the transient POC socket after collecting the exact native
terminal result and confirmed cleanup.
