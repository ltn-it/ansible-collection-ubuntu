===================================================
Lightning IT Collection Release Notes Release Notes
===================================================

.. contents:: Topics

v1.18.0
=======

Minor Changes
-------------

- Add an opt-in Runner01 network acceptance job package with a separate Incus VM and scoped IPv4 and IPv6 probes.
- Document Nexus candidates, exact-byte validated Galaxy promotion, transition limitations, and per-Collection cutover evidence.
- Persist optional ephemeral VM UUID and operation binding through protected registration and reattest identity on existing installations.
- Release preparation and back-sync rely on native central review events instead of dispatching the retired local review workflow.
- automatic_updates - add a separate staged Ubuntu APT metadata verification entrypoint with independent target, package-state, source, keyring, freshness and signed decompressed index checks; verification never imports a cache.
- automatic_updates - add authenticated archive reception with bounded regular-file staging and independent live-target verification before any cache import or package installation.
- automatic_updates - add coupled list/archive cache import with generated-cache invalidation, origin-based freshness, independent interruption recovery and explicit confirmed or rolled-back snapshot pruning.
- automatic_updates - add explicit metadata-only import and rollback with package locks, atomic list exchange, retained recovery journal and acquisition-derived freshness; package installation remains separate.
- automatic_updates - add schema2 signed-index-bound deb verification without package installation; metadata-only transactions reject payload-bearing bundles until archive-cache handling is qualified.
- automatic_updates - add target resolver capture and unprivileged signed APT acquisition using target status, preferences, phased-update identity and APT policy, with authenticated bundle delivery.
- cis_ubuntu24 - add an explicit approval-bound AppArmor restoration entrypoint with protected rollback.
- cis_ubuntu24 - add opt-in unused filesystem module blocking with live dependency checks, effective non-loading verification and owned-fragment rollback; never unload a module or rebuild boot images automatically.
- cis_ubuntu24 - add read-only complete password-aging evidence, including global defaults and password-free hosts.
- cis_ubuntu24 - admit audit-only offline transport archives using an independent transport digest and staged root-owned clean checkout at the same pinned commit and origin; retain all existing profile and dependency pins.
- cis_ubuntu24 - keep upstream repeated audit extraction root-owned and bind admitted transport variables above vendor variable loading without changing normal Git mode or remediation selection.
- cis_ubuntu24 - verify exact accepted package-compatible AppArmor attachments before and after upstream execution without changing kernel policy or reporting exceptions as benchmark passes.
- cis_ubuntu24 can prepare inventory-scoped mutable-data AIDE exclusions before initialization, suppress premature package jobs, validate and restore its owned fragment, and require an exact reviewed binding before the upstream role may recreate an existing database.
- github_runner - Add isolated fixed-suite verification for protected Runner01 admission, original Collection CI artifact provenance and signed suite custody.
- github_runner - Allow a fresh protected G06 bootstrap to bind an explicit zero-minimum-wait custody policy. Existing leases retain their original policy and ordinary terminal and resource ownership checks still apply.
- github_runner - Allow an explicitly opted-in POC Heavy lease to retire after a failed engine exit once Root has archived the complete failure and independently verified resource absence. Planned operating cases and existing leases continue to enforce their sealed custody policies.
- github_runner - Bind the protected operating drills to the signed application-acceptance predecessor and verify its original closure.
- github_runner - Permit early retirement of opted-in business test preparations when the protected Root journal proves that VM authority was never issued. Preserve the native failure and inventory before retirement and independently read back resource absence. Planned operating tests keep their four-hour retention.
- github_runner - Support a zero-wait custody policy for operating drills. Preserve the verified stopped observation before cleanup so the protected report can still read that observation after closure.
- github_runner - add a Root-only expiry watchdog tick and independently locked durable pending-alarm spool; unknown outcomes reconcile read-only without replay or release, and local spooling never implies external alarm delivery.
- github_runner - add a Root-private terminal-job retention gate with four-hour failed-cell retention, exact custodian-approved extensions bounded to 24 hours, private-evidence verification and UUID/ticket binding before deletion.
- github_runner - add a UUID-bound graceful stop provider and native PID/state quiescence reconciliation; unknown or failed stops never retry, force-stop, delete resources or release global capacity.
- github_runner - add a UUID-bound one-shot local Incus start provider with durable dispatch, exact operation completion, deadline checks and read-only recovery after proven completion; unknown starts retain capacity.
- github_runner - add a disabled-by-default independent local-mail timer with pinned target preflight, bounded fair dispatch and durable historical confirmation.
- github_runner - add a fixed profile/scenario/target locator to the installed RuntimeV2 client without extending its execution authority or success criteria.
- github_runner - add a one-shot stopped-UUID removal component gated by trusted retention/evidence authorization and native operation/absence readback; uncertain deletion never replays or releases capacity.
- github_runner - add a read-only fresh-guest prerequisite check before protected registration when an explicit native guest UUID is supplied.
- github_runner - add a read-only native queued-job admission building block for the external disposable VM controller; allocation and operating acceptance remain separate.
- github_runner - add a root-local GET-only Incus inventory adapter with Unix peer and endpoint checks, pinned profile/image readback and narrowed VM observations; native mutation and cleanup remain separate.
- github_runner - add a root-local Incus create provider that submits one stopped VM through the durable dispatch fence and reads back the exact native operation without retrying unknown outcomes.
- github_runner - add a root-private single-worker fence that retains allocation intents after controller exit and refuses implicit capacity reuse.
- github_runner - add an explicit-host physical handoff playbook for an already installed reviewed Root helper, with read-only check mode, native machine/time checks and a bounded external maintenance-window reference.
- github_runner - add an explicitly machine-bound physical runtime host preparation playbook using the existing Podman role and an exact package version.
- github_runner - add an explicitly opted-in protected installation path with verified current runner archives, dedicated identity, root-owned code and transaction records; existing legacy registrations are rejected before service effects while their preserving migration remains unqualified.
- github_runner - add an opt-in library for fixed local Root alarm mail with durable no-replay dispatch and mailbox confirmation.
- github_runner - add an unpublished Root-private pending-alarm forwarder with explicit mutual TLS, native source identity, exact Alertmanager API readback and separate ingestion receipts; no notification acceptance, automatic installation, incident resolution or worker-capacity release is implied.
- github_runner - add bounded Linux peer and process readers, fixed service-lineage checks, root-selected systemd metadata acquisition and installation-manifest verification as internal components; operating admission remains unqualified.
- github_runner - add byte-pinned stock Linux service-script generation for the exact Root-fenced organization registration without replaying configuration, writing files or changing services; the full preserving migration remains unqualified.
- github_runner - add explicit offline Root generation acquisition, authenticated Git/archive provenance, collector descriptor translation, static cell sealing and compare-and-swap anchor publication; inactive maintenance exclusion and closed leases are required, with no automatic activation or cleanup.
- github_runner - add explicit private-store initialization, durable worker-bound replay and effect records, and identity refresh without extending fixed lease deadlines for the future issuer.
- github_runner - add integrated root process acquisition and an internal expected-ID credential replacement component with persistent RSA parameters and unknown-result holds; native migration remains unqualified.
- github_runner - add opt-in private rootless Podman service preparation for a fresh stopped protected ephemeral runner, with sealed fixed-endpoint client, disjoint sub-ID ranges and write-ahead refusal of uncertain retries.
- github_runner - add schema3 one-shot create-only provider dispatch with durable pre-effect intent and synchronous completion readback; interrupted or unknown effects retain capacity, and older state is never silently migrated.
- github_runner - add separately opt-in pinned Root watchdog preparation and systemd timer activation with target/boot identity, private-path and existing asset guards; default runner behavior remains unchanged.
- github_runner - add the signature and native assignment verification component for a future scoped Incus issuer; existing role tasks do not enable a service or issue runtime credentials.
- github_runner - allow explicit Root reconciliation of a proved rejected authentication response without resetting its original intent or regenerating its key; a proved read-only preparation rejection can continue after fresh preparation, while attempted or unknown replacement outcomes remain held.
- github_runner - allow fresh protected entries to request ephemeral registration, verify the persisted lifecycle flag before service publication, and refuse a second start after an ephemeral listener exits.
- github_runner - bind prepared Validation Main cells to the independently verified native run before lease preparation and recheck that binding for execution and cleanup.
- github_runner - complete an unpublished registered handoff only after verifying its entire retained staging tree against the pinned package; publish the new service stopped and disabled without registering again.
- github_runner - connect the Root-only stopped expected-ID handoff to fresh protected installation while retaining uncertain journals and disabling the new service.
- github_runner - derive stopped create-only allocation inputs from the durable worker intent and bind the first observed native VM UUID without releasing capacity or adopting replacement instances.
- github_runner - expose separate Root-only read-only inspection and stopped handoff stdin actions with closed inputs and no job hooks or token-bearing arguments.
- github_runner - join stopped ephemeral registration to the Root controller lease fence with one-shot dispatch and guest/GitHub readback.
- github_runner - prepare a fresh dedicated physical account, private pinned payload and enforcing profile without registration or service effects; verify exact receipt-backed reentry and reject unbound state.
- github_runner - prepare only the machine-bound private physical handoff library from exact packaged helper bytes, with closed Root receipt/inventory verification and no registration or service action.
- github_runner - prepare the physical runtime from the exact Validation Main Nexus-readback artifact, with separate source, caller and controller identities and matching profile selectors.
- github_runner - seal the authenticated Source commit, tree and complete Git blob inventory alongside the candidate so the runtime can verify exact archived Source without manufacturing Git checkout metadata.
- github_runner - support the stock legacy registration flow through discovered TaskAgent resource routes, binding replacement to the existing pool and runner ID, projecting only pinned DTO members and retaining the V2 flow and one-effect journal.
- github_runner - verify exact completed stopped handoffs on repeated calls without another credential or service mutation; retain uncertain or changed state for reconciliation.
- github_runner - verify the exact Root-bound Validation Main release-App dispatch independently of legacy human Main pushes while retaining native job and physical runner assignment.
- host_firewall - add read-only rootful container namespace and bidirectional veth discovery for bridge ingress guard planning, with identity-race rejection and no raw application environment inspection.
- host_firewall - couple an explicitly managed bridge guard with the inet candidate, canonical readback, metadata and rollback while preserving the default single-table representation.
- incus - add an explicitly invoked runtime_packages entry for one byte-bound Incus and container-engine package transaction, with fresh full-plan validation, a fixed final archive hook, retained uncertain intents, and invocation-private fixed-profile Ubuntu Debconf compatibility; normal role behavior remains unchanged.
- incus_instance - add opt-in stopped create-only allocation with native absence checks and config included in the initial allocation request; refuse existing resources without adoption or automatic allocation retry.
- local_mail - add a disabled-by-default Ubuntu 24 Postfix candidate for local system mailbox delivery without network listeners or outbound SMTP/LMTP transports, guarded initialization and configuration ownership.

Security Fixes
--------------

- Reject alternate unit fragments and unapproved full-name, hierarchical, type-wide and runtime systemd overrides before installing the ephemeral-worker watchdog or local alarm sender. Verify effective fragments and drop-ins after reload and before activation.

Bugfixes
--------

- Accept the native zero-second timer floor when verifying the exact recorded Incus host fence during continuation.
- Admit the exact terminal C50 push as a before-intake Schema 50 continuation while preserving its challenge-only bank, unchanged catalogues, closed C49 predecessor, and full native history.
- Admit the protected Application Acceptance continuation from the original successful Keycloak Heavy run. Revalidate its signed final receipt, upload, closed ledger, original archives and resource absence.
- Admit the protected Heavy-only successor after the confirmed Tiny capacity failure while preserving the previous closed Runner01 lease and archive.
- Allow a bounded readback of the same journaled Incus virtual machine after a slow graceful shutdown.
- Allow a brief ledger reader to finish before recording an already verified Incus heartbeat context publication. Preserve the existing authorization deadline and require the recorded outcome before renewing network access.
- Allow a brief wait for a contended lease lock during a verified Incus heartbeat network renewal.
- Allow a brief wait for the existing preparation lock after native heartbeat authentication and before renewal effects. Keep the original challenge and authorization deadlines.
- Allow a native history reader to recover from one additional transient HTTPS failure while preserving the existing four-request global retry cap and all deadline checks.
- Allow a short pause in delivery of sealed Incus evidence while the runner finishes a concurrent authorization check.
- Allow the Incus runner to read the container ID written by Podman 4.9 under a private lease directory and retain the existing ownership checks.
- Allow the Incus watchdog and admission checks to read the same lease ledger concurrently while preserving exclusive locks for state changes.
- Allow the authenticated evidence-upload locator to reuse the initial sealed catalogue read while retaining the complete post-read origin, native worker, nonce and OIDC checks, preserve phase-accurate denied versus unknown outcomes across both connections, and wait for Root's bounded authenticated verification and transport cleanup.
- Allow the operating broker cancellation client to wait up to 180 seconds for its first challenge. Keep the challenge lifetime and the authorization deadline unchanged.
- Avoid redundant historical host scans during split Incus intake. Keep full checks before staging and sealing the intake, before creating its derived configuration, and after reading back the completed configuration.
- Bind the G06 continuation after verified cleanup to the published Validation admission workflow and its matching collection workflow digest. Preserve the original failed run's reusable revision and retirement checks.
- Bind the G06 network POC to GitHub's immutable repository subject and retain failure diagnostics in the Root journal.
- Bind the Incus test controller's systemd slice to the original lease before engine startup and remove it after verified cleanup.
- Bind the Keycloak Application Acceptance runtime to the protected workflow that requires successful Tiny and Heavy aggregate checks before scheduling the acceptance cell.
- Bind the next isolated Incus run to the archived failed start, the ordered retirement journals and the exact successor workflow. Verify that the old lease resources remain absent without rewriting the original start outcome.
- Bind the next operating run to the rejected push and preserve evidence from the last closed VM.
- Bind the protected G06 operating continuation to the Validation Main admission that recognizes the exact terminal collector predecessor and to the final operating-only Supplementary workflow bytes.
- Bind the protected operating continuation to the caller that requires a successful Tiny check before the first case.
- Check the C39 observer's historical host resources after resolving the private configuration and again before returning a receipt, within the original job authentication budget.
- Complete the final native worker census before minting the short proof used by intake and upload verification, while retaining the original token expiry and worker binding. Give the profile client time to receive a signed final receipt without changing the Root authorization deadline.
- Confirm a slow guest shutdown by reading back the original VM after the bound STOP task clears. Report a heartbeat rejected before its first effect as such, so the client can receive the original execution's terminal evidence.
- Finish journaling a verified access withdrawal when a concurrent reader briefly holds the lease ledger. Keep the failed Acceptance attempt and its independently confirmed closure in the protected successor history.
- Give final observers a separate bounded read wait for cleanup receipts while retaining the existing Root proof and frame deadlines.
- Give protected Incus business tests a bounded private shared-memory mount so Ansible can start multiprocessing with a read-only container root. Preserve the original byte representation of retained execution manifests.
- Give the final Incus host verification a fresh observer authorization after binding the successful execution.
- Incus cleanup history - collect only authenticated closed observation bytes after durable closure, retaining their Ledger bindings and audit records. Historical collection stays bounded per call, so retained history can be drained safely before the next cleanup without raising existing limits. Prove the complete collection scope and metadata inventory before mutation; lease-specific collection preserves other leases' staged files and records.
- Incus cleanup metadata - recover ownership-checked observation files left by a crash before their Ledger reference was published, under the exclusive Ledger lock and within bounded work; preserve every durable reference and retain the original effect outcome without replaying resource deletion.
- Incus cleanup publication - finish metadata preparation before atomically recording the one-shot cleanup intent and its guard. Recover incomplete metadata writes only through durable exact-name reservations; retain HOLD for ambiguous publication or any possible resource mutation without replay.
- Incus cleanup receipt safety - preserve pending postchecks durably before deletion; validate quota exit and receipt completion inside the original deadline, then permit closure only with the same-process completion witness. A reopened Ledger holds until a fresh exclusive Root-session readback reauthenticates the original owner, custody, quota, full native scope and exact resource/consumer absence; no deletion or authority clock is repeated. Hash-bound inode-only metadata remains private audit evidence through durable closure and permits only exact-owned post-close metadata collection.
- Keep local-mail initialization check mode read-only without asserting unrendered Postfix transport settings or creating an ownership receipt.
- Keep the G06 network POC client connection out of child command input so Incus can create the isolated bridge.
- Keep the original operating outcome when Incus retires the verified stop task between reads. Require two matching observations of the stopped VM and prevent duplicate terminal replies after a transport failure.
- Keep the protected Incus configuration readback within its original authorization when GitHub briefly shows the assigned job's parent run as queued while other jobs are scheduled.
- Let a short watchdog lock finish before taking the derived run's first preparation lock, while keeping the original authentication deadline and one-time effect boundary.
- Let the watchdog bind the original operating job result while it removes the network rule. The first observer connection waits for verified success and returns only a pending reference. A fresh connection must verify the closed lease and host before returning the receipt. Match the observer operation to the selected business or operating cell before dispatch. Pin the next workflow to run broker cancellation, controller expiry and the failure drill in that order.
- Make the GitHub runner's Incus test environment compatible with Podman 4.9 by using a writable sticky directory for cell home and temporary files.
- Observe the same instance again if Incus briefly reports HTTP 500 during an already journaled shutdown. Keep the existing readback deadline and require the original stopped VM.
- Permit the protected C60 successor to revalidate its terminal predecessor before native intake while retaining the earlier committed intake and configuration proofs.
- Preserve both C60 seals and its empty terminal bank during the protected Heavy follow-up.
- Preserve the HTTP status of failed Runner01 assignment reads in private diagnostics and retry one identical request after a transient GitHub server response within the existing authorization window.
- Preserve the active successor identity when checking the retired C28 network fence.
- Preserve the completed Runner01 acceptance and authenticate the terminal operating push with no assigned operating jobs before admitting the reviewed continuation.
- Preserve the exact failed C52 unsealed intake prefix and empty lease bank as immutable predecessor evidence for a protected successor without adopting, repairing, sealing, or deleting that partial intake.
- Preserve the exact failed Goal 06 operating run and its unsealed intake as the authenticated predecessor of the next protected case-3 attempt.
- Preserve the failed G06 operating push and its original files, and bind the next admitted operating job to a time budget that includes native preparation.
- Preserve the failed Runner01 intake and configuration as read-only evidence when qualifying its next protected Main push.
- Preserve the original Incus preparation record and verify its cleanup before admitting the next protected push.
- Preserve the original operating result when shutdown denies a separate heartbeat before it records an intent.
- Preserve the original run result when a separate heartbeat is denied before it records an intent during shutdown.
- Preserve the protected Incus profile observer during transient contention with the watchdog's ledger close.
- Preserve the verified predecessor intake and configuration history when resuming the protected Incus validation job.
- Reauthenticate operating result retrieval on the same lease before the final host check.
- Recheck a briefly queued GitHub run during the initial G06 assignment when the authenticated job is already assigned to Runner01. Require a fresh running job and protected Main revision within the original deadline.
- Recheck closed Incus resources between two ownership and certificate observations, rotate saturated history digests and bind the unsealed operating intake to its original failed push.
- Record allowlisted firewall failure categories in the private runtime journal.
- Record the Incus context refresh intent with the committed authorization under one ledger lock. Brief lock contention before that checkpoint can recover within the existing authorization budget.
- Reduce GitHub history validation time by reusing verified TLS connections and immediately retrying at most one transient read within the existing authorization window.
- Reduce native-history wall time and preserve retry reserve under the unchanged authentication deadline by using six bounded request-local TLS readers while preserving every historical read, stability check, identity check, and retry limit.
- Reduce protected Incus intake time by reusing verified history digests within one read-only observation. Each observation still reopens the inventory and verifies its current identity. Bind the next Heavy run to the authenticated failed run and its preserved unsealed intake.
- Refuse managed AIDE policy changes in Level 2-only runs before mutation and align the scheduler wrapper with the pinned native Level 1 initialization and scheduling tags.
- Refuse whitespace, shell metacharacters and relative components in vendor audit execution paths before Git or archive transport activity.
- Reserve the full early heartbeat window in the continuous fence policy to keep Incus traffic available through renewal without extending either authorization or lease expiry.
- Retain the successful G06 broker-cancel result and the independently closed controller-loss failure when admitting the two remaining operating drills from their shared original run snapshot.
- Retry one transient GitHub history read per bounded TLS worker while preserving the existing authorization deadline, final native revalidation, and fail-closed behavior for repeated or permanent failures.
- Reuse sealed qualification validation within one runner heartbeat. Keep fresh file and host checks.
- Reuse the freshly authenticated metadata reader in the Incus snapshot offer and hash each system executable once per origin inspection. Both live host checks and the original authorization deadline still apply.
- Reuse the worker acquisition across the derived Incus lookup and bound the pre-challenge wait separately from authentication and lease deadlines.
- Send one authenticated cancellation on interrupt while waiting for the operating result.
- Separate archive staging and private job configuration into individually authenticated requests so Runner01 can complete both within their existing GitHub authorization windows.
- Start Incus runner job containers in their assigned network namespace without applying Podman 4.9's default ping group sysctl to that namespace.
- Start renewal earlier for derived Incus configurations to account for retained history verification.
- Support an explicit disabled installation handoff for an expired, verified pre-engine preparation so the updated finalizer can recover it.
- The protected G06 network proof waits briefly for the existing preparation lock before creating its claim and still checks the remaining authorization.
- Use Git's own read-only configuration parser, reject redirected Git metadata and run admission probes with a fresh environment so legacy filter syntax or inherited Git settings cannot bypass validation.
- Use the existing native receipt wait for operating results and preserve authorization and frame deadlines.
- Validate complete checkout and Git metadata before root Git probes, disable executable Git features and reject conflicting effective auditor bindings.
- Validate the original execution's host origin at the upload locator boundary and refresh native identity before returning the locator for independently authenticated artifact binding.
- Verify that no task or socket still references the retired C28 network namespace.
- Verify the same owned VM is stopped when its journaled Incus stop operation expires or its polling deadline elapses. Preserve holds for running or replaced VMs and unacknowledged stop requests.
- Wait briefly for a concurrent ledger reader before committing a paired Incus host firewall grant. Recheck authorization time at the checkpoint, issue the kernel update once, and preserve the allowlisted grant failure category in private runtime diagnostics.
- Wait briefly for a ledger reader when saving a verified firewall renewal receipt. Keep the already applied kernel operation and the original authorization deadline.
- Wait briefly for concurrent ledger readers when committing Incus firewall creation evidence. Kernel operations are issued once.
- Wait for Podman to finish writing its private container ID file during the existing bounded Incus runner startup. Record fixed startup failure codes in the local runtime diagnostics. Keep Podman storage inside the existing private quota mount without an additional bind on the overlay directory. Expose only the cell's own storage paths to Podman's mount namespace and restore host-side directory modes after tracking the container.
- Withdraw and retain a verified, fenced preparation that fails before engine startup. Distinguish reused network namespace inodes by kernel identity.
- cis_ubuntu24 - align the immutable CIS 1.0.0 audit producer with remediation role 1.8.0 so SSH and other audit checks use the supported variable contract without template repairs or suppressed controls.
- cis_ubuntu24 - align the immutable remediation dependency with the standard EE's Ubuntu24-CIS 1.8.0 while retaining the independent CIS v1.0.0 audit and explicit exception guards.
- cis_ubuntu24 - bind managed AIDE initialization to the admitted age decision so a later threshold crossing cannot authorize an unapproved database replacement.
- cis_ubuntu24 - compare offline archive contents with the admitted checkout and prevent subsequent vendor extraction.
- cis_ubuntu24 - compare offline audit files with authenticated pinned Git objects independently of index flags.
- cis_ubuntu24 - document the required AppArmor audit post-check in a subsequent play after vendor end-host.
- cis_ubuntu24 - keep generated audit variables in protected storage outside the source checkout.
- cis_ubuntu24 - quote both offline audit helper paths so collection installation paths containing spaces cannot select another controller script.
- cis_ubuntu24 - reject non-Boolean effective values for wrapper-consumed native switches before mutation, and retain the native section 3 and 6 scope for corresponding wrapper helpers.
- cis_ubuntu24 - reject vendor overrides that redirect archive execution, content mode or generated variables.
- cis_ubuntu24 - reject writable, executable or foreign AIDE databases before accepting an existing baseline.
- cis_ubuntu24 - require an actual Boolean false for the native AppArmor rewrite control when preserving approved attachments, so truthy strings cannot change profiles before the postcheck.
- cis_ubuntu24 - require guarded rebaseline admission when clearing an already managed AIDE exclusion policy.
- cis_ubuntu24 - require native AIDE section/control admission and Boolean recreation inputs, and reject container overrides that skip initialization.
- cis_ubuntu24 - retain admitted AIDE presence and age decisions across native register writes, reject conflicting caller bindings and recheck baseline state before and after native remediation.
- cis_ubuntu24 - scope admitted transport parameters to one vendor invocation so later plays retain their own inputs.
- cis_ubuntu24 - verify fixed auditor bytes through a bounded descriptor on a protected controller path before vendor copying.
- cis_ubuntu24 independently pins canonical Goss 0.4.8 and architecture checksums, verifies controller-acquired or offline bytes, and uses the vendor copy interface without requiring target Internet access.
- github_runner - Accept one Root-qualified replacement Main run after the recorded original client precheck failure, preserving attempt-one identities and original failure evidence, and reject unknown, reused or partially consumed invocations. Optional continuation controls bind the exact replacement run and controller until the operator completes the pilot and removes that temporary fence.
- github_runner - Admit the exact C43 successor only after the closed C42 native run, private archive, and independent cleanup evidence validate, while preserving the original native tuple and observer boundaries.
- github_runner - Admit the exact C44 successor only after the closed C43 native run, private archive, and independent cleanup evidence validate, while preserving the original native tuple and observer boundaries.
- github_runner - Allow a Root-sealed derived Incus configuration to reserve more time for heartbeat preparation while preserving the original authorization and lease expiry.
- github_runner - Allow cleanup of a retained broker-cancel VM after verified authorization expiry and engine exit 137 while preserving the original failure and private archive.
- github_runner - Authenticate the exact private Incus image copied by an operating cell so a failed startup can be archived and cleaned up.
- github_runner - Bind a fresh protected Incus test run to the verified terminal predecessor and its unchanged empty lease, intake, and configuration state.
- github_runner - Bind deny-first host-fence maintenance to the sealed dynamic bootstrap before the first native job, without creating a static registry or weakening runtime grant ownership.
- github_runner - Bind the Schema-46 delivery to the protected replacement Main push after the original GitHub push event was not materialized, while retaining the independently verified terminal C45 qualification.
- github_runner - Briefly wait for a competing preparation session before starting operating stop effects or checking the terminal outcome. Operations with possible effects are never retried.
- github_runner - Check inactive systemd service templates through a concrete read-only instance, retaining exact template-fragment, inactive-state, and no-drop-in requirements for every instance.
- github_runner - Classify GitHub HTTP and transport failures separately and allow one retry of an identical read after a transient transport failure in a native history acquisition.
- github_runner - Copy the pinned Ubuntu VM image into the private Incus project for the two Keycloak VM cases and reserve capacity for both the image and VM disks.
- github_runner - Finalize retained operating cells from verified diagnostics without business-quality acceptance, retire closed bindings through bounded fair supervision, and reject mismatched watchdog directories.
- github_runner - Give the original Engine exit and operating stop receipts a bounded ledger lock wait before saving their existing observations.
- github_runner - Isolate interrupted mail replacements and archive confirmed events durably without replay, so historical delivery records cannot exhaust pending notification capacity; keep mail fixtures private.
- github_runner - Issue the private Incus heartbeat proof after the final fresh worker census while retaining the original native challenge and lease deadlines.
- github_runner - Keep live READY separate from original-owner abort drainage and enforce the original quiet-observation deadline across native reads before authorizing another cleanup intent.
- github_runner - Keep physical test destruction pending until Root verifies the original native job, captured evidence, provider upload contents and owned cleanup; retain failed cells with revoked access for the configured custody period.
- github_runner - Keep polling for operating readiness while the preparation lock is busy or an Incus operation still prevents a verified VM observation.
- github_runner - Persist owned cleanup once per emptied directory and reuse the native filesystem-stat symbol while preserving every actual descriptor, mount, identity and deadline check.
- github_runner - Prepare repeatable authenticated Main-job intake, closed operating drills, independent custody watchdog and verified local-root mail through the disabled runtime-v2 installation path.
- github_runner - Preserve and clean up an archived terminal operating failure with an unexpected process exit without issuing a successful scenario receipt.
- github_runner - Preserve the original sealed intake and empty lease bank when preparing the successor to the failed protected run.
- github_runner - Preserve the original terminal GitHub result, private intake and configuration seals, and empty ledger when qualifying the next isolated Incus test run.
- github_runner - Preserve the recorded G06 intake and configuration for the failed pre-lease run while authorizing its protected successor.
- github_runner - Preserve the sealed intake and empty lease bank of the failed original push when qualifying a fresh protected Incus test run.
- github_runner - Preserve validated ordinary diagnostic delivery across typed finalization holds while retaining the exact original owner and denying trust, archive and partial-stream failures.
- github_runner - Provide the private POSIX shared memory needed by the operating controller and authenticate its staged Incus image when closing a failed startup.
- github_runner - Qualify the protected G06 successor after the Tiny prerequisite failed before Runner01 acquired a test lease. Preserve the original run, bank and existing runtime catalogues.
- github_runner - Read a newly sealed digest-only snapshot offer back through its already validated open archive descriptors instead of immediately repeating its full GitHub provenance and archive acquisition; retain the original deadline, all six native checks, the final identity readback, and the complete provenance revalidation on the next authenticated connection; bind the exact terminal C53 sealed-intake-only receipt as Schema 53 so its empty bank and one catalogue addition cannot be replayed as Schema 52.
- github_runner - Read active continuation leases in one validated Root bank snapshot with a bounded shared-lock wait, so a transient ledger write does not interrupt a live authorization renewal.
- github_runner - Recognize direct kernel propagation of the exact lease network namespace mount during failed-engine recovery. The independent check after removal still requires complete absence.
- github_runner - Reconcile the original operating container stop after independently verifying process exit, recorded output, and withdrawn access, without reissuing the stop.
- github_runner - Resolve an uncertain engine stop for the failure drill after verifying the original exit 23, stopped container, drained processes, and withdrawn network access.
- github_runner - Resume interrupted finalization after verified parent deletion using fresh parent absence and exact verified child receipts, preserving recreated-resource and unknown-effect holds.
- github_runner - Resume one transient GitHub history interruption within the same pre-intake proof. Keep verified history results request-local and recheck the current job, Runner assignment, Root configuration and deadlines before accepting the proof.
- github_runner - Retry a brief ledger lock collision only while committing the final pre-consume heartbeat checkpoint. Preserve single-use proof consumption and recheck the existing authorization deadline before writing.
- github_runner - Reuse the already authenticated split-intake request and absolute deadline while acquiring its first sealed snapshot, retaining all post-download, pre-seal, final readback, and later lease gates; continue from the exact terminal C48 sealed-intake-only state without replaying it.
- github_runner - Reuse the final verified configuration-factory readback when returning a sealed configuration to its originating job. Runtime lease admission still requires a fresh proof.
- github_runner - Reuse the split-intake reader reauthentication after a sealed configuration is written or replayed instead of repeating the same complete host scan. A full host check still gates configuration creation, and the fresh configuration locator checks origin before lease or VM admission.
- github_runner - Revalidate the exact current GitHub job throughout private snapshot preparation and perform the historical host checks at the intake creation, sealing and completion boundaries.
- github_runner - Revalidate the original terminal failure, private capture and independently verified resource absence before admitting the protected successor for the failed run.
- github_runner - Skip the duplicate historical host scan when creating the initial authentication proof for each protected split-intake phase. Full host verification still gates staging, sealing, the final readback and lease creation.
- github_runner - Traverse Root-owned search-only socket directories using Linux O_PATH handles in both public Incus clients, preserving directory ownership, mode and symlink checks without adding directory-read permission.
- github_runner - Validate the closed C44 lease for the future Schema-45 continuation while binding its sealed native snapshot separately from the completed provider graph and keeping unpublished successor pins closed.
- github_runner - Validate the terminal C45 provider graph and its sole sealed intake for the future Schema-46 continuation while retaining an empty lease bank, an unchanged configuration catalogue, and closed successor pins.
- github_runner - Verify retained host resources once after reading the sealed initial run configuration. Keep the full check before the native authentication challenge.
- github_runner - Wait for completed owned image-delete tasks to disappear before recording project deletion, preserving unknown-effect holds and strict proof-based cleanup fixtures.
- github_runner - accept a uniquely containing Root subordinate-ID reservation without expanding the requested engine mapping; retain account and overlapping-reservation rejection.
- github_runner - accept an explicitly owner-approved open-ended maintenance window for physical handoff, keeping bounded windows and independent job expiry and retention limits unchanged.
- github_runner - accept the official runner archive's root directory marker without recreating the private staging directory; reject non-directory root entries before extraction.
- github_runner - accept the reviewed continuation after a terminal G06 pre-lease failure. Bind the successor run to the published Validation workflow and the exact caller workflow.
- github_runner - accept the reviewed current workflow and reusable-workflow pair for a schema-five continuation while preserving the immutable failed-run history and rejecting mixed or unknown pairs.
- github_runner - acquire independent continuation histories with at most four concurrent readers while preserving each complete ordered family, deterministic failure precedence, worker joining, and all fresh checks before later effects.
- github_runner - activate the deny-all private namespace links before adding the Incus backend route.
- github_runner - add a fixed fourth-history continuation that preserves all original failed native runs and authenticated no-work evidence without renewing authority.
- github_runner - add fail-closed Schema 49 continuation support for the exact closed C49 Heavy delivery failure while preserving the active Schema 48 qualification and requiring separately published successor pins.
- github_runner - admit the corrected Incus workflow after a failed Podman start only after independently verifying cleanup and retaining both cleanup journals. Preserve final observation after verified withdrawal and cleanup of the successor's network access. Keep the last verified grant observable when a heartbeat is interrupted.
- github_runner - admit the publisher's bounded one-or-two-cell registry during installation while preserving the shared-runner serial lease barrier between Heavy and Application Acceptance selectors.
- github_runner - allocate fresh capture files when the filesystem reuses log inodes from an earlier lease in the same boot, and allow cleanup of a terminal failed lease after its unbound start has been independently reconciled and preserved.
- github_runner - allow a complete namespace census to stabilize after more than 32 discarded process snapshots while preserving the original ten-second deadline, finite anti-spin bound, and hard reference denials.
- github_runner - allow an explicitly Root-sealed initial transition floor while reducing the configured maximum to the actual signed authorization remainder and retaining the existing authorization and unwind reserves before admitting a lease.
- github_runner - allow offline generic syntax checks of physical host preparation while rejecting execution without an explicit target before host reads or package effects.
- github_runner - allow only the bounded fence-renewal prewrite readback to observe an expired old timed element while retaining exact ownership, policy, tuple, deadline, and postwrite verification.
- github_runner - allow strict retirement collection to share a read lock on the pinned historical ledger and wait briefly for an active writer before taking a fresh snapshot.
- github_runner - allow the first owned network-fence transaction to reach its journaled namespace creation when the runtime namespace parent is absent, while retaining strict checks for existing paths.
- github_runner - authenticate and retire the cleaned official C47 Heavy delivery that failed before its first upload intent, while keeping C46 as the last successful qualification and requiring a new protected successor push.
- github_runner - authenticate the exact terminal C57 no-effect delivery as one Schema-56 successor without replaying the closed C55 effects.
- github_runner - avoid retaining unused inventory payload copies and repeating lexical path construction or immutable-bootstrap decoding. Preserve complete fresh file-content, ancestor, metadata, catalogue, and drift checks at every boundary.
- github_runner - bind cleanup process identity to start ticks across ordinary live scheduling transitions and reacquire complete network reference scans after transient churn within the original time budget.
- github_runner - bind the Schema-45 continuation to the protected C45 workflow whose operating guards admit the exact closed C44 predecessor.
- github_runner - charge slow native qualification and durable-intent writes against the allocation window and recheck immediately before the local Incus create request, preventing late VM creation after admission expiry.
- github_runner - continue bounded observation retries through a burst of discarded process snapshots while keeping the original census deadline.
- github_runner - distinguish a changed borrowed socket descriptor from a stable forbidden namespace socket; only descriptor churn may trigger complete reacquisition within the existing deadline.
- github_runner - download the pinned physical runner payload directly on the target over verified HTTPS instead of relaying the large archive through the operator connection.
- github_runner - explicitly disable disposable VM autostart and require native readback of the value so a host restart cannot silently resume a worker.
- github_runner - expose a closed initial-auth-idle-v1 local client capability check so physical callers reject incompatible installations before requesting admission.
- github_runner - inspect complete backing-file extent mappings through bounded FIEMAP pages with one proof deadline, retaining full allocation coverage and rejecting holes or unsupported flags without increasing quotas.
- github_runner - inspect complete bounded backing-file extent mappings across pages instead of treating a full first FIEMAP page as sparse storage; preserve allocation, quota and cleanup deadline checks.
- github_runner - inspect independent empty thread descriptor tables during namespace drain while retaining reference and ownership checks.
- github_runner - interrupt executable verification at the initial VM preparation deadline, check each task's mount view during ordinary cleanup, and verify the retired host interface and namespace alias before and after checking the original resources.
- github_runner - join independent GitHub readback requests and all four complete process-view checks, preserving both observation rounds, joined failures, host-file equality and aggregate byte limits.
- github_runner - keep authenticated retired Incus preparation directories as historical evidence while resolving current execution and observer configurations; reject altered history and unqualified partial directories.
- github_runner - optionally restore only the exact installed Ubuntu package Podman AppArmor conffile when a missing attachment flag blocks library loading; reject unknown policy bytes.
- github_runner - permit only an explicitly sealed, separately retired original partial-preparation bank during a code-only installation while retaining generic all-closed checks and the original unknown outcome.
- github_runner - pin the complete retirement qualification and the independently checked storage volume, inspect every task's mount view during retirement, and retry a full socket scan if a local descriptor closes.
- github_runner - populate each fresh private engine store with the pinned image before publishing the runtime context, using Podman 4.9-compatible options.
- github_runner - preserve all three failed native deliveries in the fixed continuation contract without resetting history or relaxing admission.
- github_runner - preserve deterministic sanitized evidence archives when a verified evidence filename exceeds the USTAR leaf-name limit while keeping the existing client metadata and integrity checks.
- github_runner - preserve explicitly bound terminal runtime-instance failures during disabled cold installation, verifying original machine, boot, invocation, unit metadata and empty cgroups before and after copying. Unknown, active, reset or changed instances still deny installation without resetting their history.
- github_runner - preserve failed partial-preparation history with effects when qualifying one finite successor; never reinterpret it as a no-work or successful attempt. Bind execution actor identities while ignoring unrelated profile metadata.
- github_runner - preserve retired execution provenance while binding its continuation to a distinct, exact successor workflow and reusable-workflow pair.
- github_runner - preserve standard-library HTTP response EOF semantics without reusing a closed socket, while rejecting truncated bodies and retaining acquisition limits.
- github_runner - preserve the exact closed C55 failed delivery as a fail-closed Schema 55 continuation and require a distinct empty successor bank before revalidating its immutable lease, archive, and catalogues.
- github_runner - preserve the exact eighth completed prelease failure and its sealed intake/configuration through a separately qualified next Main transition without retrying the original job or changing its historical policy.
- github_runner - preserve the exact seventh failed pre-lease native history, its sealed intake, unsealed preparation prefix, and empty original store. Require a distinct authenticated successor without adopting partial state or resetting earlier attempts, retention, or authorization deadlines.
- github_runner - preserve the original sixth failed post-publication preparation and require its verified retirement plus a distinct normal successor push before renewed operating acceptance.
- github_runner - preserve the separately retired original partial preparation and all prior native histories when qualifying an exact subsequent Main transition; unknown effects remain unknown.
- github_runner - reacquire complete storage-consumer observations after bounded task or process churn under the original deadline; retain global inventory limits and immediate denial for real references or visibility failures.
- github_runner - reacquire one complete worker observation when the verified runner installation, service, or native controls cross a single trust boundary during collection, while continuing to reject persistent drift.
- github_runner - reacquire task and descriptor tables for the same verified live process if they change during a namespace check, within the existing scan deadline.
- github_runner - reacquire the complete Incus namespace census after a kernel-confirmed process group exit, within the existing scan budget. An exited group leader with live threads still prevents admission.
- github_runner - reacquire the full Incus namespace census within its existing deadline when socket borrowing races with a kernel-confirmed process exit. Distinguish fixed census errors in private diagnostics.
- github_runner - read runtime receipt cell configuration through the existing sealed cell contract, retaining its size and digest guards for source inventories larger than 64 KiB.
- github_runner - reduce duplicate full stock verification during native revalidation through a process-, thread-, and socket-bound one-use acquisition. Keep fresh complete stock checks at both boundaries, independent short maps brackets, and complete process-root metadata scans against sealed membership.
- github_runner - reduce repeated lexical validation and process-tree proof classification while preserving the exact path vocabulary, complete fresh namespace observations, metadata checks, and unchanged authorization budgets.
- github_runner - reject cross-filesystem context publication before creator effects and retain verified pre-engine failures through exact certificate withdrawal, native terminal custody and original-resource cleanup. Accept only original issued custody proofs, retaining their identity and single-use guards.
- github_runner - render runtime anchors with the publisher's exact compact canonical JSON bytes so an existing legitimate published generation passes installation readback without anchor replacement or authorization changes.
- github_runner - repeat the bounded network namespace observation when another process closes a socket during acquisition.
- github_runner - require the stopped legacy runner unit to be disabled before issuing an expected-ID registration handoff target.
- github_runner - resample a changed process mapping once during authenticated intake. Require two matching, fully verified observations within the original authorization.
- github_runner - restart the complete Incus namespace census within its existing deadline when a terminal task cannot yet prove whole-group exit. Persistent ambiguity and any live reference continue to hold admission.
- github_runner - retain both proved failed Main histories in a closed Root-sealed continuation while binding all pilot cells to the exact genuine successor run.
- github_runner - retain bounded private runtime failure stages and allowlisted reason codes without logging credentials or changing admission behavior.
- github_runner - retain exact ancestry and mount ownership checks while releasing large retained engine trees with bounded directory descriptors and depth-ordered filesystem durability barriers inside the original cleanup deadline.
- github_runner - retain fixed acquisition failure diagnostics before sanitizing public errors, without inspecting exception text, partial bodies or credentials.
- github_runner - retain the original authenticated mapping-resample deadline through the final worker acquisition boundary. Continue to require two matching, fully verified observations and reject continued drift or expiry.
- github_runner - retain typed nsfs namespace mount roots in cleanup inventories while rejecting their use as ordinary filesystem roots.
- github_runner - retry brief ledger lock collisions in derived heartbeat policy and registry reads, during challenge acquisition, and when reading the original engine lease during supervision. Authorization deadlines still apply.
- github_runner - return a newly sealed digest-only snapshot offer without spending the original OIDC deadline on a redundant final native read, while preserving the full seal gate, exact archive readback, and fresh authentication before configuration creation, and bind the resulting sealed-intake-only terminal state to one exact protected successor.
- github_runner - revalidate each original ancestor and mount identity with bounded directory descriptors during storage cleanup, preserve child-before-parent durability with depth writeback barriers and refuse partial cleanup with live or unobservable process, mount or cgroup consumers under the original deadline.
- github_runner - revalidate preserved seventh-history catalogues after a successor stages its own intake or configuration. Keep initial qualification exact and authenticate every addition against the current successor.
- github_runner - serialize Root provisioning and stopped handoff calls before native effects and reject unsafe existing lock inodes without repair.
- github_runner - serialize full runner-tree walks within each acquisition round while checking all four process roots.
- github_runner - start the longest historical lookup in the first batch and reduce repeated path and mapping work during full process scans within the existing authorization deadline.
- github_runner - tolerate a second process-mapping transition at the single authenticated intake stabilization boundary. Continue to require two adjacent, fully verified observations and reject continued drift or expiry.
- github_runner - validate canonical paths without repeated path parsing, reuse only the same collection's fresh verified host-file evidence while rechecking process namespaces, and reject native proofs that expire during worker reacquisition.
- github_runner - validate closed process-root inventories with a fresh anchored metadata scan, retain only the managed Node process's exact non-executable kernel io_uring backing, and separate the initial authentication idle wait from bounded frame reads.
- github_runner - verify the complete immutable C55 terminal record when continuing its failed delivery, while retaining the existing exact job, source, controller, conclusion, and native-result checks.
- github_runner - wait for the original verified empty engine graph before returning operating custody, so the next case retains its normal capacity admission requirements.
- github_runner - withdraw and retain an authenticated published Incus context after a pre-engine failure, preserving the original four-hour retention and verifying signed ownership before exact context cleanup.
- github_runner allows engine preflight to share ledger reads and briefly waits for the one engine-start intent transaction before rechecking lease scope.
- github_runner archives a failed G06 lease after verified access withdrawal and before any engine start intent, then uses the existing owned-resource finalizer and independent absence check.
- github_runner binds the next protected Application Acceptance run to its proven pre-engine predecessor, including the original failed checks, private archive, and confirmed resource absence.
- host_firewall - hash coupled preview command bytes directly before Ansible's native JSON conversion, keeping the approval digest identical to the transaction's canonical policy digest.
- host_firewall - preserve actual numeric bridge interface-index operands across device deletion, rejecting symbolic snapshot drift and unsupported forms before mutation even when nft --numeric prints names.
- host_firewall - scope recovered coupled rollback bindings to one invocation so subsequent policy inputs and fingerprints remain fresh.
- incus - atomically reconcile exactly one subordinate ID declaration for the managed owner, preserving unrelated entries and removing earlier short duplicates that prevented isolated container allocation.
- incus - bind maintenance Install and Configure actions to the exact changed members of the pinned package closure, preserving already configured dependencies without reinstalling them; keep full archive validation, final closure verification and once-only unknown-outcome guards.
- incus - bound fixed Debconf public-file reads to their authenticated sizes so the qualified Perl binary is not rejected by the smaller general input limit.
- incus - keep the offline controller scenario unprivileged and verify the unchanged Root-owned subordinate-ID task separately with real check-mode, ownership, unrelated-entry preservation and idempotence tests in an isolated Root EE.
- incus - require schema-2 private staging of all 32 canonical APT cache archives, including separately verified copies of the six direct inputs, so offline installs reach the final archive hook without broadening package or download authority.
- incus - validate both subordinate ID files before writing either, aggregate their change results, and restart the configured daemon service instead of restarting startup/shutdown units after ID changes.

Known Issues
------------

- Actual OIDC permission/token delivery, native physical-runner service integration and complete Heavy/Main acceptance remain open.
- Guest prerequisite inspection is not image provenance, registration authorization or operating acceptance; its native collection still requires qualification.
- Local alarm mail has no default installation or scheduler and does not constitute personal acknowledgment or capacity release.
- Native executor/token transport, actual job assignment, cleanup and complete operating acceptance remain unqualified.

v1.17.0
=======

Minor Changes
-------------

- host_firewall - support default-off exact UDP53 clients bound independently to each observed private bridge gateway.
- openssh_server - add explicit plan/apply/confirm/rollback finalization with source/target guards, candidate rendering, protected snapshots and a controller-independent 300-second systemd rollback timer.
- podman - add an opt-in pinned authoritative-only Aardvark startup policy without restarting the shared resolver.

v1.16.0
=======

Bugfixes
--------

- host_firewall - support explicit rootful container HTTPS publishing with exact source, bridge, endpoint and conntrack-DNAT bindings, plus separately identity-bound local proxy hairpin access; defaults remain closed.

v1.15.0
=======

Minor Changes
-------------

- Add a default-off, least-privilege container-to-host Aardvark DNS input contract to ``lit.ubuntu.host_firewall`` for exact managed interfaces, RFC1918 source networks, and one observed bridge gateway.
- Add fail-closed per-client container-to-host Squid capabilities that bind one bridge, source /32, observed bridge gateway, port, and operating mode without an aggregate interface/source/destination cross product.

v1.14.0
=======

Minor Changes
-------------

- Add an exact, default-off container-to-management service forwarding contract to ``lit.ubuntu.host_firewall`` for tightly scoped application paths such as Guacamole-to-RDP.

Bugfixes
--------

- Preserve path-MTU discovery and other related IPv4 ICMP errors for exact container-service forwarding rules while retaining the configured source, destination, protocol, port, and interface boundaries.

v1.13.0
=======

Minor Changes
-------------

- Add the lit.ubuntu.forward_proxy_client adapter for APT, host processes, systemd services, and explicitly enabled Podman clients. Extend the hardened nftables role with the matching proxy egress boundaries. The portable Squid service is provided by lit.supplementary.forward_proxy.

Security Fixes
--------------

- Require the host-firewall forward-proxy socket owner to be Ubuntu's exact reserved non-login proxy identity at UID/GID 13 before granting public HTTP(S) egress.

v1.12.0
=======

v1.11.0
=======

Minor Changes
-------------

- host_firewall - add a fail-closed Ubuntu 24.04 nftables policy with per-function IPv4 management sources, canonical JSON readback, isolated table/include ownership, a single locked rollback-protected transaction routine, and canonical rejection of every IPv6 input spelling for this target baseline.
- host_firewall - add a fail-closed public service access contract with per-service protocol, port, mode, and exact-host source authorization.

Security Fixes
--------------

- host_firewall - prohibit whole-ruleset backup/replay and root nftables configuration replacement, execute nft validation during global check mode, reject ambiguous aggregate source lists, require short-lived signed one-time authorization, enforce a target-specific deny-by-default egress contract, and reject confirmation unless the end-to-end IPv4-only and evidenced provider IPv6-filter boundaries hold. Bound external commands and lock waits below the rollback watchdog, retry stale-lock rollback, and durably order terminal and active-state transitions.

v1.10.0
=======

Minor Changes
-------------

- Add users_accounts_global as a final user-definition layer whose values take precedence over base and extra definitions for the same account.
- Allow the developer_tools role to upgrade operating-system Node.js packages by setting developer_tools_nodejs_package_state to latest.
- Delegate the live LUKS and Tang scenario plus every ``protected-incus`` scenario to the pinned ``modulix-validation`` workflow with an immutable candidate, mandatory post-assertion markers, centralized cleanup, and normalized evidence.
- Make incus_instance reconciliation idempotent for cloud-init, config, and limit values, reject generated key-only cloud-init without an SSH key, and pass configured profiles correctly when creating an instance.

Bugfixes
--------

- Add an opt-in Podman AppArmor profile repair and targeted reload so Ubuntu hosts can restore the package-compatible unconfined attachment profile before validating the direct Podman executable; also reconcile the system Podman socket to its explicitly configured state.
- Allow opt-in Node.js runtime options for npm and npx operations so hosts without working IPv6 egress can explicitly prefer IPv4 DNS results.
- Allow the Podman role to restore and reload Ubuntu's package-compatible unconfined Buildah AppArmor attachment profile independently.
- Allow the Podman role to restore and reload explicitly declared helper attachment profiles needed by the rootless container toolchain.
- Enable Ubuntu's socket-activated SSH listener in generated Incus cloud-init data while retaining service fallbacks for other guest images.
- Install the configurable openssh-server default in generated Incus cloud-init data so minimal cloud images expose the declared SSH contract.
- Keep generated key-only Incus SSH accounts unlocked while password authentication remains disabled, allowing OpenSSH public-key login.
- Make the shared isolated Python toolchain readable and traversable by declared developer users even when controller umask defaults are restrictive.
- Match generated Incus cloud-init networking to both container and virtual machine Ethernet interface names instead of assuming an incus0 device.
- Reconcile declared Incus preseed networks when the daemon was already initialized with different bridge settings.
- Reconcile missing Incus storage pools from the preseed even when another pool already initialized the daemon.
- Reload the declared Podman AppArmor profile on every real role run so an already-correct file cannot leave stale restrictive kernel policy active.
- Remove the generated guest account's unusable shadow lock after cloud-init creation so OpenSSH accepts its authorized key on images that retain it.

v1.9.0
======

Minor Changes
-------------

- Harden the cis_ubuntu24 integration with separate fail-closed remediation and audit modes, exact native-profile validation, an inventory exception schema, immutable remediation and audit dependency metadata, and idempotent handling of the package AIDE service when the cron scheduler is selected. Preserve a traversable audit log directory when inventory disables the pinned upstream role's defective recursive file-mode remediation, and persist the network sysctls whose pinned audit persistence checks are malformed.
- Reconcile the root Incus SubUID/SubGID allocation before daemon operations.
- collection_tooling - Synchronize the centrally managed Renovate policy and guarded automation workflows.
- developer_tools - Add isolated pinned Python tooling, pinned global npm packages, private workspace directories, and SHA-256-verified standalone release binaries for reproducible development hosts.
- github_runner - Add a backward-compatible, data-driven multi-instance interface with isolated installation and work directories, per-instance registration lifecycle with distinct registration and removal tokens, and independent systemd service management. Organization runner groups and declarative cleanup of externally managed legacy services are supported for controlled migrations.
- incus - Add fail-closed JSON discovery, optional preseed initialization, and declarative project and profile reconciliation for Incus hosts.
- podman - Exercise the role in its basic Molecule scenario with isolated, non-mutating inputs instead of a syntax-only marker stub.
- users - Add opt-in exact supplementary-group and exclusive authorized-key reconciliation for security-sensitive developer accounts.

Breaking Changes / Porting Guide
--------------------------------

- Raise collection minimum ``requires_ansible`` from ``>=2.16.1`` to ``>=2.18``. Consumers running ansible-core below 2.18 must upgrade before using this collection release.

Bugfixes
--------

- Guard external GitHub runner service metadata when the optional unit-file check is skipped.
- Make GitHub runner instance validation compatible with strict Ansible boolean conditionals and redact token-bearing instance data on failures.
- Pass ``--no-profiles`` when an instance explicitly declares an empty profile list.
- developer_tools - Bound npm registry fetch timeouts and retries so global Workbench CLI installation cannot hang indefinitely on transient network failures.
- developer_tools - Install Python virtual-environment support before creating the isolated toolchain on Ubuntu hosts.
- developer_tools - Require an exact Packer archive checksum and prevent the OpenShift client archive from reporting changes on every run.
- incus - Prevent initialization, project, and profile mutations during Ansible check mode.
- incus - Treat the recognized uninitialized-daemon response as empty storage state while failing closed for unrelated discovery errors.
- users - Reject malformed SSH key declarations before authorized-key reconciliation.

v1.8.0
======

Minor Changes
-------------

- luks_unlock - Add an explicitly non-idempotent, one-run recovery option to rebuild initramfs after an existing Clevis binding passes every verifier.

Bugfixes
--------

- luks_unlock - Enforce the declared Tang signing thumbprint during preflight and cached-advertisement enrollment, verify persisted bindings using Clevis's URL-only representation, and bound an exact-keyslot online unlock test without exposing key material.

v1.7.0
======

Minor Changes
-------------

- Add the inventory-driven ``lit.ubuntu.openssh_server`` role with validated multi-port transition support, Ubuntu systemd socket-activation reconciliation, check-mode coverage, directive-injection protection, and secure public-key-only defaults.
- Added guarded Ubuntu LUKS initramfs unlock automation with a secret-free Hetzner installimage Dropbear bootstrap, pinned Clevis Tang bindings, and a minimal Tang socket deployment role.
- developer_tools - Add configurable Node.js/npm/npx installation and markdownlint-cli2 validation support.
- docs - Apply the shared enterprise README structure.
- docs - Consolidate generated governance metadata and license policy on shared-assets-lit.
- netplan - Add validated rendering support for tagged VLAN interfaces.
- release_model - Add managed compatibility matrix documentation and structured release evidence fields.

Bugfixes
--------

- shared_tooling - Dispatch collection publishing from protected main with the managed release environment and Galaxy credential, make lint compatibility detection rely on the execution environment, and ignore generated local collection-install and Python cache artifacts.

v1.6.0
======

Minor Changes
-------------

- developer_tools - Add optional actionlint installation from the upstream release archive with checksum verification.

v1.5.0
======

Minor Changes
-------------

- molecule - Run Docker-driver light scenarios with host networking so they clean up reliably through the rootless Podman API socket.
- podman - Add optional system and rootless user Podman API socket management for workbench container flows without Docker.

v1.4.0
======

Minor Changes
-------------

- lit.ubuntu - Verify automated collection release workflow cycle 2.

v1.3.0
======

Minor Changes
-------------

- lit.ubuntu - Verify automated collection release workflow cycle 1.

v1.2.0
======

Bugfixes
--------

- ubuntu - Restore collection roles, Molecule scenarios, and collection dependency metadata on the develop branch after the shared-assets-lit release workflow migration.

v1.1.0
======

Bugfixes
--------

- ubuntu - Restore collection roles, Molecule scenarios, and collection dependency metadata on the develop branch after the shared-assets-lit release workflow migration.
