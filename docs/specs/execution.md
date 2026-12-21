# Execution

**Status:** designed, not built, as of `2026-11-24`.
**Claim prefix:** `EX`
**Governed by:** ADR-0054, ADR-0001, ADR-0011, ADR-0012, ADR-0013, ADR-0014, ADR-0021, ADR-0025,
ADR-0027, ADR-0042, ADR-0047, ADR-0049, ADR-0052; invariants 1, 4, 5, 10, 11, 12, 13, 14.

## Purpose

Execution turns "run this on the fleet" into work on each targeted server and the results back.
It is the one path every caller goes through to act on a server, which is why an AI-agent that
cannot be trusted with a fleet may still drive one. Before anything is sent, Relay works out
exactly which servers are targeted, checks the caller may ask, caps how many servers one
request can reach, and records what happened. A change that starts failing is sent to no
further servers, and nothing runs twice. What each server will actually do is decided on that
server, by rules kept there (its Policy), after everything here has passed.

## Surfaces

| Surface | How it is reached |
|---|---|
| **MCP** | `run_operation` (typed Operation), `raw_exec` (argv), `get_job`, `cancel_job`. |
| **Control API** | `POST /api/v1/operations`, `POST /api/v1/raw-exec`, `GET /api/v1/jobs/{id}`, `POST /api/v1/jobs/{id}/cancel`. |
| **Admin Console** | Starts no dispatch (ADR-0052); it shows Jobs (`audit-and-read-lane.md`) and may cancel one under EX-37. |
| **Node plane** | Each Task travels down its Node's stream (`node-connection.md`). |

## Behaviour

### One pipeline

- **EX-1** MCP and the Control API reach execution through one capability-layer entry point.
  Its dispatch type and constructor are unexported, so a package outside the layer that builds a
  dispatch fails to compile, and a structural guard per adapter forbids naming the constructor.
- **EX-2** The Console names no dispatch entry point; its structural guard forbids every one.
- **EX-3** One call runs its stages in this order: the Freeze gate, the empty-Selector refusal,
  Selector resolution, Template resolution (EX-6, EX-15), authorization, the idempotency lookup,
  the zero-match refusal, the Template refusals (EX-51, EX-61), the blast-radius cap, the
  approval gate, dispatch, audit. A frozen Relay or an unauthorized caller therefore learns
  nothing from a key lookup, a match count or a Template's slots.
- **EX-4** Each stage can only refuse, park or pass the call on; none widens a later stage.
- **EX-5** Selector resolution resolves against the registry across the four label namespaces,
  and evaluates `state:` terms at resolution time (`selectors-and-labels.md`).
- **EX-6** For a Template Operation, matched Nodes that do not report the Template are excluded
  before authorization and the cap, appear in the result as `unsupported`, and are never sent a
  Task.
- **EX-7** Caller-asserted attribution is removed from the context before the authorization
  decision, so authorization never reads a value the caller supplied about itself.
- **EX-8** Raw Exec is this pipeline carrying an argv, never a path of its own, and takes the
  mutate risk class whatever the adapter passes.
- **EX-9** On MCP, a dispatch may carry an idempotency key. A repeat of the key by the same
  Account within 24 hours returns the existing Job and dispatches nothing; another Account's use
  of the same key is a separate request, and after 24 hours the key dispatches afresh. The
  window is a constant, and a repeat is audited as a read of the Job.
- **EX-10** The approval gate runs after the cap and before any Task exists; what a park leaves
  and how it is audited are `approval.md`'s.
- **EX-11** Every dispatch, including one whose dispatcher errored partway, has its outcome
  written to the audit trail. On a stop signal the Relay waits up to 60 seconds for running
  Jobs, so a Job that finishes inside that bound has its outcome written before the Relay exits;
  one still running is logged by ID (R57).
- **EX-66** A dispatch whose outcome write fails after it has returned its Job ID records the failure on the Job where the store can still write it, and `get_job` and the Jobs route show it.
- **EX-12** The execution path never evaluates Policy; a Node's own daemon decides what it runs.
- **EX-69** Before the pipeline runs, an adapter refuses a request it cannot decode or whose
  fields break their declared bounds: a missing required field, a Selector that does not parse,
  a value out of range or too long. How long a call waits is the adapter's too.

### The blast-radius cap

- **EX-13** The Relay enforces the cap before dispatch, on the count of Nodes left after
  Template exclusion (invariant 5).
- **EX-14** There are two caps, chosen by risk class: read, default 10,000 Nodes, and mutate,
  default 100. The cap is an inclusive maximum, and an unspecified class takes the mutate cap.
- **EX-15** A Template dispatch takes the cap of the most restrictive class the reached Nodes
  report (ADR-0042).
- **EX-16** No session can change a cap (`relay-configuration.md`), and a non-positive value at
  the cap check is clamped to the default, never treated as unlimited.

### The three execution tiers

- **EX-17** No Native Operation (`operations-and-templates.md`) runs a shell: any process one
  starts has an argv whose shape the daemon's own code fixes, each argument value its own
  element, and the daemon starts processes only from its executor.
- **EX-18** A Template body runs under `/bin/sh -c`, and every placeholder becomes a quoted
  positional parameter whose value follows as its own argv element, so no slot value is ever
  part of the text the shell parses.
- **EX-19** A placeholder may stand only as a whole word of a top-level command. One in quotes,
  nested, or in a code-running position decidable from the body makes the whole Template set
  unloadable; an undecidable one is a `policy check` warning and an error under `--strict`.
  A body holding a placeholder holds no here-document, here-string, `((`, `$((`, `$[` or `#`
  straight after `)` either: one that does makes the whole set unloadable.
- **EX-20** Raw Exec runs the caller's argv with no shell, so the caller chooses which binary
  runs, not what runs after it. Its gate on the Node is `policy.md`'s.
- **EX-21** Arguments and Raw Exec argv are the record of what was done and are audited
  verbatim; by contract a caller never passes a secret in one, and no slot type holds one (R55).
- **EX-60** The `list_operations` description tells the caller that arguments and Raw Exec argv are audited verbatim and must never carry a secret.

### Fan-out, timeouts and halts

- **EX-22** A call makes one Job, and the Job one Task per resolved Node. At most 16 Tasks of one
  Job are `Dispatched` and unresolved at once, a built-in constant, in no promised order.
- **EX-23** The daemon runs one `mutate` Task at a time per Node and up to 4 `read` Tasks at once,
  a constant, classing each Task from its own vocabulary and Raw Exec as mutate.
- **EX-24** A Task carries the timeout the caller asked for. The daemon applies 30 seconds when
  none is asked for and caps any longer request at 300 seconds. Its clock starts when the daemon
  receives the Task, so a Task can time out while queued. There is no Job-level timeout.
- **EX-25** A Task that overruns its timeout resolves `timeout`, an outcome recorded against
  that Node.
- **EX-26** A `mutate` Job halts on its first `failure` or `timeout`: no further Task is sent,
  every unsent Task resolves `cancelled` with the halt as its reason, and Tasks whose send has begun
  finish with their real outcomes (R56), except across a restart (EX-28). The Job's result names the
  halting Node and why.
- **EX-27** `denied_by_policy`, `unsupported`, `unreachable` and `version_refused` do not halt a
  Job, and a `read` Job never halts.
- **EX-28** A halt survives a Relay restart. Before the Relay serves, it sends no Task of a halted
  Job: a sibling still `Pending` resolves `cancelled` with the halt as its reason, and one
  `Dispatched` resolves `failure` with exit code -1 and stderr saying it may have run (R56). Each
  outcome is audited.

### At most once

- **EX-29** Every Task of a Job is written to the store as `Pending`, under its own unique ID,
  in one transaction with an audit record of the dispatch's intent, before any Task is
  dispatched. That record names the caller, the Selector, the Operation with its arguments and
  the number of Nodes; if the transaction fails, nothing is dispatched.
- **EX-30** A Task is marked `Dispatched` in the store before it is sent, so a send error leaves
  it `Dispatched`, never resolved.
- **EX-71** On restart the Relay re-sends each Task `Dispatched` without a result, for its
  result, except a halted Job's (EX-28), when the Task's Node connects, and only if the Task was marked `Dispatched` (EX-30) no more than 10 minutes earlier by the Relay's clock, a built-in constant checked immediately before each send. No Task is sent for its result later than that, whatever prompts the send. One past the limit is never sent and resolves as EX-62's does, halt included; until its Node connects it stays `Dispatched`.
- **EX-32** No `Pending` Task survives a restart into execution, and `unreachable` and
  `version_refused` Tasks are terminal and never reconciled.
- **EX-33** A Task for a disconnected Node is never sent, queued or retried: it resolves
  `unreachable` at once, and a reconnecting Node never runs it.
- **EX-72** A Task moves `Pending` → `Dispatched` → `Resolved`. While the Relay runs, it resolves without ever being sent when it is `unreachable`, `version_refused`, excluded under EX-6, cancelled before its send (EX-37), left unsent by a halt (EX-26), resolved under EX-62 or EX-71 with no send begun, or its dispatch crashed (EX-74): straight from `Pending`, or from `Dispatched` before its send began.
- **EX-74** A Task whose dispatch crashes inside the Relay before the Task is marked `Dispatched` is never sent. It resolves `cancelled` if its Job is already cancelled or halted, and otherwise `failure` (EX-26), exit code -1, with stderr saying it was never sent and did not run.
- **EX-75** Whichever claim resolves it, a `Pending` Task whose `Dispatched` mark or resolution the store cannot write stays `Pending` while the Relay runs, and cancelling its Job resolves it.
- **EX-62** A `Dispatched` Task whose Node disconnects while the Relay is serving, before its
  result arrives, resolves `failure`, exit code -1, with stderr saying whether it ran is unknown
  (R56). It is never re-sent, and it halts a `mutate` Job.

### Handing back the Job

- **EX-35** An MCP dispatch returns its Job ID once the Tasks are stored, after an optional wait
  of up to 300 seconds (none by default), and the caller reads the rest with `get_job`.
- **EX-57** A Control API dispatch returns its Job ID once the Tasks are stored, after an optional bounded wait, and the caller reads the rest from the Jobs route.
- **EX-58** A Control API dispatch accepts an `Idempotency-Key` header under the rule of EX-9 and EX-53.

### Cancellation

- **EX-37** Cancelling a Job resolves `cancelled`, and never sends, each `Pending` Task and each
  `Dispatched` Task whose send has not begun; asks the daemon to cancel each Task whose send has
  begun, best effort; and leaves each resolved Task alone.
- **EX-38** Cancel never rewrites an outcome: a Task whose send has begun is never resolved
  `cancelled` by the Relay, and keeps the outcome it resolves with.
- **EX-39** Who may cancel is decided in the capability layer. A human Account at `operator` or
  above may cancel any Job; a machine Account at `operator` or above only a Job whose verified
  requester it is. The rule follows the Account's kind, not how it signed in (R19).
- **EX-40** A cancel writes its own audit row naming who asked and the Job, beside the Tasks'
  `cancelled` outcomes. A cancel that errors, for an unknown Job say, writes none; a refused one
  is audited as a refusal (EX-56).

### What the caller gets back

- **EX-41** A result has one row per Node, each with the Node, its outcome, exit code, stdout,
  stderr, truncation and duration, and the Job ID once for the Job.
- **EX-42** The daemon caps stdout and stderr at 1 MiB each before the wire, and a capped result
  carries a `truncated` flag; the Relay never sees what was dropped.
- **EX-43** The outcomes are `success`, `failure`, `timeout`, `denied_by_policy`, `cancelled`,
  `unreachable`, `version_refused` and `unsupported`. A `Pending` or `Dispatched` Task has none.
  A call the daemon refuses as malformed, or for a risk-class mismatch, resolves `failure`, never
  `denied_by_policy`.
- **EX-44** `version_refused` is written by the Relay under the minimum-version gate (ADR-0014),
  for a Task never sent, with stderr saying upgrades flow through the customer's configuration
  management. `unsupported` is reported by the daemon for an Operation not in its vocabulary,
  or by the Relay under EX-6.
- **EX-45** Read output is held only in its Task row, for `get_job`; what the audit record keeps
  of each class is `audit-and-read-lane.md`'s (ADR-0025).

### Seams

- **EX-46** A dispatcher that executes cannot be wired with the allow-all Authorizer, the no-op
  cap checker, the no-op audit sink or the no-op Freeze store: construction refuses each.
- **EX-47** The capability layer imports no wire-protocol or database package; a lint rule
  enforces it.
- **EX-70** A Task the daemon's Policy denies carries, on its `TaskResult` and on its outcome in
  the audit trail, the stage of the daemon's decision that denied it and where the deciding rule
  sits in the Node's Policy (section, index and line), as the daemon reported them. Display-only:
  no Relay decision reads them (invariant 12), and `relay-audit-verify` passes over a trail mixing
  records written before and after this.

## Refusals

A refusal in the capability layer stops the whole dispatch: no Job, no Task, and an audited
reason. A request an adapter refuses before the pipeline runs leaves no audit record. A refusal
differs from an outcome, where a Job ran and a Node failed; a cancel refusal leaves the Job running.

- **EX-48** A frozen Relay refuses every new dispatch of every risk class, citing ADR-0013 and
  saying it lasts until an admin releases the Freeze. Failing closed on an unreadable Freeze
  state, and what the order discloses, are `freeze.md`'s.
- **EX-49** A dispatch with an empty Selector is refused before anything resolves, on every
  surface (`selectors-and-labels.md`).
- **EX-50** A Selector matching no Node is refused as `no_nodes_matched`.
- **EX-51** A Template no matched Node reports is refused, pointing at `list_operations`.
- **EX-61** A Template call whose reporting Nodes disagree on its slots is refused as a vocabulary
  disagreement naming two Nodes that disagree; one whose argument names do not match the slots is
  refused as malformed. Both are audited.
- **EX-64** A Native call with an unknown or missing argument name is refused as malformed in the
  capability layer, at the stage of EX-61, and the refusal is audited.
- **EX-67** A Raw Exec call with an empty argv is refused as malformed in the capability layer, at
  the stage of EX-61, and the refusal is audited.
- **EX-59** A dispatch asking for a Task timeout above 300 seconds is refused in the capability layer, at the stage of EX-61, naming the ceiling.
- **EX-52** A Principal whose role does not permit the Action is refused
  (`accounts-and-access.md`); Raw Exec needs `admin`.
- **EX-53** An idempotency key reused by the same Account within its window with different
  arguments is refused, audited: a new request needs a new key.
- **EX-54** A dispatch over the cap for its risk class is refused, naming the class, the matched
  count and the cap.
- **EX-55** An approval check that fails refuses the dispatch: the gate fails closed.
- **EX-56** A cancel below `operator` is refused before any Task is touched. A machine Account's
  cancel of a Job it did not request, or of one with no verified requester, is refused and
  audited, and the Job continues.

## Designed, not built

| Claim | Statement | Milestone |
|---|---|---|
| EX-73 | Before the Relay serves after a restart, each `Pending` Task of a Job that is not halted resolves `cancelled`, with stderr saying the Relay restarted before sending it and it did not run. This halts no Job, and each outcome is audited; where a resolution or its audit record cannot be written, the Relay refuses to start. | v0.3.0 |

## Out of scope

- **Policy and Raw Exec's gate**: `policy.md`; **the vocabulary and Templates**: `operations-and-templates.md`.
- **Policy preflight, including `unknown(offline)`**: `policy-preflight.md`; **sequencing several dispatches**: the harness's job (ADR-0049).
- **Approval decisions**: `approval.md`; **engaging and releasing the Freeze**: `freeze.md`.
- **Labels and Selectors**: `selectors-and-labels.md`; **dedup markers**: `daemon-installation.md`.
- **Querying Jobs, Tasks and the audit trail, and what a query strips**: `audit-and-read-lane.md`; clearing read output from Task rows after a fixed time, #1345.
- **A per-Operation timeout, a configurable in-flight limit, failure tolerance and retries**: `roadmap: relay/failure-policy-and-retries`. A retry would be a new Task with a new ID.
- **An acknowledgement deadline and an `unacknowledged` outcome**: `roadmap: relay/fast-failure-and-fleet-admission`.
- **Quarantine and a `quarantined` outcome**: `roadmap: relay/quarantine`; **MCP task handles for long-running Jobs**: `roadmap: relay/mcp-tasks-for-long-running-jobs`.
- **Editing the caps in the Console**: `roadmap: relay/settings-in-the-console`; **executing from the Console**: `roadmap: relay/console-execution-for-skills`.
- **Getting a secret onto a Node, protecting one a caller passes by mistake, and a measured fan-out rate**: `roadmap: relay/research/spec-future-work/execution`.

## Proof

<!-- proof:begin -->
| Claim | Proven by | Seam |
|---|---|---|
| EX-1 | `TestDispatchSymbolsUnexported`, `TestDispatchViolations_Fixtures`, `TestForeignPackageCannotConstructDispatch`, `TestNoDispatchConstruction` | API, MCP, capability |
| EX-2 | `TestConsole_NoDispatchOutsideCapabilityLayer`, `TestDispatchViolations_Fixtures` | Console |
| EX-3 | `TestPipeline_StagesRunInSpecOrder`, `TestStart_MalformedCallMatchingNoNodeIsRefusedAsNoNodesMatched` | capability |
| EX-4 | `TestPipeline_NoStageWidensALaterStage`, `TestPipeline_StagesRunInSpecOrder` | capability |
| EX-5 | `TestExecution_ResolvesStateAgainstTheReadLanesWindow`, `TestSelectorResolve`, `TestSelectorResolve_StateIsNodeLocal`, `TestSelectorResolve_TagTermResolvesStoredTags` | capability |
| EX-6 | `TestInvariant5_TheBlastCapRefusesBeforeAnyTaskIsStoredOrSent`, `TestResolveAction_ExcludesNodesThatDoNotReportOrHaveNoReport`, `TestRun_TemplateExcludesNonReportingNodesAndNeverSendsThem` | capability |
| EX-7 | `TestAssertionsAreNotAnAuthorizationInput`, `TestCancelJobAuthorizesWithoutAssertions`, `TestCapabilityLayer_EveryAuthorizationCallMasksAssertions`, `TestEngageFreeze_AuthorizesWithoutAssertions`, `TestReleaseFreeze_AuthorizesWithoutAssertions`, `TestRevocations_AuthorizeWithoutAssertions` | capability |
| EX-8 | `TestInvariant13_RawExecIsMutateWhateverTheAdapterPasses`, `TestInvariant13_RawExecTakesTheMutateCap` | capability |
| EX-9 | `TestControlAPI_ALostResponseIsRetriedSafelyWithItsIdempotencyKey`, `TestStart_KeyIsScopedToTheAccount`, `TestStart_KeyPastTheWindowDispatchesAfresh`, `TestStart_SameKeyReattachesAndDispatchesNothing` | Relay, capability |
| EX-10 | `TestRun_GateIsConsultedAfterAuthorizationAndTheCap` | capability |
| EX-11 | `TestRunAuditsPartialResultsOnDispatchError`, `TestRunJoinsDispatchAndAuditErrors`, `TestRunThreadsPrincipalToAudit`, `TestServiceRunDispatchPanicReachesAuditAndResults`, `TestShutdown_AJobThatFinishesInsideTheBoundHasItsOutcomeWrittenBeforeTheRelayExits`, `TestStart_DoneClosesAfterTheDispatchAuditRecord` | Relay, capability |
| EX-12 | `TestCachedPolicyAndVocabularyReachOnlyTheDisplayReadLane`, `TestRun_TheExecutionPathNeverEvaluatesPolicy` | capability |
| EX-13 | `TestInvariant5_TheBlastCapRefusesBeforeAnyTaskIsStoredOrSent` | capability |
| EX-14 | `TestInvariant13_TheCapIsChosenByClassAndAnUnspecifiedClassTakesTheMutateCap` | capability |
| EX-15 | `TestInvariant13_ATemplateClassACallerSetsIsRefused`, `TestInvariant13_ATemplateTakesTheMostRestrictiveClassItsNodesReport`, `TestInvariant13_OneMutateReportPutsATemplateUnderTheMutateCap` | capability |
| EX-16 | `TestDeps_HasNoConfigField`, `TestNewBlastCapClampsNonPositiveToDefaults`, `TestNoRouteWritesConfiguration`, `TestNoToolWritesConfiguration` | API, MCP, capability |
| EX-17 | `invariant_1_a_native_operation_reaches_the_executor_as_its_fixed_argv` | daemon |
| EX-18 | `invariant_1_a_template_slot_value_is_never_part_of_the_text_its_shell_parses`, `parsed_text_is_invariant_across_values` | daemon |
| EX-19 | `a_command_substitution_closing_beside_a_pending_here_document_is_refused_at_load`, `a_comment_after_a_closing_paren_beside_a_placeholder_is_refused`, `a_comment_after_a_subshell_hides_a_here_document_and_is_refused_at_load`, `a_comment_after_a_subshell_hides_a_quote_and_is_refused_at_load`, `a_double_paren_command_beside_a_placeholder_is_refused`, `a_here_document_beside_a_placeholder_is_refused`, `a_here_document_delimiter_the_shells_read_differently_is_refused_at_load`, `a_here_document_pending_across_a_command_substitution_newline_is_refused_at_load`, `a_here_string_beside_a_placeholder_is_refused`, `a_legacy_arithmetic_bracket_beside_a_slot_is_refused_at_load`, `a_misplaced_placeholder_fails_the_whole_set`, `a_placeholder_in_quotes_is_refused`, `a_placeholder_is_accepted_only_at_the_top_level`, `a_placeholder_must_be_a_whole_word`, `a_top_level_double_paren_is_refused_at_load`, `an_arithmetic_expansion_beside_a_placeholder_is_refused`, `an_arithmetic_expansion_beside_a_slot_is_refused_at_load`, `an_escaped_placeholder_is_a_lint_error_like_every_misplaced_placeholder`, `an_expansion_inside_a_here_document_body_is_refused_at_load`, `code_positions_are_refused_at_load`, `compile_refuses_an_escaped_placeholder_in_a_here_document`, `compile_refuses_an_escaped_placeholder_in_a_here_document_delimiter`, `compile_refuses_an_escaped_placeholder_in_a_parameter_expansion`, `compile_refuses_an_escaped_placeholder_in_ansi_c_quotes`, `compile_refuses_an_escaped_placeholder_in_arithmetic`, `compile_refuses_an_escaped_placeholder_in_double_quotes`, `compile_refuses_an_escaped_placeholder_in_the_top_level_list`, `nested_placements_are_refused_at_load`, `own_positional_parameters_cannot_hide_behind_a_here_document_delimiter`, `templates_a_comment_after_a_paren_or_an_arithmetic_expansion_beside_a_slot_is_invalid`, `templates_a_here_document_or_double_paren_beside_a_slot_is_invalid`, `templates_a_slot_in_a_code_position_is_invalid`, `templates_an_escaped_placeholder_is_invalid`, `templates_an_undecidable_code_position_fails_only_under_strict`, `undecidable_programs_warn` | daemon |
| EX-20 | `invariant_1_raw_exec_reaches_the_executor_as_its_argv_with_no_shell` | daemon |
| EX-21 | `TestMCP_ListOperationsSaysArgumentsAreAuditedVerbatim`, `TestRecordDispatchDecisionLineExcludesOperationArgs`, `TestRecordDispatch_ArgumentsAndRawExecArgvAreStoredVerbatim`, `no_slot_type_is_for_a_secret` | MCP, auditsink, daemon |
| EX-22 | `TestEngineOneTaskPerNodePersistedBeforeDispatch`, `TestFromFile_DispatchConcurrencyIsSixteen`, `TestJobEngine_FanOutNeverExceedsTheBound` | Relay, capability |
| EX-23 | `ac1_mutate_serial_max_concurrent_one`, `ac1_two_mutate_tasks_never_overlap`, `ac2_read_bounded_max_four`, `classify_raw_exec_is_mutate`, `classify_reads_the_template_vocabulary`, `read_concurrency_bound_is_four` | daemon |
| EX-24 | `TestJob_CarriesNoJobLevelTimeout`, `TestMCP_RunOperation_LapsedWaitReturnsTheRunningJob`, `TestMCP_TimeoutSeconds_ThreadsToTask`, `effective_timeout_exceeds_max_is_clamped`, `effective_timeout_zero_gives_default`, `queued_task_deadline_fires_while_genuinely_queued`, `queued_wait_deducts_from_exec_budget_single_clock`, `the_default_timeout_is_thirty_seconds_and_the_ceiling_three_hundred` | MCP, daemon, jobs |
| EX-25 | `TestJobEngine_MutateJobHaltsOnFailureOrTimeout`, `queued_task_deadline_fires_while_genuinely_queued`, `timeout_kills_group_no_orphans` | capability, daemon |
| EX-26 | `TestDispatchWiring_AHaltClosingAfterASiblingPassedAdmitWithholdsItsSend`, `TestJobEngine_AWorkerPanicAfterAnotherTaskHaltedTheJobIsHaltCancelled`, `TestJobEngine_HaltLetsInFlightTasksFinishWithinTheBound`, `TestJobEngine_MutateJobHaltsOnFailureOrTimeout`, `TestMCP_HaltedMutateJob_ReportsTheHaltOnRunAndGetJob` | MCP, Relay, capability |
| EX-27 | `TestJobEngine_NonHaltingOutcomesDoNotHalt`, `TestJobEngine_ReadJobNeverHalts` | capability |
| EX-28 | `TestDispatchWiring_ARestartSendsNoTaskOfAHaltedJobAndCancelsEverySibling`, `TestHalt_RestartReasonNamesTheHaltAndClaimsNoLess`, `TestHalt_RestartResultIsAFailureWithNoExitStatus`, `TestNewServer_ControlEnabled_SettlesAHaltedJobBeforeServing`, `TestReconciler_SettleHaltedJobs_SendsNothingAndResolvesEveryUnsentTask`, `TestSink_RecordHaltedSettlementWritesAnOutcomeRowWithNoPrincipal` | Relay, auditsink, dispatch, jobs |
| EX-29 | `TestAppendWithTasks_AnUnwritableIntentLeavesNoTask`, `TestAppendWithTasks_AnUnwritableTaskLeavesNoIntent`, `TestInvariant4_AFailedIntentWriteSendsNothing`, `TestInvariant4_EveryTaskIsStoredPendingWithItsIntentBeforeAnyIsSent` | capability, store |
| EX-30 | `TestInvariant4_ASendErrorLeavesTheTaskInFlightNeverResolved`, `TestInvariant4_ATaskIsMarkedDispatchedBeforeItIsSent` | capability |
| EX-32 | `TestDispatchWiring_ARestartSendsNoPendingUnreachableOrVersionRefusedTask`, `TestInFlightResolve`, `TestMarkUnreachable_FromPending`, `TestMarkVersionRefused_FromPending`, `TestTaskTransition_Table` | Relay, jobs, store |
| EX-33 | `TestDispatchWiring_ARestartSendsNoPendingUnreachableOrVersionRefusedTask`, `TestEngineOfflineNodeUnreachable` | Relay, capability |
| EX-35 | `TestMCP_ExecutionToolsInputSchemaConstraints`, `TestMCP_RunOperation_LapsedWaitReturnsTheRunningJob`, `TestMCP_RunOperation_SilentNodeReturnsTheJobOncePersisted`, `TestMCP_RunOperation_WaitSecondsReturnsFullResults`, `TestStart_ReturnsOnceTasksArePersistedBeforeAnyResolves` | MCP, capability |
| EX-37 | `TestCancelJobStopsPendingSendsCancelToDispatchedLeavesResolved`, `TestDispatchWiring_ACancelDuringFanOutWithholdsUnsentTasksThroughTheRealRouter`, `TestJobEngine_CancelAfterAdmitWithholdsThroughTheGuard`, `TestJobEngine_CancelGateClosesTheSnapshotToMarkCancelledWindow`, `TestMCP_CancelJob_InFlightAndPendingSibling`, `TestRouter_CancelOfflineNodeIsBestEffort`, `TestRouter_CancelSendsTaskCancel` | MCP, Relay, capability, dispatch |
| EX-38 | `TestCancelJobStopsPendingSendsCancelToDispatchedLeavesResolved`, `TestJobEngine_ATaskWhoseSendBeganKeepsTheOutcomeItResolvesWith`, `TestJobEngine_CancelToleratesAWorkerThatResolvedThePendingTaskFirst` | capability |
| EX-39 | `TestAuthorizeControl_Floors`, `TestAuthorizeControl_MachineOperatorMayCancelAJob`, `TestCancelJobAllowsHumanOperatorCancellingAMachinesJob`, `TestCancelJobAllowsMachineCancellingItsOwnResolvedRequesterJob`, `TestCancelJobRefusesMachineCancellingAJobWithNoRecordedRequester`, `TestCancelJobRefusesMachineCancellingAnotherAccountsJob`, `TestCancelJob_TheMachineScopeFollowsTheAccountKindNotItsAuthMethod` | authz, capability |
| EX-40 | `TestCancelJobRefusesMachineCancellingAnotherAccountsJob`, `TestCancelJobStopsPendingSendsCancelToDispatchedLeavesResolved`, `TestCancelJobUnknownJobReturnsErrJobNotFound`, `TestMCP_CancelJob_InFlightAndPendingSibling`, `TestRecordCancelAttributesPrincipal` | MCP, auditsink, capability |
| EX-41 | `TestMCP_RunOperation_EachRowCarriesItsNodeOutcomeExitCodeStreamsTruncationAndDuration` | MCP |
| EX-42 | `large_output_is_truncated`, `max_output_bytes_is_one_mib`, `output_one_byte_past_cap_is_truncated`, `stderr_past_cap_is_truncated` | daemon |
| EX-43 | `TestMCP_RunOperation_SilentNodeReturnsTheJobOncePersisted`, `TestOutcomeName_CoversAllEight`, `TestResolvedOutcomes`, `a_task_with_no_action_resolves_failure_never_denied_by_policy`, `task_dispatched_as_read_for_a_mutate_template_is_refused_and_never_runs` | MCP, daemon, jobs |
| EX-44 | `TestEngineMixedFleetVersionGate`, `TestMCP_RunOperation_OutdatedNodeVersionRefused`, `TestRun_TemplateExcludesNonReportingNodesAndNeverSendsThem`, `TestVersionRefusedMessage_SaysUpgradesFlowThroughConfigManagement`, `an_unknown_name_dispatched_as_read_is_unsupported_not_a_mismatch` | MCP, capability, daemon, jobs |
| EX-45 | `TestMCP_GetJob_ReadOutputLivesInTheTaskRowNotTheAuditTrail`, `TestRecordDispatchReadClassRetainsNoOutput` | MCP, auditsink |
| EX-46 | `TestNewExecution_RefusesEachFailOpenSeam` | capability |
| EX-47 | `TestCapabilityLayerImportsNoWireProtocolOrDatabasePackage` | capability |
| EX-48 | `TestMCP_Frozen_RefusesBothExecutionTools`, `TestRunRefusedWhenFrozen` | MCP, capability |
| EX-49 | `TestControlAPI_EmptySelectorIsRefusedOnDispatchAndPlan`, `TestExecution_EmptySelectorIsRefusedBeforeAnythingResolves`, `TestMCP_EmptySelectorIsRefusedOnEveryExecutionTool` | MCP, Relay, capability |
| EX-50 | `TestRunZeroMatchCreatesNoJob`, `TestRunZeroMatchRefusedBeforeAnyJob` | capability |
| EX-51 | `TestResolveAction_NoReportingNodeIsAnUnknownOperation`, `TestRun_UnknownTemplateIsRefusedAfterAuthorizationWithNoJob` | capability |
| EX-52 | `TestCallShape_EmptyArgvFromAnOperatorIsUnauthorized`, `TestRoleGate_Ladder`, `TestRoleGate_OperatorIsRefusedRawExec` | authz, capability |
| EX-53 | `TestControlAPI_IdempotencyConflictRendersIdenticallyOnBothSurfaces`, `TestStart_SameKeyDifferentArgumentsIsRefusedAndAudited` | Relay, capability |
| EX-54 | `TestCapExceededErrorContent`, `TestCapExceededErrorContentReadCap`, `TestInvariant5_TheBlastCapRefusesBeforeAnyTaskIsStoredOrSent`, `TestRunCapCheckDeniedShortCircuits` | capability |
| EX-55 | `TestRun_StoreErrorReadingForAPlanIsRefused` | capability |
| EX-56 | `TestAuthorizeControl_Floors`, `TestCancelJobFailsClosedWhenTheRequesterCannotBeResolved`, `TestCancelJobRefusesBelowOperatorBeforeTouchingAnyTask`, `TestCancelJobRefusesMachineCancellingAJobWithNoRecordedRequester`, `TestCancelJobRefusesMachineCancellingAnotherAccountsJob`, `TestCancelJobRefusesMachineWithEmptyAccountIDAgainstEmptyRequester` | authz, capability |
| EX-57 | `TestControlAPI_ADispatchReturnsItsRunningJobBeforeTheNodeAnswers`, `TestControlAPI_ALapsedWaitReturnsTheRunningJobAndNeverCancelsIt`, `TestControlAPI_JobRoutes`, `TestControlAPI_TheFirstReDriveAfterAnApprovalWaitsAndASecondReAttachesAtOnce`, `TestControlAPI_WaitSecondsAbove300IsABadRequest`, `TestControlAPI_WaitSecondsReturnsFullResults`, `TestDispatch_ACallerGoneAfterStartIsAnsweredWithNothing`, `TestDispatch_AParkIsStill202AndNeverARunningJob`, `TestDispatch_AReadBackFailureAfterStartIs500NamingTheJob`, `TestDispatch_ARunningJobIs200WithJobStatusRunning`, `TestDispatch_ReattachedIsRendered`, `TestDispatch_WaitSecondsOutsideItsRangeIsABadRequest`, `TestGetJob_ReportsJobStatus`, `TestOpenAPISpec_DispatchDocumentsTheJobHandBack` | API, Relay |
| EX-58 | `TestControlAPI_ALostResponseIsRetriedSafelyWithItsIdempotencyKey`, `TestControlAPI_AMalformedIdempotencyKeyIsABadRequest`, `TestControlAPI_APreflightWithAKeyClaimsNothing`, `TestControlAPI_AnotherAccountsSameKeyIsANewJob`, `TestControlAPI_IdempotencyConflictRendersIdenticallyOnBothSurfaces`, `TestDispatch_IdempotencyKeyHeaderReachesStart`, `TestDispatch_MoreThanOneIdempotencyKeyIsABadRequest`, `TestDispatch_ReattachedIsRendered`, `TestExecutionRefusals_IdempotencyOutcomesRenderTheirStatus`, `TestOpenAPISpec_DispatchDocumentsTheJobHandBack`, `TestPlanMode_IgnoresTheIdempotencyKey` | API, Relay |
| EX-59 | `TestCallShape_TaskTimeoutAtTheCeilingPasses`, `TestCallShape_TaskTimeoutFromUnauthorizedCallerIsUnauthorized`, `TestCallShape_TaskTimeoutOutsideTheCeilingIsRefusedAuditedWithNoJob`, `TestCheckCallShape_TheTimeoutIsTheLastCheck`, `TestControlAPI_TimeoutAboveTheCeilingRendersIdenticallyOnBothSurfaces`, `TestDispatch_TimeoutSecondsReachesTheCapabilityLayer`, `TestExecutionRefusals_ATimeoutOutsideTheCeilingIsInvalidTimeoutSeconds`, `TestMCP_ExecutionToolsInputSchemaConstraints`, `TestMCP_TimeoutOutsideTheCeilingIsRefusedByTheLayer`, `TestRenderRunError_CallRefusalsPassThroughVerbatim`, `TestStart_MalformedCallMatchingNoNodeIsRefusedAsNoNodesMatched`, `TestTimeoutError_NamesTheCeilingAndSaysNothingWasDispatched` | API, MCP, Relay, capability |
| EX-60 | `TestMCP_ListOperationsSaysArgumentsAreAuditedVerbatim` | MCP |
| EX-61 | `TestResolveAction_ArgumentNamesAreCheckedAgainstTheSlots`, `TestResolveAction_NodesThatDisagreeAboutSlotsRefuseTheCall`, `TestRun_ATemplateSlotDisagreementOrArgumentMismatchIsRefusedAndAudited` | capability |
| EX-62 | `TestDispatchWiring_InFlightTaskResolvesWhenNodeStreamEndsAndIsNeverResent`, `TestEngine_TaskInFlightToANodeThatGoesOffline_ResolvesFailureNeverResent`, `TestJobEngine_HaltOnANodeGoingOfflineAfterSendIsResolved`, `TestNodeOfflineMessage_SaysWhetherTheTaskRanIsUnknown`, `TestReconciler_TaskResolvedOnOfflineIsNeverResentOnReconnect` | Relay, capability, dispatch, jobs |
| EX-64 | `TestCallShape_MalformedNativeCallFromUnauthorizedCallerIsUnauthorized`, `TestCallShape_MalformedNativeCallIsRefusedAuditedWithNoJob`, `TestControlAPI_CallShapeRefusalRendersIdenticallyOnBothSurfaces`, `TestPlan_UndeclaredNativeArgumentIsRefusedBeforeAnyNodeIsQueried`, `TestRunOperation_ArgumentNamesReachTheCapabilityLayer`, `TestRunOperation_TemplateRefusalsAreBadRequests`, `TestStart_MalformedCallMatchingNoNodeIsRefusedAsNoNodesMatched` | API, Relay, capability |
| EX-66 | `TestGetJob_ReportsTheOutcomeAuditFailure`, `TestMCP_GetJobShowsAFailedOutcomeWrite`, `TestOpenAPISpec_JobsDocumentTheOutcomeAuditFailure`, `TestRenderJob_CarriesTheOutcomeAuditFailureWithTheFixedReason`, `TestRun_AFailedDispatchRecordIsRecordedOnTheJob`, `TestRun_AFailedHaltRecordIsRecordedOnTheJob`, `TestStart_AFailedDispatchRecordIsRecordedOnTheJobBeforeDoneCloses`, `TestStart_AFailedHaltRecordIsRecordedOnTheJobBeforeDoneCloses` | API, MCP, capability, control plane |
| EX-67 | `TestCallShape_EmptyArgvFromAnOperatorIsUnauthorized`, `TestCallShape_EmptyRawExecArgvIsRefusedAuditedWithNoJob`, `TestControlAPI_CallShapeRefusalRendersIdenticallyOnBothSurfaces`, `TestMCP_ExecutionToolsInputSchemaConstraints`, `TestMCP_RawExec_EmptyArgvIsRefusedByTheLayer`, `TestRawExec_EmptyArgvReachesTheCapabilityLayer`, `TestStart_MalformedCallMatchingNoNodeIsRefusedAsNoNodesMatched` | API, MCP, Relay, capability |
| EX-69 | `TestDispatch_MoreThanOneIdempotencyKeyIsABadRequest`, `TestMCP_ExecutionToolsInputSchemaConstraints`, `TestPlanMode_WaitSecondsOutsideItsRangeIsABadRequest` | API, MCP |
| EX-70 | `TestAudit_PolicyRuleRoundTrips`, `TestDispatchWiring_APolicyDenyReachesTheAuditTrailAndTheChainVerifies`, `TestDispatch_ADeniedTaskCarriesTheDaemonsRuleReferenceToItsOutcomeRecord`, `TestDispatch_NoDecisionReadsThePolicyRule`, `TestMapping_AuditRowCarriesThePolicyRule`, `TestPolicyRuleRef_IsReadOnlyWhereItIsRecorded`, `TestRecordDispatch_ADeniedTaskRecordsTheRuleReferenceOnEveryRiskClass`, `TestRecordDispatch_NoRuleReferenceOnAnOutcomeThatIsNotAPolicyDeny`, `TestResult_APolicyDenyCarriesTheDaemonsRuleReference`, `TestResult_ARuleReferenceOnAnyOtherOutcomeIsDropped`, `TestResult_UnrecognisedPassAndSectionAreDropped`, `TestVerifyAuditChain_AStoreWithoutThePolicyRuleColumnsVerifies`, `TestVerifyAuditChain_ATrailMixingRowsWrittenBeforeAndAfterThePolicyRuleVerifies`, `TestVerifyAuditChain_AnEditedRuleReferenceIsNamed`, `allowed_unsupported_and_refused_results_carry_no_policy_rule`, `an_unresolvable_path_denial_carries_no_policy_rule`, `denied_task_result_carries_the_deciding_rule_reference`, `policy_query_verdict_matches_execution`, `resolved_path_recheck_deny_carries_the_rule_reference`, `resolved_target_recheck_denies_symlinked_deny_target` | Relay, auditquery, auditsink, capability, daemon, dispatch, jobs, store |
| EX-71 | `TestDispatchClass_TakesTheMostRestrictiveClass`, `TestDispatchWiring_ARestartResendsInsideTheLimitAndResolvesAMutateTaskPastItWithAHalt`, `TestFleetE2E_Invariant4_ARelayAndDaemonRestartNeverRunsATaskTwice`, `TestFleetE2E_Invariant4_ARelayRestartNeverRunsATaskTwice`, `TestInvariant4_ARestartResendsAnInFlightTaskUnderItsOwnIDForItsResult`, `TestReconciler_ADispatchTimeInTheFutureIsPastTheResendLimit`, `TestReconciler_AFailedResolveOfAPastLimitTaskLeavesItDispatchedAndIsReported`, `TestReconciler_APastLimitTaskOfAMutateJobHaltsIt`, `TestReconciler_APastLimitTaskOfAReadJobDoesNotHaltIt`, `TestReconciler_APastLimitTaskOfATemplateJobHaltsOnItsMostRestrictiveClass`, `TestReconciler_APastLimitTaskWhoseNodeHasNotConnectedStaysDispatched`, `TestReconciler_AReconnectAndAReplacedStreamNeverSendAPastLimitTask`, `TestReconciler_AResendPastTheLimitIsWithheldWhileTheOriginalSendStillHoldsTheSlot`, `TestReconciler_ARestartResendsATaskDispatchedInsideTheResendLimit`, `TestReconciler_ATaskPastTheResendLimitIsResolvedAndNothingReachesTheNode`, `TestReconciler_ATaskThatCrossesTheLimitWhileQueuedIsNotSent`, `TestReconciler_ATaskWithNoDispatchTimeIsPastTheResendLimit`, `TestReconciler_AnAlreadyHaltedJobIsNotHaltedOrAuditedTwice`, `TestSink_RecordResendLimitHaltWritesAJobHaltRow`, `TestSink_RecordResendLimitSettlementWritesAnOutcomeRowWithNoPrincipal`, `TestWithinResendLimit` | Relay, auditsink, dispatch, jobs |
| EX-72 | `TestDispatchWiring_AHaltClosingAfterASiblingPassedAdmitWithholdsItsSend`, `TestJobEngine_CancelAfterAdmitWithholdsThroughTheGuard`, `TestTaskTransition_Table` | Relay, capability, jobs |
| EX-74 | `TestJobEngine_AWorkerPanicAfterAnotherTaskHaltedTheJobIsHaltCancelled`, `TestJobEngine_AWorkerPanicBeforeMarkDispatchedHaltsWithARecordedUnsentFailure`, `TestJobEngine_DispatchPanicBeforeMarkDispatchedResolvesTheTaskUnsent`, `TestMarkFailedUnsent_FromPending`, `TestMarkFailedUnsent_RefusesADispatchedTask` | capability, store |
| EX-75 | `TestJobEngine_APanicRecordingAnUnsentTaskLeavesItPendingAndTheRelayUp` | capability |

Unproven: none.
<!-- proof:end -->

## Retired

- **EX-34** — `2026-12-21` — its list of Tasks never sent omitted one whose dispatch crashed; replaced by EX-72 and EX-74.
- **EX-31** — `2026-11-24` — restart re-sends every `Dispatched` Task with no age limit; replaced by EX-71.
- **EX-68** — `2026-11-17` — a failed outcome write after the Job ID returned is only logged; replaced by EX-66.
- **EX-36** — `2026-11-17` — a Control API dispatch returns when every Task is resolved; replaced by EX-57.
- **EX-63** — `2026-11-16` — a Native bad argument name refused by an adapter; replaced by EX-64.
- **EX-65** — `2026-11-16` — a Raw Exec empty argv refused by an adapter; replaced by EX-67.
