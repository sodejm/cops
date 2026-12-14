Feature: Durable supplied-data runs and bounded delegation evidence
  The tools CLI and local stdio MCP share one private RunStore event model.
  Lifecycle records never grant execution authority or authenticate a peer.

  Scenario: Every direct supplied-data operation runs durably across transports
    Given one closed request for each of the 19 direct operation IDs
    When the CLI queues each request and a separate MCP process resumes it
    Then status preserves one verified terminal result for every request

  Scenario: Installation-owned state survives CLI and MCP restart
    Given an owner-only runtime configuration with an absolute state directory
    When separate CLI and MCP processes create, inspect, resume, cancel, and recover runs
    Then they share the same private state without accepting a caller-selected path

  Scenario: Unsafe configuration and stored state fail closed
    Given legacy dispatch settings, unsafe permissions, a symlink, incompatible state, or tampered payload bytes
    When a lifecycle operation opens the installation configuration and store
    Then it rejects the request without rewriting suspect material or granting authority

  Scenario: Competing claim, cancellation, and recovery retain one terminal winner
    Given one queued run in the shared RunStore
    When separate processes race resume, cancel, and recover
    Then durable events fence late results and competing claims fail closed

  Scenario: Cancellation survives an active evaluator crash without rerun
    Given an active local evaluation at attempt 1
    When cancellation is recorded and the paused evaluator process crashes
    Then recovery returns the same terminal cancelled record without an operation result or another event

  Scenario: Interrupted boundary claim preserves terminal capacity
    Given a queued run at version 1021 near the event-history ceiling
    When a claim at 1022 is interrupted and recovery queues version 1023
    Then another resume is rejected and cancellation closes the run at version 1024

  Scenario: Installed runtime drift rejects execution
    Given a queued run bound to the installed COPS Python and runtime asset snapshot
    When installed Python or a declared runtime asset changes before resume
    Then resume rejects the drift before executing the preserved handler

  Scenario: Run and delegation records share bounded capacity
    Given 64 combined offline and delegation records
    When a caller attempts to admit another record
    Then the shared store rejects it without evicting or replacing prior evidence

  Scenario: Generic delegation acceptance is strictly one-use
    Given a prepared task-only delegation with optional recipient and operation labels
    When matching, identical, changed, substituted, or competing responses are submitted
    Then exactly one matching response is accepted and every later submission is rejected as delegation_replayed without changing the receipt

  Scenario: Installed transport restart remains offline
    Given a freshly installed wheel outside the source repository
    When CLI and local stdio MCP exchange durable run and delegation records
    Then restart behavior works without a network listener, reading repository source paths, or peer execution
