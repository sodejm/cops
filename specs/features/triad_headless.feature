Feature: Offline headless Triad interface
  A host discovers and drives durable Triad reviews through CLI and local stdio MCP.
  The interface never grants execution authority.

  Scenario: Critical review crosses transports and retains a cleared objection
    Given a clean private Triad store and a critical review
    When separate CLI and MCP processes complete an objected round and a cleared revision
    Then status replays a completed review with the first objection retained
