Feature: Durable bounded Triad review
  Scenario: Critical run orders reviews and recovers
    Given a critical Triad run with two allowed revisions
    When the first round objects and a recovered second round clears
    Then the durable workflow is complete with the first objection retained

  Scenario: Stale substituted and mismatched results are rejected
    Given a normal Triad run awaiting its primary
    When stale substituted and mismatched results are submitted
    Then every rejected result leaves durable state unchanged
