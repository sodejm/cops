Feature: Portable COPS orchestration adapters
  The operator is a generated project agent, not a new runtime or transport.

  Scenario: Accepted synthetic operator review continues and resumes truthfully
    Given generated COPS operator instructions
    When an accepted synthetic Sentinel and Splunk request returns run ID "run-385"
    Then the operator reports 15 of 18 synthetic cases and the three gaps
    And it continues and resumes using "run-385" without inventing an ID

  Scenario: Unavailable tools and ambiguous resume remain bounded
    Given generated COPS operator instructions
    When no MCP transport is connected and the resume result is ambiguous or stateless
    Then the operator reports unavailable tools and asks for clarification
    And it does not fabricate an ID or execution authority
