Feature: Offline Detection Quality review through CLI and local stdio MCP
  The packaged Sentinel and Splunk fixtures produce verified receipts
  without granting execution authority.

  Scenario: Discovery leaves private state empty
    Given an empty private checkout
    When the client requests discovery from each transport
    Then the private state remains empty

  Scenario: Each transport resumes a review admitted by the other
    Given an empty private checkout
    When the review resumes through both CLI-to-MCP and MCP-to-CLI handoffs
    Then the handoffs produce two verified runs with the bundled fixture totals

  Scenario: Restarted transports preserve bound specialist returns
    Given an empty private checkout
    When the Sentinel stage completes through CLI and Splunk resumes through MCP
    Then both receipts bind distinct assignments and the fixed report oracle
