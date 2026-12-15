Feature: Prepare a project before harness discovery
  Scenario: Shared clients reuse the same pack
    Given an empty harness project
    When Copilot and Devin prepare the project
    Then the second installation reuses all 38 shared skills

  Scenario: Read-only verification detects missing files
    Given an empty harness project
    When the operator checks all layouts
    Then missing layouts are reported without creating files
