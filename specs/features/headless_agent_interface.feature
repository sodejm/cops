Feature: Headless agent interface reconciliation
  The supported headless surface stays bounded, offline, truthful, and portable.

  Scenario Outline: Each draft scenario has executable replacement evidence
    Given reconciliation scenario <scenario> from draft 370
    When its replacement tests are resolved
    Then the matrix identifies the merged implementation and its acceptance tests

    Examples:
      | scenario |
      | 1 |
      | 2 |
      | 3 |
      | 4 |
      | 5 |
      | 6 |
      | 7 |
      | 8 |
      | 9 |
      | 10 |
      | 11 |
      | 12 |

  Scenario: Retired worker commands do not reappear as public operations
    Given the current source checkout
    When a caller checks the retired worker command, catalog and controlled submission
    Then worker execution is unavailable without mutating caller files
