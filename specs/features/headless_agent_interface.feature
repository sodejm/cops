Feature: Headless agent interface reconciliation
  The supported headless surface stays bounded, offline, truthful, and portable.

  Scenario Outline: Each draft scenario has executable replacement evidence
    Given reconciliation scenario <scenario> from draft 370
    When its PR3 acceptance selector is resolved
    Then the selector names an executable public acceptance test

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
    When a caller probes the retired worker command and public tool catalog
    Then worker execution is unavailable without mutating caller files
