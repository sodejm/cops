Feature: Offline review answers respect evidence limits

  Scenario: Review three separate synthetic inputs
    Given the bundled detection cases, conflicting sign-in export and saved Foundry report
    When I ask for each review separately
    Then the detection answer accounts for every case without counting gaps as nonmatches
    And the sign-in answer preserves conflicts and leaves integrity unverified
    And the Foundry answer reconciles the recorded denial without returning findings
