Feature: Versioned SOC case reports
  Reports preserve evidence traceability while templates only change presentation.

  Scenario: Default investigation brief is deterministic
    Given a redacted report input with complete and unavailable source coverage
    When I build and render the default investigation brief twice
    Then both Markdown exports are byte identical
    And the report links every factual claim to opaque evidence references

  Scenario: Templates preserve findings
    Given a validated versioned SOC report
    When I render every supported report template
    Then every presentation has the same report ID revision and claims
    And each presentation identifies its template ID and version

  Scenario: New evidence creates a follow-up revision
    Given a validated versioned SOC report
    When I rebuild it with a new case revision and evidence snapshot
    Then the report ID is unchanged and the revision increases
    And the follow-up presentation names its baseline and deterministic changes

  Scenario: Sensitive input cannot leak into an export
    Given report input containing a sensitive field and credential-like text
    When I build deterministic Markdown and JSON exports
    Then neither export contains the sensitive values
    And the report records which input paths were redacted
