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

  Scenario: Ask returns the first SOC brief from a supplied export
    Given the redacted Entra fixture with conflicting sign-in observations
    When I ask about the sign-in with the export and a new output directory
    Then the first response includes the unresolved investigation brief
    And the case revision, report, and lifecycle handoffs are saved locally

  Scenario: A direct assessment of the complete export can rely on the supplied sign-in context
    Given the redacted Entra fixture with conflicting sign-in observations
    When I describe the complete export and ask about unusual activity without repeating the record type
    Then the first response includes the unresolved investigation brief
    And the case revision, report, and lifecycle handoffs are saved locally

  Scenario: Clarify a device restriction before using the supplied export
    Given the redacted Entra fixture with conflicting sign-in observations
    When I ask whether to assess sign-ins on one device or across the file
    Then I receive one device scope question without reading or saving records
    When I explicitly request an assessment of every sign-in in the file
    Then the first response includes the unresolved investigation brief
    And the case revision, report, and lifecycle handoffs are saved locally

  Scenario: Clarify unsettled account scope before using the supplied export
    Given the redacted Entra fixture with conflicting sign-in observations
    When I ask about suspicious sign-ins and say the account scope is still undecided
    Then I receive one account scope question without reading or saving records
    When I explicitly include every account in the original export
    Then the first response includes the unresolved investigation brief
    And the case revision, report, and lifecycle handoffs are saved locally
