Feature: Clarify a security request using its evidence category
  Scenario: A vague request includes a source diff
    When I ask for help with a pull request diff and no stated goal
    Then the router asks for the desired outcome and identifies the application security specialist and its tool

  Scenario: A declared input conflicts with a clear goal
    When I request a high-confidence Sentinel query review with a source diff as input
    Then the router asks which outcome to prioritize without selecting a specialist

  Scenario: An offline planning request fits two registered reviewers
    When I ask for help planning a threat hunt
    Then the router asks about the outcome and evidence and offers both planning reviewers

  Scenario: A critical specialist can propose independent offline review
    When I select the incident response specialist without a routing receipt
    Then the router proposes incident timeline, impact, and evidence review roles for the supplied records

  Scenario: A concrete comparison conflicts with the supplied evidence
    When I ask if our rules missed any test cases but supply a source diff
    Then the router asks which outcome to prioritize without selecting a comparison specialist
