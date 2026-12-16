Feature: Conservative local exposure triage
  A review queue must not turn ambiguous supplied evidence into certainty.

  Scenario: An unsupported affected range remains unresolved
    Given a local synthetic exposure bundle with an unsupported affected range
    When I evaluate the bundle without remote access
    Then the matching review item requires investigation

  Scenario: A string cannot assert an exposure boolean
    Given a local synthetic exposure bundle with a string internet exposure value
    When I validate the bundle without remote access
    Then intake rejects the ambiguous boolean
