Feature: Persist local orchestration handoffs without granting execution

  Scenario: Run survives process restart
    Given a private store bound to a checkout snapshot
    When two handoffs with the same evidence are written and the store reopens in a new process
    Then the run retains its plan, ordered handoffs, versions, and exact deduplicated evidence

  Scenario: Concurrent writers leave one complete transition
    Given a private store with a new run
    When two independent writers append against version zero
    Then exactly one transition commits and the loser leaves no rows

  Scenario: Interrupted write leaves no partial history
    Given a private store with one committed handoff
    When another process exits in the middle of a transaction
    Then the committed state survives and a complete retry can commit

  Scenario: Checkout drift is rejected
    Given a private store bound to a checkout snapshot
    When the snapshot or physical checkout directory changes
    Then the saved run cannot be resumed through the changed binding

  Scenario: Physical checkout scopes share and isolate reservation capacity
    Given four surface stores with sixty-three reservations in one physical checkout
    When two surfaces race for its final slot and another checkout admits a request
    Then the first checkout has exactly sixty-four active requests and the other checkout is independent

  Scenario: First use requires an exact reviewed capacity migration
    Given capacity-bound stores with no shared migration receipt
    When admission is attempted before and after applying the exact empty-inventory digest
    Then first use fails closed without a pool and the reviewed migration enables admission

  Scenario: A headless pending intent is explicitly reconciled
    Given a ready shared pool and a writer that crashes after reserving shared capacity
    When the operator previews and applies the exact pending reconciliation digest
    Then the headless intent is durably reclaimed and its request key remains expired

  Scenario: Exact reviewed retirement expires an idempotency key
    Given a private store with one terminal reserved run
    When the operator previews and applies the exact retention digest
    Then the reservation is released and its request key remains expired

  Scenario: Active retirement requires safe explicit abandonment
    Given a private store with one active reserved run
    When the operator previews retirement without naming that run
    Then the active reservation remains blocked and unchanged

  Scenario: Retirement reserves shared tombstone headroom before local mutation
    Given a ready shared pool with a terminal reservation and one thousand twenty-four tombstones
    When the operator applies an exact retirement that has no tombstone headroom
    Then retirement fails before releasing capacity or deleting the local run
