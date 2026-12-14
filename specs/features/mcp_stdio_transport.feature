Feature: Bounded MCP stdio transport
  Local JSON-RPC sessions stop at an unbounded framing boundary.

  Scenario: Oversized unterminated frame ends each stdio session
    Given every supported local MCP stdio surface
    When an oversized frame arrives without a newline while input remains open
    Then each surface emits one parse error and exits without waiting for EOF
