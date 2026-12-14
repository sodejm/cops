# MCP stdio transport boundaries

The supported operations, Triad, and headless-tools MCP servers use local
newline-delimited JSON-RPC 2.0 over standard input and standard output. They do
not open a network listener. Each input frame and final encoded output payload
is bounded independently.

## Input framing

The operations and Triad surfaces accept a frame of at most 512 KiB. The
headless-tools surface accepts a frame of at most 8 MiB, matching its operation
request boundary. A frame ends at a newline. Valid UTF-8 JSON and schema errors
within those limits return the existing bounded JSON-RPC error and leave the
session available for the next frame.

Once a read exceeds the surface limit without a newline, the server cannot find
the frame boundary without consuming an attacker-controlled amount of input.
It MUST emit one JSON-RPC parse error and terminate the stdio session promptly.
It MUST NOT wait for EOF or drain input until a delimiter. The client can start
a new process for a new session.

## Output framing

The complete JSON-RPC response is serialized before its size is checked. The
ordinary operations and Triad response payload limit is 4 MiB. The
headless-tools limit is three times its 8 MiB operation envelope plus 4 KiB,
because a successful tool result appears as structured JSON and escaped JSON
text in the same response. If the final encoded payload exceeds the selected
surface limit, the server emits the bounded `Response limit exceeded` JSON-RPC
error for the original request ID.

The larger headless limit MUST preserve valid responses whose escape-heavy
encoding is greater than 17 MiB when they remain inside that limit. The newline
record delimiter is transport framing and is not part of the encoded JSON-RPC
payload size.

## Observable acceptance

`specs/features/mcp_stdio_transport.feature` sends oversized unterminated
frames to the three public subprocess entry points while deliberately retaining
the client input pipe. The scenario passes only when each process emits one
parse error and exits without waiting for EOF. Focused unit acceptance also
checks that a newline-terminated frame exactly at each surface limit remains
valid, every final encoded reply ceiling, and the valid large headless response.
