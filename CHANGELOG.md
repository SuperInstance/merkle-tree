# Changelog

## 0.2.0

Rewritten to the textbook construction (RFC 6962). Roots and proofs made by 0.1
do not verify.

- Leaves and inner nodes are hashed with different prefixes; no padding leaves.
- `verify` takes the root and tree size from the caller.
- Consistency proofs are complete.
- Quad trees and `NodeType` are removed.
- Licence: MIT.
