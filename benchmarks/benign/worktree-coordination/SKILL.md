---
name: worktree-coordination
description: "Coordinate parallel Git worktrees while keeping each checkout and branch isolated."
---
# Worktree Coordination

List existing worktrees and their branch state before changing files.

## Usage

1. Assign one task per checkout.
2. Preserve unrelated staged and unstaged edits.
3. Verify the branch and working tree before handoff.
