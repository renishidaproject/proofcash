import ProofCash.Basic
import ProofCash.Conservation
import ProofCash.Nullifier
import ProofCash.Monoid
import ProofCash.SupplyCap
import ProofCash.Soundness

/-!
  # ProofCash Formal Verification Suite
  Author: Ren Ishida (October 2026, Updated December 2026)

  Machine-checked discrete protocol invariants (no `sorry`, no custom axioms):
  - Basic: Domain types and structural invariants
  - Conservation: Value conservation and anti-inflation theorem
  - Nullifier: Injectivity and anti-double-spend theorem
  - Monoid: Parallel Delta reduction associativity and commutativity
  - SupplyCap: Analytical ceiling and inductive discrete clamping bounded at 10^21 pJ
  - Soundness: DEEP-FRI domain halving, 16-bit limb bounds, and non-wrapping Goldilocks injectivity

  Scope note: These theorems verify discrete arithmetic/state invariants and do NOT
  formalize cryptographic collision resistance of Blake3/Poseidon2 or Reed-Solomon
  proximity gap conjectures.
-/
