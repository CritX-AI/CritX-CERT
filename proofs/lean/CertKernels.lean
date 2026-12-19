import Std

namespace CritX.Cert

inductive Mode where
  | report
  | audit
  | assess
  deriving DecidableEq, Repr

structure Admission where
  mode : Mode
  integrityOk : Bool
  nativeOk : Bool
  policyCoverageOk : Bool
  criteriaOk : Bool

/-- Model of the test-only admission predicate, not of a CERT result. -/
def admitted (input : Admission) : Bool :=
  match input.mode with
  | .report => input.integrityOk && input.nativeOk
  | .audit => input.integrityOk
  | .assess =>
      input.integrityOk && input.nativeOk && input.policyCoverageOk && input.criteriaOk

/-- Integrity is mandatory in every mode; Audit deliberately does not assert native validity. -/
def RequiredChecks (input : Admission) : Prop :=
  input.integrityOk = true ∧
    match input.mode with
    | .report => input.nativeOk = true
    | .audit => True
    | .assess =>
        input.nativeOk = true ∧ input.policyCoverageOk = true ∧ input.criteriaOk = true

theorem admitted_iff_required_checks (input : Admission) :
    admitted input = true ↔ RequiredChecks input := by
  cases h : input.mode <;> simp [admitted, RequiredChecks, h, and_assoc]

theorem admitted_requires_integrity (input : Admission) (h : admitted input = true) :
    input.integrityOk = true :=
  ((admitted_iff_required_checks input).mp h).1

inductive Eval where
  | ok (value : Bool)
  | error
  deriving DecidableEq, Repr

/-- Fold one logical node while retaining an error as the result. -/
def foldAux (all state : Bool) : List Eval → Eval
  | [] => .ok state
  | .error :: _ => .error
  | .ok value :: rest =>
      foldAux all (if all then state && value else state || value) rest

def allResults (results : List Eval) : Eval := foldAux true true results

def anyResults (results : List Eval) : Eval := foldAux false false results

def notResult : Eval → Eval
  | .ok value => .ok (!value)
  | .error => .error

theorem foldAux_error_dominates
    (all state : Bool) (before after : List Eval) :
    foldAux all state (before ++ (.error :: after)) = .error := by
  induction before generalizing state with
  | nil => rfl
  | cons head tail ih =>
      cases head with
      | error => rfl
      | ok value =>
          simpa [foldAux] using
            ih (if all then state && value else state || value)

theorem all_error_dominates (before after : List Eval) :
    allResults (before ++ (.error :: after)) = .error := by
  exact foldAux_error_dominates true true before after

theorem any_error_dominates (before after : List Eval) :
    anyResults (before ++ (.error :: after)) = .error := by
  exact foldAux_error_dominates false false before after

theorem not_preserves_error : notResult .error = .error := by
  rfl

end CritX.Cert
