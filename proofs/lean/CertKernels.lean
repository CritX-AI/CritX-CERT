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

/-- Model of `kernels::admit` after CERT groups required rows into four gates. -/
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

inductive Finding where
  | pass
  | unknown
  | fail
  deriving DecidableEq, Repr

/-- Combine the observed pins and citations before checking the graph summary. -/
def join : Finding → Finding → Finding
  | .fail, _ | _, .fail => .fail
  | .unknown, _ | _, .unknown => .unknown
  | .pass, .pass => .pass

/-- A missing overlay leaves the observed count unknown. A positive declaration still fails. -/
def impact (pins citations : Finding) (stale : Option Nat) (declared : Nat)
    (closed : Bool) : Finding :=
  if declared = 0 ∧ closed then
    match stale with
    | none => join (join pins citations) .unknown
    | some 0 => join pins citations
    | some (_ + 1) => .fail
  else .fail

theorem impact_pass_iff (p c : Finding) (s : Option Nat) (d : Nat) (closed : Bool) :
    impact p c s d closed = .pass ↔
      p = .pass ∧ c = .pass ∧ s = some 0 ∧ d = 0 ∧ closed = true := by
  unfold impact
  split
  · split <;> cases p <;> cases c <;> simp_all [join]
  · simp_all

theorem impact_fail_dominates (p c : Finding) (s : Option Nat) (d : Nat) (closed : Bool)
    (h : p = .fail ∨ c = .fail) : impact p c s d closed = .fail := by
  unfold impact
  split
  · split <;> cases p <;> cases c <;> simp_all [join]
  · rfl

theorem impact_missing_cannot_pass (p c : Finding) (s : Option Nat) (d : Nat) (closed : Bool)
    (h : p = .unknown ∨ c = .unknown) : impact p c s d closed ≠ .pass := by
  intro ok
  obtain ⟨rfl, rfl, _⟩ := (impact_pass_iff p c s d closed).mp ok
  simp at h

theorem impact_stale_fails (p c : Finding) (s : Option Nat) (d : Nat) (closed : Bool)
    (h : 0 < d ∨ ∃ n, s = some n ∧ 0 < n) :
    impact p c s d closed = .fail := by
  rcases h with hd | ⟨n, rfl, hn⟩
  · simp [impact, Nat.ne_of_gt hd]
  · cases n <;> simp_all [impact]

theorem impact_missing_citation :
    impact .pass .unknown (some 0) 0 true = .unknown := by rfl

#print axioms admitted_iff_required_checks
#print axioms admitted_requires_integrity
#print axioms foldAux_error_dominates
#print axioms all_error_dominates
#print axioms any_error_dominates
#print axioms not_preserves_error
#print axioms impact_pass_iff
#print axioms impact_fail_dominates
#print axioms impact_missing_cannot_pass
#print axioms impact_stale_fails
#print axioms impact_missing_citation

end CritX.Cert
