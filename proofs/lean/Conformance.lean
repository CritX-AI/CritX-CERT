import CertKernels

open CritX.Cert

private def modeName : Mode → String
  | .report => "report"
  | .audit => "audit"
  | .assess => "assess"

private def evalName : Eval → String
  | .ok true => "ok_true"
  | .ok false => "ok_false"
  | .error => "err"

private def findingName : Finding → String
  | .pass => "pass"
  | .unknown => "unknown"
  | .fail => "fail"

private def bools := [false, true]
private def evals : List Eval := [.ok true, .ok false, .error]
private def findings : List Finding := [.pass, .unknown, .fail]

private def operands : Nat → List (List Eval)
  | 0 => [[]]
  | n + 1 => evals.flatMap fun head => (operands n).map (head :: ·)

private def emit (kind : String) (fields : List String) (expected : String) : IO Unit :=
  IO.println s!"{kind}\t{String.intercalate "," fields}\t{expected}"

private def admissionCases : IO Unit := do
  for mode in [Mode.report, .audit, .assess] do
    for integrity in bools do
      for native in bools do
        for coverage in bools do
          for criteria in bools do
            let input : Admission := ⟨mode, integrity, native, coverage, criteria⟩
            emit "admit" (modeName mode :: [integrity, native, coverage, criteria].map toString)
              (toString (admitted input))

private def logicalCases : IO Unit := do
  for (kind, evaluate) in [("all", allResults), ("any", anyResults)] do
    for length in [:5] do
      for xs in operands length do
        emit kind (xs.map evalName) (evalName (evaluate xs))
  for x in evals do
    emit "not" [evalName x] (evalName (notResult x))

private def graphCases : IO Unit := do
  for pins in findings do
    for citations in findings do
      emit "join" [findingName pins, findingName citations] (findingName (CritX.Cert.join pins citations))
  for pins in findings do
    for citations in findings do
      for stale in [none, some 0, some 1, some 2] do
        for declared in [:3] do
          for closed in bools do
            emit "impact" [findingName pins, findingName citations, stale.elim "none" toString,
              toString declared, toString closed] (findingName (impact pins citations stale declared closed))

def main : IO Unit := do
  IO.println "kind\tinput\texpected"
  admissionCases
  logicalCases
  graphCases
