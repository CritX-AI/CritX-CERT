# Assurance-case assessment policy

`assurance-case-assessment.json` is a reusable `critx-cert-policy/1` policy for Goal Structuring Notation (GSN) cases in both `critx.assurance-case/1` and `critx.assurance-case/2` (the default reader for `assess`, used by the shipped example). Rather than collapsing an assurance case into a single score, it evaluates four independent policy criteria rows and keeps open gaps explicit.

## Assessed criteria

- **`case-valid` (`artifact_valid`):** Verifies that `case.json` matches its inventory SHA-256 digest and passes native structural validation for the selected assurance-case format.
- **`structure` (`assurance_case_structure`):** Checks that the case forms a valid closed-format GSN argument with unique identifiers and only the connections permitted by GSN Community Standard v3 (Table 1:2-2, section 1:4 for Away Goals and Modules, and section 1:6 for challenges). Challenges to a multi-goal inference must target a Strategy (1:6.3.12, applied to supporting Goals; challenging one of several links to Solutions is permitted), and every defeat mark must correspond to an active challenge targeting it. The graph must contain no supported-by cycles, connect every element to the root Goal, place every Strategy between Goals, leave every leaf Goal or Strategy either solved or marked undeveloped, and make no claim of Domain Acceptance or external authority.
- **`evidence-binding` (`assurance_case_evidence_binding`):** Verifies that the case is structurally valid and that the supplied bytes for every Solution and every `/2` Context citation are sealed in the examined closure with the exact SHA-256 digest declared in the case.
- **`completeness` (`assurance_case_completeness`):** Verifies that evidence bindings pass, every Goal in the argument traces down to bound Solutions, and no challenge remains open. Any undeveloped Goal (including an undeveloped counter-goal), any defeated element or link targeted by a defeating challenge, or any undecided challenge leaves completeness unsatisfied. Counter-arguments follow the same support rules as the main argument: a counter-goal can defeat or be defeated only when it is argued or marked undeveloped, otherwise its challenge stays open. Away Goals support their parents unless defeated or openly challenged because they are argued in their own modules (section 1:4).

## Policy outcomes and usage

Each criterion produces its own obligation row; CERT exits `0` only when all four required rows pass. Any structural or binding defect fails the affected row and exits `1`. When `case-valid`, `structure`, and `evidence-binding` pass while a Goal stays undeveloped or a challenge remains open, CERT reports an `Unknown` completeness row and exits `1` so every open gap stays visible.

Run the policy against the shipped assurance-case fixture from the CERT checkout root:

```sh
critx-cert assess case.json --input examples/assurance-case/inventory.json --policy policy.json
```

On this fixture, `case-valid`, `structure`, and `evidence-binding` pass while `completeness` reports `Unknown` (exiting `1`) because `G-restart` is marked undeveloped.

## Scope boundary

This policy inspects only the formal GSN graph and the byte digests it cites; whether a Goal is true, whether its evidence is sufficient, who authored or executed the checks, and whether anyone accepts the product remain outside the policy.
