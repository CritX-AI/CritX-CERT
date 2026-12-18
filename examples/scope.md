# Alarm decision and test report reader

These two requirements illustrate a change selection. The acceptance examples describe what to check, not an execution record.

| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| REQ-ALARM-1 | In Normal mode, Monitor shall retain the previous alarm command at either temperature limit. | With low 101 and high 102, exercise each endpoint with both previous commands and compare the output with the previous command. | V2 |
| REQ-REPORT-1 | The report reader shall identify a discovered test without a result even when a test with the same name ran in another binary. | Discover tests::parse in A and B, supply results for A alone and check that B has missing coverage. | V2 |
