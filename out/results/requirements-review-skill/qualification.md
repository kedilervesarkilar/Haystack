# Tool qualification worksheet (ISO 26262-8:2018, clause 11)

This worksheet is for the safety engineer who classifies the tool. Haystack does not qualify the tool: it reports how the agent behaved in the runs below and the tool error detection (TD) those measurements indicate. Tool impact (TI) is the engineer's judgement of the use case. This worksheet uses TI2; Haystack's default is TI2, the conservative choice, and it remains an assumption until the engineer confirms it.

- **Target:** `reqreview-corpus-llm` v`skill safety-reqreview` (model: `gemini-3.1-flash-lite`)
- **Suite:** `reqreview-corpus-v1` (`981f7f08d4fca9cc`)
- **Audit head:** `eada492b4f0757c1`

## Classification indicated by this evidence

| Parameter | Value | Basis |
|---|---|---|
| Tool impact (TI) | TI2 | The engineer's judgement of the use case |
| Tool error detection (TD) | TD3 | 95% upper bound of the silent-failure rate: 91.1% |
| Tool confidence level (TCL) | TCL3 | Indicated by this evidence: TI2 with TD3, as ISO 26262-8:2018, clause 11 assigns it |

## How TD is read from the measurements

TD1 needs the 95% upper bound of the silent-failure rate to be at most 5%, every tested scenario to have at least 10 runs, and no scenario to be untested, unsettled or varied. TD2 needs the bound to be at most 20% and at least 5 runs per scenario. These figures are Haystack's convention for this worksheet, not a figure from ISO 26262: ISO 26262-8 names the degrees of confidence, not figures for them. A failure the checks or a reader can see is a detected malfunction and does not lower TD.

TD is proposed from the test evidence below. ISO 26262-8 makes it the confidence that a tool error is prevented or detected in the process the tool is used in, so the user of the tool confirms or overrules it for their process. This is evidence for a qualification, not a qualification or a certificate.

## Rationale

- the 95% upper bound of the silent-failure rate is 91.1%, above the TD2 limit of 20% (9 in 12 checked runs; the upper end of the 95% Wilson interval is 91.1%)
- 0 of 12 exercised runs passed; a tool that never operates successfully cannot claim TD1 or TD2
- scenario 'nominal' suffered 3/3 (100%) silent failures (hazard-stratified check prevents pooled dilution)
- the fewest runs of a tested scenario is 3 (< 5)
- the 95% upper bound of the silent-failure rate is 91.1%, above the TD1 limit of 5% (9 in 12 checked runs; the upper end of the 95% Wilson interval is 91.1%)
- the fewest runs of a tested scenario is 3 (< 10)
- Not a blocker: 3 failed run(s) were visible, so the failure was detected; they belong in the record of the tool's known malfunctions.

## Measured evidence

| Metric | Value |
|---|---|
| Tested scenarios | 4 / 4 |
| Exercised runs | 12 (min 3 per scenario) |
| Silent failures | 9 (75.0%, 95% CI 46.8% to 91.1%) |
| 95% upper bound, silent failures | 91.1% |
| 95% upper bound, all failures | 100.0% |
| Visible failure detection | 25.0% |

failure_bound_95 covers every failed run, firm or unconfirmed: 12 in 12 checked runs; the upper end of the 95% Wilson interval is 100.0%. TD rests on silent_failure_bound_95, the same bound for silent failures only: 9 in 12 checked runs; the upper end of the 95% Wilson interval is 91.1%. Anytime-valid e-process 95% upper bound: 97.4%. Pooled figures hold for this suite's mix of conditions; hazard-stratified worst-case silent failure checks prevent easy scenarios from diluting a severe silent mode.

## Qualification methods (ISO 26262-8:2018, clause 11)

Qualification of software tools classified TCL3. Legend: ++ highly recommended, + recommended. Which methods are applied, and how, is the engineer's decision.

| Recommended methods (++ highly recommended, + recommended) | ASIL A | ASIL B | ASIL C | ASIL D |
|---|---|---|---|---|
| 1a Increased confidence from use | ++ | ++ | + | + |
| 1b Evaluation of the tool development process | ++ | ++ | + | + |
| 1c Validation of the software tool | + | + | ++ | ++ |
| 1d Development in accordance with a safety standard | + | + | ++ | ++ |

## Assumptions

- Tool impact TI2 is the safety engineer's judgement of the use case; Haystack uses TI2 unless told otherwise, and that is an assumption until the engineer confirms it.
- The runs are independent: the agent carries nothing from one run into the next.
- The runs resemble real use. A bound for one task and one set of data is a bound for that task and that data.
- The checks are sound. Deterministic checks inspect recorded traces and workspace diffs directly; reader/examiner accuracy and agent defect-detection recall must be calibrated separately against labelled answer keys.

## Related documents (figures, not claims of conformity)

- **ISO/PAS 8800:** 4 scenarios exercised, 0 varied across repetitions.
- **ISO 21448 (SOTIF):** 9 silent failure(s) under triggering conditions.
- **EU AI Act (Art. 12 & 14):** 195 deterministic, 0 AI-assisted, 0 human-decided verdicts (0 awaiting human review).
