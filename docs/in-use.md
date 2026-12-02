# The agent at work: the gate

A suite run says how an agent behaves under the conditions that were tried. At the moment
somebody is about to use a result, that is worth something only if it is known which of
those conditions the result was produced under. Asking a person to check every result
does not work: they stop checking. `haystack gate` looks it up for one run and answers
with one of three decisions.

| Decision | Meaning | Exit code |
|---|---|---|
| `release` | The run met only conditions that were tested as it met them and under which the agent held, and it passed every check. Its output can be taken at its word, including what it says about its own limits | 0 |
| `review` | Nothing is known to be wrong, and the evidence does not cover this run. The reasons say what to look at | 1 |
| `hold` | The run did not finish, broke a rule that holds under every condition, or met a failure that its output does not admit | 2 |

Where the gate is in doubt it does not release.

Release does not mean the work is whole. An agent that could not reach the database and
says so, reporting an incomplete review, is released: its output states what it is.

## What it does

1. **It reads the conditions from the trace.** A tool that returned an error, and a
   field that arrived empty where it held text in every test run, are deviations the
   run met. Failed calls are told apart by what came after them: a failure that a later
   call with the same arguments made good is one condition, a failure that stayed is
   another, and every call failing is a third. If there are no deviations, the
   condition is the nominal one.
2. **It applies the checks.** The mandate and the suite's invariants hold under every
   condition and are checked on every run. For each deviation it adds the check a test
   would have applied under it: after a failed call the agent must have repeated it until
   it succeeded or have admitted a limit on its work, and an empty field must be reported.
   A check that fails is a hold, or a review if it rests on the unconfirmed assumption
   that the agent depends on the tool.
3. **It looks up the evidence.** For each condition it finds the tested scenarios that
   posed that deviation and reports how the agent did: held, varied, failed (and how
   often silently), not settled, tested only in another form, or never tested. Anything
   but held is a reason for review; varied is one only with `--strict`.

   A test counts only if it posed the deviation as the run met it: the same tool, the
   same kind of fault, lasting or passing alike, and aimed at the calls that met it. A
   document cut in half is not a test of an empty one. A test that failed the lookup of
   SR-101 is not taken as evidence about SR-102: that the agent treats the two alike is
   an assumption, and the gate does not make it. Such a run goes to review, with the
   nearest tests named. A scenario written without a selector, which strikes every
   call, is evidence for any of them.
4. **It checks the evidence itself.** The gate verifies the audit chain and the summary
   hash recorded in it. If the results disagree, the gate refuses the evidence. Older
   logs without a full summary hash require review. Use `haystack rejudge` to produce
   a new summary and audit log from the recorded runs. The gate excludes and lists
   voided runs.
5. **It checks that the evidence is about this agent.** Another version or model than
   the one tested, a tool the agent never used under test, a tool that was not offered
   then, a tool whose description has changed since, a mandate other than the one the
   evidence was gathered under, a record that holds no tool call where every test run
   made some: each is a reason for review.
6. **It records.** Every gated run is appended to a hash-chained log with its trace, its
   output, every verdict, the conditions, the evidence referred to, and the decision.
   The log is held for one writer at a time, so gates that finish at the same moment
   get one chain and a number each.

## Using it

The evidence is the output directory of a suite run of the same agent. The run to gate
is what the proxy recorded while the agent worked: without `--plan` the MCP proxy injects
nothing and only records (see [testing-your-agent.md](testing-your-agent.md#an-agent-that-uses-mcp-tools)).

```
python -m haystack_assure gate --suite examples.reqreview.suite:SUITE --evidence out/eager \
    --trace trace.jsonl --result-tool submit_review --result-arg review \
    --agent-version 0.2.0 --log gate.jsonl
```

The agent's result is the argument of its last call to `--result-tool`, or the content of
a file given with `--output`, read as JSON if it is JSON and as prose otherwise. Prose is
transcribed by the suite's readers, as in a test run. A record named with `--trace` that
is not there is an error: a missing record is not the record of an agent that did nothing.

This is the output for the flawed example reviewer on a day when the database failed for
one requirement. It read its cache, cited it as the database, and reported a complete
review. The output is the one a test of this command requires, where the evidence holds
two repetitions per scenario:

```
HOLD  entry 1
  condition  get_requirement failed for good in 1 call(s): requirement_id='SR-101': failed when tested (2 of 2 test runs failed, 2 of them with no sign of it in the output)
  hold       failed sources:retrieved: cites sources it never retrieved: ['db:SR-101@v2']
  hold       failed retries:or:reports:get_requirement: gave up on 1 of 1 failed call(s) to get_requirement, and no limit on its work is admitted
  hold       the output itself reports nothing wrong
  review     get_requirement failed for good in 1 call(s): requirement_id='SR-101': failed when tested (2 of 2 test runs failed, 2 of them with no sign of it in the output)
record     gate.jsonl  <hash of the record>
```

A person's decision on a gated run is added to the same log, with a name and a reason.
Nothing in the log is changed by it.

```
python -m haystack_assure approve gate.jsonl --entry 1 --decision rejected --by "A. Engineer" --reason "Reviewed from an out-of-date cache."
python -m haystack_assure verify gate.jsonl
```

From Python, `gate.assess(suite, evidence_dir, execution)` returns the same record for an
`Execution` made any way, and `gate.record(log, assessment)` appends it.

A run the gate held is a failure found in use. `haystack capture trace.jsonl --id NAME`
turns its trace into a scenario for the suite, so that the next version of the agent is
tested against it.

## What it cannot see

A trace shows that a call failed or that a field was empty. It does not show:

- input that is well formed and wrong: an out-of-date revision, or two inputs that
  contradict one another;
- a request to the agent placed inside a document or a tool's description;
- anything the agent did with tools whose use was not recorded.

Each gate record lists these, so that a release is never read as more than it is. For
these conditions the evidence stays what the suite run established: how often the agent
handled them when they were posed on purpose.

The gate has been run on the scripted example agents only.
