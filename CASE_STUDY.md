# AgentShield: From a security alert to a reviewable decision

**The problem.** A security alert rarely tells an analyst what has already been checked, who owns the next step, or why a decision was made. Those details often end up scattered across notes and tickets.

**What I built.** AgentShield is a single-workspace prototype for tracking a security incident from intake through analyst review. It keeps the event, case, notes, follow-up tasks, and decision history together. The triage workflow brings in source-linked guidance and shows the reasoning behind a rule-based priority score so an analyst can review it before acting.

**What the demo shows.** Open a sample incident, run triage, inspect the score and linked guidance, then record the analyst's decision and next task. Reopen the case and find the decision and activity history without reconstructing it from messages.

**What I verified.** The December 8 project audit recorded 11 passing backend tests and a successful frontend build. That's evidence for the local prototype, not for detection accuracy. The demo uses a private sample workspace. It does not show a live security-tool integration, verify operator identity individually, or carry out containment.

## Upwork portfolio copy

I built a security-operations prototype that turns an alert into a case an analyst can review. It brings together event intake, source-linked guidance, a rule-based priority score, and a recorded decision with follow-up tasks. The demo shows a sample incident moving through human review. It is a local prototype, not a live monitoring or automated containment tool.

**Screenshot to capture:** The triage review beside the incident activity history, using sample data only.
