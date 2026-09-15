# zl4

An io_uring TCP proxy and the offline harness that validates it. The proxy is
the object under test; the harness observes it from outside and joins the
evidence after the fact.

Terms are added here as they are resolved, not upfront. The clusters below are
the ones that have been settled so far.

## Language

### Validation evidence

**Actor**:
One process the acquisition plan declares, spawns and owns — the proxy, a
generator or a backend. The collector is the runner's own process rather than
one it spawned, so it is not an actor; it is a component and its threads are
rostered and attributed exactly as an actor's are.
_Avoid_: participant, task, job

**Actor thread**:
One OS thread of an actor, named by the canonical five-field task identity
(`boot_id`, `procfs_ns`, `tgid`, `tid`, `start_ticks`) and pinned to one
assigned CPU. The unit of CPU attribution.
_Avoid_: TID (that is one field of the identity, not the thing)

**Thread roster**:
The plan's complete set of threads owing CPU evidence, fixed at arming — every
actor's, and the collector's own. CPU evidence is owed for every entry across
the whole declared row; a missing or migrating thread makes the row invalid. Serialized in the join plan as `assignments`, because
each entry also carries the thread's CPU assignment; the roster is the
concept, and an individual entry is an actor thread, never a component.
_Avoid_: calling one entry "an assignment" when what is meant is a component

**Component**:
One logical participant in a request — the proxy, a generator, a backend or the
collector — named by a component id. A component owns one or more actor
threads. The unit of health. Contract §5 names exactly these four kinds; a run
has several generator and backend components, one each of proxy and collector.
_Avoid_: actor (a component may be the collector, which is not one), role
(that is the component's kind, not the component)

**Component roster**:
The plan's complete set of components, fixed at arming, each naming its threads
and the single producer authorised to state its health. Health evidence is owed
per entry; an entry with no evidence is uncovered, never healthy.

**Component health**:
A source-backed statement that one component was responsive and error-free over
an interval. Healthy requires a positive observation against a precommitted
bound; absence of observed errors is not health, and a scheduler or liveness
observation never becomes one.
_Avoid_: liveness, heartbeat, up

**Responsiveness deadline**:
The precommitted maximum interval between two consecutive publications by a
component's health producer, declared per component kind in the plan before the
run. Exceeding it makes the interval unknown, never unhealthy.
_Avoid_: timeout, SLA

**Publication cadence**:
The minimum interval a health producer leaves between two publications,
declared per component kind in the plan and handed to the producer, which
echoes it on every frame. It is never looser than the responsiveness deadline.
It bounds the wire's weight without bounding what the wire can say: frames the
cadence may not elide -- lifetime boundaries, observed errors and gate
transitions -- are published whenever they occur. The collector's sampler
alone keeps its own period and may not have a publication cadence declared
for it by the plan.
_Avoid_: sampling rate, frequency, and calling the collector's sampling period
one of these -- that period is the sampler's own configuration, declared in the
collector rather than in the plan, and is judged by a different rule

**Operation trace**:
The per-operation record a producer writes for causality replay -- the proxy's
live journal events, and what the actor wire was before it became a cadence.
Its volume is a property of the offered load, its storage is a declared ring,
and its loss is fail-closed and counted. It is not component health and cannot
answer a responsiveness deadline.
_Avoid_: journal (both objects share one file on the proxy wire), log

**Evidence lifetime**:
The interval for which an actor is commissioned to remain alive and publish
component health, including after its scenario work has completed. Extending
evidence lifetime changes neither the traffic schedule nor the scenario's
required FIN, EOF, pause or recovery outcomes.
_Avoid_: stall duration, scenario duration

**Coverage domain**:
The declared interval over which external evidence is owed — the canonical row
window fixed by the plan at arming. Never derived from what a producer emitted.

**Declared row**:
The measurement window `[begin_ns, end_ns)` the plan fixes at arming. Every
admissible request lies wholly inside it.
_Avoid_: measurement window, capture (the capture is longer than the row)
