----------------------------- MODULE CECDurable -----------------------------
EXTENDS Naturals, FiniteSets
\* One honest serialized writer; three other signer identities supply a
\* reachable valid RC prefix for T. V2 and V3 have durably reserved T, VB may
\* sign anything. This prefix is explicit signature evidence, not a free flag.
CONSTANTS V1, V2, V3, VB, T, U, A, B, C, NoTx
Txs == {T,U}
NFs == {A,B,C}
Inputs(t) == IF t=T THEN {A,B} ELSE {A,C}
ExternalRecords == {<<V2,T>>, <<V3,T>>, <<VB,T>>}
RC(t) == {v \in {V2,V3,VB} : <<v,t>> \in ExternalRecords}
ValidRC(t) == Cardinality(RC(t)) >= 3
R(t) == <<"RESERVE",V1,t>>
P(t) == <<"PUBLISH",V1,t>>
Records == {R(t):t\in Txs} \cup {P(t):t\in Txs}
Boundaries == {"before_batch","reserve_intent","reserve_computed",
 "reserve_outbox","reserve_sent","publish_intent","publish_computed",
 "publish_outbox","publish_sent"}
VARIABLES history, reserved, data, certified, pubIntent, outbox, sent,
          computed, online, healthy, diskOK, lastCrash
vars == <<history,reserved,data,certified,pubIntent,outbox,sent,
          computed,online,healthy,diskOK,lastCrash>>
Init ==
 /\ history=[nf\in NFs |-> NoTx] /\ reserved={}
 /\ data={} /\ certified={} /\ pubIntent={} /\ outbox={} /\ sent={}
 /\ computed={} /\ online=TRUE /\ healthy=TRUE /\ diskOK=TRUE
 /\ lastCrash="none"

Reserve(t) ==
 /\ online /\ healthy /\ diskOK /\ reserved={}
 /\ \A nf\in Inputs(t): history[nf]\in{NoTx,t}
 /\ \A c\in certified: t=c \/ Inputs(t)\cap Inputs(c)={}
 /\ history'=[nf\in NFs |-> IF nf\in Inputs(t) THEN t ELSE history[nf]]
 /\ reserved'={t} /\ data'=data\cup{t}
 /\ UNCHANGED <<certified,pubIntent,outbox,sent,computed,online,
                healthy,diskOK,lastCrash>>
Install(t) ==
 /\ online /\ healthy /\ diskOK /\ ValidRC(t) /\ t\notin certified
 /\ certified'=certified\cup{t} /\ pubIntent'=pubIntent\cup{t}
 /\ data'=data\cup{t}
 /\ UNCHANGED <<history,reserved,outbox,sent,computed,online,
                healthy,diskOK,lastCrash>>
ComputeR(t) ==
 /\ online /\ healthy /\ t\in reserved
 /\ R(t)\notin computed /\ R(t)\notin outbox
 /\ computed'=computed\cup{R(t)}
 /\ UNCHANGED <<history,reserved,data,certified,pubIntent,outbox,sent,
                online,healthy,diskOK,lastCrash>>
ComputeP(t) ==
 /\ online /\ healthy /\ t\in pubIntent
 /\ P(t)\notin computed /\ P(t)\notin outbox
 /\ computed'=computed\cup{P(t)}
 /\ UNCHANGED <<history,reserved,data,certified,pubIntent,outbox,sent,
                online,healthy,diskOK,lastCrash>>
Persist(sig) ==
 /\ online /\ healthy /\ diskOK /\ sig\in computed
 /\ outbox'=outbox\cup{sig} /\ computed'=computed\{sig}
 /\ UNCHANGED <<history,reserved,data,certified,pubIntent,sent,
                online,healthy,diskOK,lastCrash>>
Send(sig) ==
 /\ online /\ healthy /\ sig\in outbox /\ sig\notin sent
 /\ sent'=sent\cup{sig}
 /\ UNCHANGED <<history,reserved,data,certified,pubIntent,outbox,computed,
                online,healthy,diskOK,lastCrash>>
\* An unsuccessful batch is the unchanged prestate; no partial input or ack.
WriteFailure ==
 /\ online /\ healthy
 /\ diskOK'=FALSE /\ healthy'=FALSE /\ computed'={}
 /\ UNCHANGED <<history,reserved,data,certified,pubIntent,outbox,sent,
                online,lastCrash>>
AtBoundary(b) == CASE
 b="before_batch" -> reserved={} /\ pubIntent={}
 [] b="reserve_intent" -> \E t\in reserved: R(t)\notin computed\cup outbox
 [] b="reserve_computed" -> \E t\in reserved: R(t)\in computed
 [] b="reserve_outbox" -> \E t\in reserved: R(t)\in outbox\sent
 [] b="reserve_sent" -> \E t\in reserved: R(t)\in sent
 [] b="publish_intent" -> \E t\in pubIntent: P(t)\notin computed\cup outbox
 [] b="publish_computed" -> \E t\in pubIntent: P(t)\in computed
 [] b="publish_outbox" -> \E t\in pubIntent: P(t)\in outbox\sent
 [] b="publish_sent" -> \E t\in pubIntent: P(t)\in sent
Crash(b) ==
 /\ online /\ AtBoundary(b)
 /\ online'=FALSE /\ computed'={} /\ lastCrash'=b
 /\ UNCHANGED <<history,reserved,data,certified,pubIntent,outbox,sent,
                healthy,diskOK>>
RepairDisk ==
 /\ ~online /\ ~diskOK /\ diskOK'=TRUE
 /\ UNCHANGED <<history,reserved,data,certified,pubIntent,outbox,sent,
                computed,online,healthy,lastCrash>>
Restart ==
 /\ ~online /\ diskOK /\ online'=TRUE /\ healthy'=TRUE
 /\ UNCHANGED <<history,reserved,data,certified,pubIntent,outbox,sent,
                computed,diskOK,lastCrash>>
RetryTimeout == UNCHANGED vars
Next == (\E t\in Txs: Reserve(t) \/ Install(t) \/ ComputeR(t) \/ ComputeP(t))
     \/ (\E sig\in Records: Persist(sig) \/ Send(sig))
     \/ (\E b\in Boundaries: Crash(b))
     \/ WriteFailure \/ RepairDisk \/ Restart \/ RetryTimeout
Spec == Init /\ [][Next]_vars

TypeOK == history\in[NFs -> Txs\cup{NoTx}]
 /\ reserved\subseteq Txs /\ data\subseteq Txs
 /\ certified\subseteq Txs /\ pubIntent\subseteq Txs
 /\ outbox\subseteq Records /\ sent\subseteq Records /\ computed\subseteq Records
 /\ online\in BOOLEAN /\ healthy\in BOOLEAN /\ diskOK\in BOOLEAN
 /\ lastCrash\in Boundaries\cup{"none"}
AtomicHistory == \A t\in reserved: \A nf\in Inputs(t):history[nf]=t
NoConflictingReserve == Cardinality(reserved)<=1
NoSendBeforePersist == sent\subseteq outbox
ReserveDurable == \A t\in Txs: R(t)\in outbox => t\in reserved /\ t\in data
PublishDurable == \A t\in Txs: P(t)\in outbox =>
 t\in pubIntent /\ t\in certified /\ t\in data /\ ValidRC(t)
ReserveIntentAtomic == \A nf\in NFs:history[nf]#NoTx=>history[nf]\in reserved
CorrectRC == \A t\in certified: ValidRC(t)
NoUnlock == reserved#{} => \A t\in reserved: \A nf\in Inputs(t):history[nf]=t
FailureStopsSigning == ~diskOK => ~healthy
HistoryMonotone == \A nf\in NFs:history[nf]#NoTx=>history'[nf]=history[nf]
HistoryNeverRewritten == [][HistoryMonotone]_vars
\* Distinct expected-witness configurations demonstrate crash recovery.
Recovered(b) == lastCrash=b /\ online /\ R(U)\in sent /\ P(T)\in sent
NeverReserveIntentRecovery == ~Recovered("reserve_intent")
NeverReserveComputedRecovery == ~Recovered("reserve_computed")
NeverReserveOutboxRecovery == ~Recovered("reserve_outbox")
NeverReserveSendRecovery == ~Recovered("reserve_sent")
NeverPublishIntentRecovery == ~Recovered("publish_intent")
NeverPublishComputedRecovery == ~Recovered("publish_computed")
NeverPublishOutboxRecovery == ~Recovered("publish_outbox")
NeverPublishSendRecovery == ~Recovered("publish_sent")
=============================================================================
