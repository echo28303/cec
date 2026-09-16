----------------------------- MODULE CECCapacity -----------------------------
EXTENDS Naturals, FiniteSets
\* Disjoint two-output transactions isolate the conservative counting rule.
\* LeafCapacity/GenesisLeaves are MODEL ONLY; no alternate native tree exists.
CONSTANTS V1,V2,V3,VB,T1,T2,T3,T4,LeafCapacity,GenesisLeaves
Validators=={V1,V2,V3,VB}
Honest=={V1,V2,V3}
Txs=={T1,T2,T3,T4}
N==Cardinality(Validators)
F==(N-1)\div3
Q==(2*N)\div3+1
M==(LeafCapacity-GenesisLeaves)\div2
B==M\div N
VARIABLES intents, outbox, issued, published, online
vars==<<intents,outbox,issued,published,online>>
Count(v)==Cardinality({t\in Txs:<<v,t>>\in intents})
Certified=={t\in Txs:Cardinality({v\in Validators:<<v,t>>\in issued})>=Q}
Init==intents={} /\ outbox={} /\ issued={} /\ published={} /\ online=Honest
Reserve(v,t)==
 /\ v\in online /\ <<v,t>>\notin intents /\ Count(v)<B
 /\ intents'=intents\cup{<<v,t>>}
 /\ UNCHANGED <<outbox,issued,published,online>>
Persist(v,t)==
 /\ v\in online /\ <<v,t>>\in intents \ outbox
 /\ outbox'=outbox\cup{<<v,t>>}
 /\ UNCHANGED <<intents,issued,published,online>>
Send(v,t)==
 /\ v\in online /\ <<v,t>>\in outbox \ issued
 /\ issued'=issued\cup{<<v,t>>}
 /\ UNCHANGED <<intents,outbox,published,online>>
Byzantine(t)==
 /\ <<VB,t>>\notin issued /\ issued'=issued\cup{<<VB,t>>}
 /\ UNCHANGED <<intents,outbox,published,online>>
Publish(t)==
 /\ t\in Certified \ published /\ published'=published\cup{t}
 /\ UNCHANGED <<intents,outbox,issued,online>>
CrashRestart(v)==
 /\ online'=IF v\in online THEN online\{v} ELSE online\cup{v}
 /\ UNCHANGED <<intents,outbox,issued,published>>
Next==(\E v\in Honest,t\in Txs:Reserve(v,t)\/Persist(v,t)\/Send(v,t))
 \/ (\E t\in Txs:Byzantine(t)\/Publish(t))
 \/ (\E v\in Honest:CrashRestart(v)) \/ UNCHANGED vars
Spec==Init /\ [][Next]_vars
TypeOK==intents\subseteq Honest\X Txs /\ outbox\subseteq Honest\X Txs
 /\ issued\subseteq Validators\X Txs /\ published\subseteq Txs /\ online\subseteq Honest
BudgetExact==\A v\in Honest:Count(v)<=B
PersistBeforeSend==outbox\subseteq intents /\ issued\cap(Honest\X Txs)\subseteq outbox
CertifiedFits==Cardinality(Certified)<=M
OutputsFit==GenesisLeaves+2*Cardinality(Certified)<=LeafCapacity
CountingBound==Cardinality(Certified)<=Cardinality(intents)
NoBudgetReplenishment==[][intents\subseteq intents']_vars
=============================================================================
