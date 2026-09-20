---------------------------- MODULE CECExclusion ----------------------------
EXTENDS Naturals, FiniteSets, Sequences, TLC

\* Independent finite abstraction of docs 02, 03, 06, 07. All modeled
\* transactions already pass the native adapter and use genesis anchor 0.
\* Signatures are signer-issued immutable records, not arbitrary RC booleans.
\* These constants/configurations are MODEL ONLY, never native tree parameters.
CONSTANTS V1, V2, V3, VB, T, U, A, B, C, NoTx, ModelSlots, EnableCrash
Validators == {V1, V2, V3, VB}
Honest == {V1, V2, V3}
Byzantine == {VB}
Transactions == {T, U}
Nullifiers == {A, B, C}
N == Cardinality(Validators)
F == (N - 1) \div 3
Q == (2 * N) \div 3 + 1
Budget == ModelSlots \div N
Inputs(t) == IF t = T THEN {A, B} ELSE {A, C}
QuorumSets == {s \in SUBSET Validators : Cardinality(s) >= Q}
Conflict(t, u) == t # u /\ Inputs(t) \cap Inputs(u) # {}
Vote(v, t) == <<v, t>>
ReserveStatement(t) == <<"RESERVE", "fixed-network-profile-epoch", t>>
PublishStatement(t, rc) == <<"PUBLISH", "fixed-network-profile-epoch", t>>

VARIABLES history, reserveIntent, reserveOutbox, sentReserve,
          data, storedRC, owner, publishIntent, publishOutbox, sentPublish,
          receipts, checkpointLog, online, hadCrash
vars == <<history, reserveIntent, reserveOutbox, sentReserve,
          data, storedRC, owner, publishIntent, publishOutbox, sentPublish,
          receipts, checkpointLog, online, hadCrash>>

HasReserve(t, s) == \A v \in s : Vote(v, t) \in sentReserve
ValidRC(t, s) == s \in QuorumSets /\ HasReserve(t, s)
HasRC(t) == \E s \in QuorumSets : ValidRC(t, s)
HasPC(t) == Cardinality({v \in Validators : Vote(v,t) \in sentPublish}) >= Q
Committed == {checkpointLog[i] : i \in 1..Len(checkpointLog)}
Spent == UNION {Inputs(t) : t \in Committed}
IssuedRCs == {t \in Transactions : HasRC(t)}
ReserveCount(v) == Cardinality({t \in Transactions : Vote(v,t) \in reserveIntent})
CanCommit(t) == HasRC(t) /\ HasPC(t) /\ t \notin Committed
                /\ Inputs(t) \cap Spent = {}
                /\ Cardinality(Committed) < ModelSlots

Init ==
 /\ history = [v \in Honest |-> [nf \in Nullifiers |-> NoTx]]
 /\ reserveIntent = {} /\ reserveOutbox = {} /\ sentReserve = {}
 /\ data = [v \in Honest |-> {}]
 /\ storedRC = [v \in Honest |-> [t \in Transactions |-> {}]]
 /\ owner = [v \in Honest |-> [nf \in Nullifiers |-> NoTx]]
 /\ publishIntent = {} /\ publishOutbox = {} /\ sentPublish = {}
 /\ receipts = {} /\ checkpointLog = <<>>
 /\ online = Honest /\ hadCrash = FALSE

\* All nullifiers, exact intent and counter are one durable atomic action.
Reserve(v,t) ==
 /\ v \in online /\ Vote(v,t) \notin reserveIntent
 /\ t \notin Committed /\ Inputs(t) \cap Spent = {}
 /\ ReserveCount(v) < Budget
 /\ \A nf \in Inputs(t) : history[v][nf] \in {NoTx,t}
                            /\ owner[v][nf] \in {NoTx,t}
 /\ history' = [history EXCEPT ![v] =
                    [nf \in Nullifiers |-> IF nf \in Inputs(t) THEN t ELSE @ [nf]]]
 /\ reserveIntent' = reserveIntent \cup {Vote(v,t)}
 /\ data' = [data EXCEPT ![v] = @ \cup {t}]
 /\ UNCHANGED <<reserveOutbox, sentReserve, storedRC, owner, publishIntent,
                publishOutbox, sentPublish, receipts, checkpointLog, online, hadCrash>>

\* Sign/persist signature before it becomes sendable. Volatile computation
\* boundaries are expanded by CECDurable.tla, not assumed power-loss tested.
PersistReserveSignature(v,t) ==
 /\ v \in online /\ Vote(v,t) \in reserveIntent
 /\ Vote(v,t) \notin reserveOutbox
 /\ reserveOutbox' = reserveOutbox \cup {Vote(v,t)}
 /\ UNCHANGED <<history, reserveIntent, sentReserve, data, storedRC, owner,
                publishIntent, publishOutbox, sentPublish, receipts,
                checkpointLog, online, hadCrash>>
SendReserve(v,t) ==
 /\ v \in online /\ Vote(v,t) \in reserveOutbox
 /\ Vote(v,t) \notin sentReserve
 /\ sentReserve' = sentReserve \cup {Vote(v,t)}
 /\ UNCHANGED <<history, reserveIntent, reserveOutbox, data, storedRC, owner,
                publishIntent, publishOutbox, sentPublish, receipts,
                checkpointLog, online, hadCrash>>
ByzantineReserve(t) ==
 /\ Vote(VB,t) \notin sentReserve
 /\ sentReserve' = sentReserve \cup {Vote(VB,t)}
 /\ UNCHANGED <<history, reserveIntent, reserveOutbox, data, storedRC, owner,
                publishIntent, publishOutbox, sentPublish, receipts,
                checkpointLog, online, hadCrash>>

\* A valid RC supersedes partial history for publication, without editing it.
\* Certificate delivery is nondeterministic: withholding forever is permitted.
InstallRC(v,t,s) ==
 /\ v \in online /\ ValidRC(t,s) /\ storedRC[v][t] = {}
 /\ (Inputs(t) \cap Spent = {} \/ t \in Committed)
 /\ \A nf \in Inputs(t) : owner[v][nf] \in {NoTx,t}
 /\ data' = [data EXCEPT ![v] = @ \cup {t}]
 /\ storedRC' = [storedRC EXCEPT ![v][t] = s]
 /\ owner' = [owner EXCEPT ![v] =
                    [nf \in Nullifiers |-> IF nf \in Inputs(t) THEN t ELSE @ [nf]]]
 /\ publishIntent' = publishIntent \cup {Vote(v,t)}
 /\ UNCHANGED <<history, reserveIntent, reserveOutbox, sentReserve,
                publishOutbox, sentPublish, receipts, checkpointLog, online, hadCrash>>
PersistPublishSignature(v,t) ==
 /\ v \in online /\ Vote(v,t) \in publishIntent
 /\ Vote(v,t) \notin publishOutbox
 /\ publishOutbox' = publishOutbox \cup {Vote(v,t)}
 /\ UNCHANGED <<history, reserveIntent, reserveOutbox, sentReserve, data,
                storedRC, owner, publishIntent, sentPublish, receipts,
                checkpointLog, online, hadCrash>>
SendPublish(v,t) ==
 /\ v \in online /\ Vote(v,t) \in publishOutbox
 /\ Vote(v,t) \notin sentPublish
 /\ sentPublish' = sentPublish \cup {Vote(v,t)}
 /\ UNCHANGED <<history, reserveIntent, reserveOutbox, sentReserve, data,
                storedRC, owner, publishIntent, publishOutbox, receipts,
                checkpointLog, online, hadCrash>>
ByzantinePublish(t) ==
 /\ Vote(VB,t) \notin sentPublish
 /\ sentPublish' = sentPublish \cup {Vote(VB,t)}
 /\ UNCHANGED <<history, reserveIntent, reserveOutbox, sentReserve, data,
                storedRC, owner, publishIntent, publishOutbox, receipts,
                checkpointLog, online, hadCrash>>
LearnReceipt(t) ==
 /\ HasRC(t) /\ HasPC(t) /\ t \notin receipts
 /\ receipts' = receipts \cup {t}
 /\ UNCHANGED <<history, reserveIntent, reserveOutbox, sentReserve, data,
                storedRC, owner, publishIntent, publishOutbox, sentPublish,
                checkpointLog, online, hadCrash>>
Checkpoint(t) ==
 /\ CanCommit(t)
 /\ checkpointLog' = Append(checkpointLog,t)
 /\ UNCHANGED <<history, reserveIntent, reserveOutbox, sentReserve, data,
                storedRC, owner, publishIntent, publishOutbox, sentPublish,
                receipts, online, hadCrash>>
Crash(v) ==
 /\ EnableCrash /\ v \in online
 /\ online' = online \ {v} /\ hadCrash' = TRUE
 /\ UNCHANGED <<history, reserveIntent, reserveOutbox, sentReserve, data,
                storedRC, owner, publishIntent, publishOutbox, sentPublish,
                receipts, checkpointLog>>
Restart(v) ==
 /\ EnableCrash /\ v \in Honest \ online
 /\ online' = online \cup {v}
 /\ UNCHANGED <<history, reserveIntent, reserveOutbox, sentReserve, data,
                storedRC, owner, publishIntent, publishOutbox, sentPublish,
                receipts, checkpointLog, hadCrash>>
RetryOrTimeout == UNCHANGED vars

Next ==
 \/ \E v \in Honest, t \in Transactions : Reserve(v,t)
      \/ PersistReserveSignature(v,t) \/ SendReserve(v,t)
      \/ PersistPublishSignature(v,t) \/ SendPublish(v,t)
 \/ \E v \in Honest, t \in Transactions, s \in QuorumSets : InstallRC(v,t,s)
 \/ \E t \in Transactions : ByzantineReserve(t) \/ ByzantinePublish(t)
                             \/ LearnReceipt(t) \/ Checkpoint(t)
 \/ \E v \in Honest : Crash(v) \/ Restart(v)
 \/ RetryOrTimeout
Spec == Init /\ [][Next]_vars

TypeOK ==
 /\ history \in [Honest -> [Nullifiers -> Transactions \cup {NoTx}]]
 /\ owner \in [Honest -> [Nullifiers -> Transactions \cup {NoTx}]]
 /\ reserveIntent \subseteq Honest \X Transactions
 /\ reserveOutbox \subseteq Honest \X Transactions
 /\ sentReserve \subseteq Validators \X Transactions
 /\ publishIntent \subseteq Honest \X Transactions
 /\ publishOutbox \subseteq Honest \X Transactions
 /\ sentPublish \subseteq Validators \X Transactions
 /\ data \in [Honest -> SUBSET Transactions]
 /\ storedRC \in [Honest -> [Transactions -> SUBSET Validators]]
 /\ receipts \subseteq Transactions /\ Committed \subseteq Transactions
 /\ online \subseteq Honest /\ hadCrash \in BOOLEAN
NoConflictingRCs == \A t,u \in IssuedRCs : ~Conflict(t,u)
NoDoubleFinal == \A t,u \in Transactions :
                    (HasPC(t) /\ HasRC(t) /\ HasPC(u) /\ HasRC(u)) => ~Conflict(t,u)
AtomicHistory == \A v \in Honest, t \in Transactions :
     (Vote(v,t) \in reserveIntent) <=> (\A nf \in Inputs(t) : history[v][nf] = t)
NoHistoryOrphans == \A v \in Honest, nf \in Nullifiers :
     history[v][nf] # NoTx => Vote(v,history[v][nf]) \in reserveIntent
NoSendBeforePersist ==
 /\ reserveOutbox \subseteq reserveIntent
 /\ sentReserve \cap (Honest \X Transactions) \subseteq reserveOutbox
 /\ publishOutbox \subseteq publishIntent
 /\ sentPublish \cap (Honest \X Transactions) \subseteq publishOutbox
PublicationDurable == \A v \in Honest, t \in Transactions :
 Vote(v,t) \in publishIntent => (t \in data[v] /\ ValidRC(t,storedRC[v][t])
                  /\ (\A nf \in Inputs(t) : owner[v][nf] = t))
ReserveDurable == \A v \in Honest, t \in Transactions :
 Vote(v,t) \in reserveIntent => t \in data[v]
ReceiptAvailability == \A t \in Transactions : HasPC(t) =>
 Cardinality({v \in Honest : t \in data[v] /\ ValidRC(t,storedRC[v][t])}) >= Q-F
FinalNeverRevoked == \A t \in receipts, u \in Committed : ~Conflict(t,u)
CapacitySafe == Cardinality(IssuedRCs) <= ModelSlots
BudgetSafe == \A v \in Honest : ReserveCount(v) <= Budget
CheckpointUnique == Len(checkpointLog) = Cardinality(Committed)
CheckpointFits == Cardinality(Committed) <= ModelSlots
SubsetEquivalence == \A t \in Transactions, s1,s2 \in QuorumSets :
 (ValidRC(t,s1) /\ ValidRC(t,s2)) => PublishStatement(t,s1) = PublishStatement(t,s2)
HistoryMonotone == \A v \in Honest, nf \in Nullifiers :
 history[v][nf] # NoTx => history'[v][nf] = history[v][nf]
HistoryNeverRewritten == [][HistoryMonotone]_vars

\* Reachability oracles deliberately negate desired states. A TLC violation
\* of one of these names is a witness trace, not a passed safety invariant.
SupersessionReached == \E v \in Honest :
 history[v][A] = U /\ owner[v][A] = T /\ history[v][C] = U
\* U uses A,C; its other input C must stay reserved when T(A,B) wins.
NeverSupersession == ~SupersessionReached
NeverCheckpointPartialConflict == ~(T \in Committed /\
                         \E v \in Honest : history[v][A] = U)
NeverWithheldFinal == ~(HasRC(T) /\ HasPC(T) /\ T \notin receipts)
NeverSubsetVariants == ~(\E s1,s2 \in QuorumSets :
                       s1 # s2 /\ ValidRC(T,s1) /\ ValidRC(T,s2))
NeverRestartedVote == ~(hadCrash /\ online = Honest /\
                         \E v \in Honest : Vote(v,T) \in sentReserve)
NeverBudgetExhaustedPublish == ~(\E v \in Honest : ReserveCount(v) = Budget
                                             /\ history[v][A] = U
                                             /\ Vote(v,T) \in sentPublish)
NeverBudgetExhaustedReceiptCheckpoint ==
  ~(T \in receipts /\ T \in Committed
    /\ (\A v \in Honest : ReserveCount(v) = Budget)
    /\ (\E v \in Honest : history[v][A] = U))
\* All honest vote budgets/history are occupied on both conflicting attempts;
\* neither RC exists. Byzantine withholding and stuttering may persist forever.
NeverContentionStall == ~(~HasRC(T) /\ ~HasRC(U)
 /\ (\A v \in Honest : ReserveCount(v)=Budget)
 /\ (\E v \in Honest : history[v][A]=T)
 /\ (\E v \in Honest : history[v][A]=U))
=============================================================================
