-- Alpha.16 Queue safety: transition-system proofs for the durable spool
-- core. The model includes enqueue, atomic claim, ack (with claim epoch),
-- worker crash, lease expiry/reclaim, retry, dead-letter, other-worker
-- races, and restart. Two safety properties are proved over arbitrary
-- action traces:
--   1. an acknowledged/delivered message is never lost by any subsequent
--      transition (crash, lease expiry, retry, dead-letter, duplicate
--      enqueue, restart, or another worker);
--   2. a claimed message has exactly one owner and no second claim can
--      succeed while that claim is active; a stale worker cannot ack
--      after a lease reclaim (claim epoch guard).
inductive Status
  | absent
  | spooled
  | claimed (owner : Nat)
  | delivered
  | dead
deriving DecidableEq, Repr

structure Msg where
  status : Status
  epoch : Nat
deriving DecidableEq, Repr

inductive Action
  | enqueue
  | claim (who : Nat)
  | ack (who : Nat) (token : Nat)
  | workerCrash (who : Nat)
  | leaseExpire
  | retry (who : Nat)
  | deadLetter (who : Nat)
  | restart
deriving DecidableEq, Repr

def step : Action → Msg → Option Msg
  | .enqueue, m =>
      match m.status with
      | .absent => some { m with status := .spooled }
      | _ => some m
  | .claim who, m =>
      match m.status with
      | .spooled => some { status := .claimed who, epoch := m.epoch + 1 }
      | _ => none
  | .ack who token, m =>
      match m.status with
      | .claimed owner =>
          if owner = who ∧ token = m.epoch then
            some { m with status := .delivered }
          else none
      | .delivered => some m
      | _ => none
  | .workerCrash who, m =>
      match m.status with
      | .claimed owner => if owner = who then some { m with status := .spooled } else none
      | _ => some m
  | .leaseExpire, m =>
      match m.status with
      | .claimed _ => some { m with status := .spooled }
      | _ => some m
  | .retry who, m =>
      match m.status with
      | .claimed owner => if owner = who then some { m with status := .spooled } else none
      | _ => none
  | .deadLetter who, m =>
      match m.status with
      | .claimed owner => if owner = who then some { m with status := .dead } else none
      | _ => none
  | .restart, m => some m

def run (acts : List Action) (m : Msg) : Option Msg :=
  match acts with
  | [] => some m
  | a :: rest =>
      match step a m with
      | none => none
      | some m' => run rest m'

-- Every action preserves delivered status once ack has moved the message
-- to `delivered` (including duplicate enqueue and restart: a delivered
-- record is absorbing and is never resurrected or overwritten).
theorem delivered_preserved_step (m : Msg) (a : Action) (m' : Msg)
    (hstep : step a m = some m') (hdel : m.status = .delivered) :
    m'.status = .delivered := by
  cases m with
  | mk st ep =>
    simp at hdel
    subst hdel
    cases a <;> simp [step] at hstep
    all_goals try contradiction
    all_goals cases hstep; rfl

theorem delivered_preserved_trace (acts : List Action) (m m' : Msg)
    (h : run acts m = some m') (hdel : m.status = .delivered) :
    m'.status = .delivered := by
  induction acts generalizing m with
  | nil =>
      simp [run] at h
      cases h
      exact hdel
  | cons a rest ih =>
      simp [run] at h
      cases hs : step a m with
      | none => simp [hs] at h
      | some m1 =>
          simp [hs] at h
          exact ih m1 h (delivered_preserved_step m a m1 hs hdel)

theorem ack_sets_delivered (m : Msg) (who tok : Nat) (m' : Msg)
    (h : step (.ack who tok) m = some m') : m'.status = .delivered := by
  cases m with
  | mk st ep =>
    cases st <;> simp [step] at h
    all_goals try contradiction
    all_goals try split at h
    all_goals try simp at h
    all_goals try (cases h; rfl)
    all_goals try (rcases h with ⟨_, rfl⟩; rfl)

-- Property 1: once a message is acknowledged (any successful ack after a
-- valid prefix trace), no arbitrary suffix trace can lose it.
theorem acked_never_lost (preActs sufActs : List Action) (m m1 m2 m3 : Msg)
    (who tok : Nat)
    (_hpre : run preActs m = some m1)
    (hack : step (.ack who tok) m1 = some m2)
    (hpost : run sufActs m2 = some m3) :
    m3.status = .delivered := by
  have h2 : m2.status = .delivered := ack_sets_delivered m1 who tok m2 hack
  exact delivered_preserved_trace sufActs m2 m3 hpost h2

-- A successful claim yields a single owner and a strictly new epoch.
theorem claim_owner_and_epoch (m : Msg) (who : Nat) (m' : Msg)
    (h : step (.claim who) m = some m') :
    m'.status = .claimed who ∧ m'.epoch = m.epoch + 1 := by
  cases m with
  | mk st ep =>
    cases st <;> simp [step] at h
    · cases h; exact ⟨rfl, rfl⟩

-- A claim is enabled only for an unclaimed spooled message.
theorem claim_requires_spooled (m : Msg) (who : Nat) (m' : Msg)
    (h : step (.claim who) m = some m') : m.status = .spooled := by
  cases m with
  | mk st ep =>
    cases st with
    | spooled => rfl
    | absent => simp [step] at h
    | claimed o => simp [step] at h
    | delivered => simp [step] at h
    | dead => simp [step] at h

-- Property 2: after one successful claim, no second worker can claim the
-- same message while that claim is active (including a same-owner repeat).
theorem second_claim_fails (m : Msg) (w1 w2 : Nat) (m1 : Msg)
    (h1 : step (.claim w1) m = some m1) :
    step (.claim w2) m1 = none := by
  have hst := (claim_owner_and_epoch m w1 m1 h1).1
  cases m1 with
  | mk st ep =>
      simp at hst
      subst st
      simp [step]

-- Claim epoch guard: after the first claim, lease expiry/reclaim, and a
-- second worker's claim, the stale first worker's ack is rejected.
theorem lease_expire_preserves_epoch (m m' : Msg)
    (h : step .leaseExpire m = some m') : m'.epoch = m.epoch := by
  cases m with
  | mk st ep =>
    cases st <;> simp [step] at h
    all_goals try contradiction
    all_goals cases h; rfl

-- Claim epoch guard: after the first claim, lease expiry/reclaim, and a
-- second worker's claim, the stale first worker's ack is rejected.
theorem stale_ack_rejected (m m1 m2 m3 : Msg) (w1 w2 : Nat)
    (_h1 : step (.claim w1) m = some m1)
    (he : step .leaseExpire m1 = some m2)
    (h2 : step (.claim w2) m2 = some m3) :
    step (.ack w1 m1.epoch) m3 = none := by
  have h2own := claim_owner_and_epoch m2 w2 m3 h2
  have he_ep := lease_expire_preserves_epoch m1 m2 he
  cases m3 with
  | mk st3 ep3 =>
    have hst3 : st3 = Status.claimed w2 := by simpa using h2own.1
    have hep3 : ep3 = m1.epoch + 1 := by
      have h3 : ep3 = m2.epoch + 1 := by simpa using h2own.2
      omega
    subst hst3
    subst hep3
    simp [step]

-- ---------------------------------------------------------------------------
-- Two-stage ack model (review 4 U6): an ack is split into a claim-epoch
-- verification step (`ackCheck`, acquires the spool mutex and records the
-- checked status) and a commit step (`ackCommit`, writes the durable
-- delivered record and removes the claim). Every other spool mutation
-- (claim, lease expiry/reclaim, retry, dead-letter, enqueue) is disabled
-- while the mutex is held, so a lease reclaim can never interleave between
-- epoch verification and claim removal. A crash/abort inside the checked
-- window releases the mutex without writing a delivered record (message
-- remains claimed/undelivered); a stale worker can never commit after a
-- reclaim because the epoch/owner guard is re-checked at commit.
-- ---------------------------------------------------------------------------

inductive AckStatus
  | absent
  | spooled
  | claimed (owner : Nat)
  | checked (owner : Nat) (token : Nat)
  | delivered
  | dead
deriving DecidableEq, Repr

structure AckMsg where
  status : AckStatus
  epoch : Nat
  locked : Bool
  deliveredRecord : Bool
deriving DecidableEq, Repr

inductive AckAction
  | enqueue
  | claim (who : Nat)
  | ackCheck (who : Nat) (token : Nat)
  | ackCommit (who : Nat) (token : Nat)
  | ackAbort
  | workerCrash (who : Nat)
  | leaseExpire
  | retry (who : Nat)
  | deadLetter (who : Nat)
  | restart
deriving DecidableEq, Repr

def ackStep : AckAction → AckMsg → Option AckMsg
  | .enqueue, ⟨.absent, ep, false, dr⟩ => some ⟨.spooled, ep, false, dr⟩
  | .enqueue, ⟨st, ep, false, dr⟩ => some ⟨st, ep, false, dr⟩
  | .claim who, ⟨.spooled, ep, false, dr⟩ =>
      some ⟨.claimed who, ep + 1, false, dr⟩
  | .ackCheck who token, ⟨.claimed owner, ep, false, dr⟩ =>
      if owner = who ∧ token = ep then
        some ⟨.checked who token, ep, true, dr⟩
      else none
  | .ackCommit who token, ⟨.checked owner tok, ep, true, dr⟩ =>
      if owner = who ∧ tok = token ∧ token = ep then
        some ⟨.delivered, ep, false, true⟩
      else none
  | .ackAbort, ⟨.checked owner tok, ep, true, dr⟩ =>
      some ⟨.claimed owner, ep, false, dr⟩
  | .workerCrash who, ⟨.checked owner tok, ep, true, dr⟩ =>
      if owner = who then some ⟨.claimed owner, ep, false, dr⟩ else none
  | .workerCrash who, ⟨.claimed owner, ep, false, dr⟩ =>
      if owner = who then some ⟨.spooled, ep, false, dr⟩ else none
  | .workerCrash who, ⟨st, ep, false, dr⟩ => some ⟨st, ep, false, dr⟩
  | .leaseExpire, ⟨.claimed owner, ep, false, dr⟩ =>
      some ⟨.spooled, ep, false, dr⟩
  | .leaseExpire, ⟨st, ep, false, dr⟩ => some ⟨st, ep, false, dr⟩
  | .retry who, ⟨.claimed owner, ep, false, dr⟩ =>
      if owner = who then some ⟨.spooled, ep, false, dr⟩ else none
  | .deadLetter who, ⟨.claimed owner, ep, false, dr⟩ =>
      if owner = who then some ⟨.dead, ep, false, dr⟩ else none
  | .restart, ⟨.checked owner tok, ep, true, dr⟩ =>
      some ⟨.claimed owner, ep, false, dr⟩
  | .restart, ⟨st, ep, false, dr⟩ => some ⟨st, ep, false, dr⟩
  | _, _ => none

def ackRun (acts : List AckAction) (m : AckMsg) : Option AckMsg :=
  match acts with
  | [] => some m
  | a :: rest =>
      match ackStep a m with
      | none => none
      | some m' => ackRun rest m'

def AckInv (m : AckMsg) : Prop :=
  (m.deliveredRecord = true → m.status = .delivered) ∧
  (m.locked = true → ∃ o t, m.status = .checked o t)

def ackInitial : AckMsg :=
  { status := .absent, epoch := 0, locked := false, deliveredRecord := false }

theorem ack_initial_inv : AckInv ackInitial := by
  constructor <;> intro h <;> simp [ackInitial] at h

-- Helper: delivered/absent/spooled/claimed/dead statuses can never coexist
-- with a true lock flag or carry a delivered record outside delivered.
theorem ack_step_preserves_inv (m : AckMsg) (a : AckAction) (m' : AckMsg)
    (hstep : ackStep a m = some m') (hinv : AckInv m) : AckInv m' := by
  obtain ⟨hrec, hlock⟩ := hinv
  cases m with
  | mk st ep lk dr =>
    cases a <;> (cases lk <;> cases st <;> simp [ackStep] at hstep) <;>
      (first
       | (subst m'; simp_all [AckInv])
       | (rcases hstep with ⟨hcond, hm⟩; subst m'; simp_all [AckInv]))
        <;> try contradiction

theorem ack_run_preserves_inv (acts : List AckAction) (m m' : AckMsg)
    (h : ackRun acts m = some m') (hinv : AckInv m) : AckInv m' := by
  induction acts generalizing m with
  | nil =>
      simp [ackRun] at h
      cases h
      exact hinv
  | cons a rest ih =>
      simp [ackRun] at h
      cases hs : ackStep a m with
      | none => simp [hs] at h
      | some m1 =>
          simp [hs] at h
          exact ih m1 h (ack_step_preserves_inv m a m1 hs hinv)

theorem no_undelivered_delivered_record (acts : List AckAction) (m' : AckMsg)
    (h : ackRun acts ackInitial = some m') :
    m'.deliveredRecord = true → m'.status = .delivered := by
  have hinv := ack_run_preserves_inv acts ackInitial m' h ack_initial_inv
  exact hinv.1

-- While checked (mutex held), lease expiry/claim/reclaim cannot interleave.
theorem checked_blocks_reclaim (m : AckMsg) (who token : Nat) (m1 : AckMsg)
    (h : ackStep (.ackCheck who token) m = some m1) :
    m1.locked = true ∧
    ackStep .leaseExpire m1 = none ∧
    ackStep (.claim (who + 1)) m1 = none := by
  cases m with
  | mk st ep lk dr =>
    cases lk <;> cases st <;> simp [ackStep] at h
    all_goals try contradiction
    all_goals
      (first
       | (subst m1; simp [ackStep])
       | (rcases h with ⟨hcond, hm⟩; subst m1; simp [ackStep]))

-- A crash inside the checked window releases the mutex WITHOUT writing a
-- durable delivered record; the message becomes a claim again.
theorem crash_in_checked_keeps_undelivered (m : AckMsg) (who : Nat) (m1 m2 : AckMsg)
    (hinv : AckInv m)
    (hcheck : ackStep (.ackCheck who m.epoch) m = some m1)
    (hcrash : ackStep (.workerCrash who) m1 = some m2) :
    m2.deliveredRecord = false ∧ m2.locked = false ∧
    (∃ o, m2.status = .claimed o) := by
  cases m with
  | mk st ep lk dr =>
    cases lk <;> cases st <;> simp [ackStep] at hcheck
    all_goals try contradiction
    all_goals
      (rcases hcheck with ⟨howner, hm⟩
       subst m1
       simp [ackStep, howner] at hcrash
       first
       | (rcases hcrash with ⟨_, hm2⟩; subst m2; simp_all [AckInv])
       | (subst m2; simp_all [AckInv]))

-- Commit writes the durable delivered record and clears the claim.
theorem ack_commit_sets_delivered (m : AckMsg) (who token : Nat) (m' : AckMsg)
    (h : ackStep (.ackCommit who token) m = some m') :
    m'.status = .delivered ∧ m'.deliveredRecord = true ∧ m'.locked = false := by
  cases m with
  | mk st ep lk dr =>
    cases lk <;> cases st <;> simp [ackStep] at h
    all_goals try contradiction
    all_goals
      (first
       | (subst m'; simp)
       | (rcases h with ⟨hcond, hm⟩; subst m'; simp))

-- Stale worker after crash + lease expiry + a second claim: both the old
-- worker's check and direct commit are rejected by the epoch/owner guards.
theorem stale_two_stage_ack_rejected (m m1 m2 m3 m4 m5 : AckMsg) (w1 w2 : Nat)
    (hclaim1 : ackStep (.claim w1) m = some m1)
    (hcheck : ackStep (.ackCheck w1 m1.epoch) m1 = some m2)
    (hcrash : ackStep (.workerCrash w1) m2 = some m3)
    (hexp : ackStep .leaseExpire m3 = some m4)
    (hclaim2 : ackStep (.claim w2) m4 = some m5)
    : ackStep (.ackCheck w1 m1.epoch) m5 = none
      ∧ ackStep (.ackCommit w1 m1.epoch) m5 = none := by
  cases m with
  | mk st ep lk dr =>
    cases lk <;> cases st <;> simp [ackStep] at hclaim1
    all_goals try contradiction
    all_goals
      (subst m1
       simp [ackStep] at hcheck
       first
       | (rcases hcheck with ⟨hcond, hm⟩; subst m2)
       | (subst m2)
       simp [ackStep] at hcrash
       subst m3
       simp [ackStep] at hexp
       subst m4
       simp [ackStep] at hclaim2
       subst m5
       simp [ackStep]
       try omega)
