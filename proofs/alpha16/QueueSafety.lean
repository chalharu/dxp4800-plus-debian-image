-- Alpha.16 Queue safety: general (quantified) proofs for the two
-- acceptance properties: an acked/delivered message is never lost, and
-- two workers can never claim the same message concurrently.

inductive MsgState
  | spooled
  | claimed
  | delivered
  | dead
deriving DecidableEq, Repr

structure Msg where
  state : MsgState
  owner : Option Nat
  delivered : Bool
deriving DecidableEq, Repr

inductive Action
  | claim (who : Nat)
  | ack
  | retry
  | deadLetter
deriving DecidableEq, Repr

def claimStep (who : Nat) (m : Msg) : Option Msg :=
  match m.state, m.owner with
  | .spooled, none =>
      some { state := .claimed, owner := some who, delivered := m.delivered }
  | _, _ => none

def step (a : Action) (m : Msg) : Option Msg :=
  match a, m.state with
  | .claim who, .spooled => claimStep who m
  | .ack, .claimed =>
      some { state := .delivered, owner := none, delivered := true }
  | .retry, .claimed =>
      some { state := .spooled, owner := none, delivered := m.delivered }
  | .deadLetter, .claimed =>
      some { state := .dead, owner := none, delivered := m.delivered }
  | .ack, .delivered => some m
  | _, _ => none

def run (acts : List Action) (m : Msg) : Option Msg :=
  match acts with
  | [] => some m
  | a :: rest =>
      match step a m with
      | none => none
      | some m' => run rest m'

theorem delivered_preserved (m : Msg) (a : Action) (m' : Msg)
    (hstep : step a m = some m') (hdel : m.delivered = true) :
    m'.delivered = true := by
  cases a with
  | claim who =>
      cases m with
      | mk st ow dd =>
          cases st
          · cases ow with
            | none =>
                simp [step, claimStep] at hstep
                cases hstep
                exact hdel
            | some o => simp [step, claimStep] at hstep
          · simp [step] at hstep
          · simp [step] at hstep
          · simp [step] at hstep
  | ack =>
      cases m with
      | mk st ow dd =>
          cases st
          · simp [step] at hstep
          · simp [step] at hstep
            cases hstep
            simp
          · simp [step] at hstep
            cases hstep
            exact hdel
          · simp [step] at hstep
  | retry =>
      cases m with
      | mk st ow dd =>
          cases st
          · simp [step] at hstep
          · simp [step] at hstep
            cases hstep
            exact hdel
          · simp [step] at hstep
          · simp [step] at hstep
  | deadLetter =>
      cases m with
      | mk st ow dd =>
          cases st
          · simp [step] at hstep
          · simp [step] at hstep
            cases hstep
            exact hdel
          · simp [step] at hstep
          · simp [step] at hstep

theorem acked_never_lost (acts : List Action) (m m' : Msg)
    (hdel : m.delivered = true) (h : run acts m = some m') :
    m'.delivered = true := by
  induction acts generalizing m with
  | nil => cases h; exact hdel
  | cons a rest ih =>
      simp [run] at h
      cases hs : step a m with
      | none => simp [hs] at h
      | some m1 =>
          simp [hs] at h
          exact ih m1 (delivered_preserved m a m1 hs hdel) h

theorem claim_sets_owner (m : Msg) (who : Nat) (m' : Msg)
    (h : step (.claim who) m = some m') :
    m'.owner = some who := by
  cases m with
  | mk st ow dd =>
      cases st
      · cases ow with
        | none =>
            simp [step, claimStep] at h
            cases h
            rfl
        | some o => simp [step, claimStep] at h
      · simp [step] at h
      · simp [step] at h
      · simp [step] at h

theorem claim_exclusive (m : Msg) (who other : Nat) (m1 m2 : Msg)
    (h1 : step (.claim who) m = some m1)
    (h2 : step (.claim other) m1 = some m2) :
    False := by
  have howner : m1.owner = some who := claim_sets_owner m who m1 h1
  cases m1 with
  | mk st ow dd =>
      simp at howner
      cases st
      · cases ow with
        | none =>
            simp [step, claimStep] at h2
            simp at howner
        | some o =>
            simp [step, claimStep] at h2
      · simp [step] at h2
      · simp [step] at h2
      · simp [step] at h2

theorem no_double_claim_same_owner (m : Msg) (who : Nat) (m1 m2 : Msg)
    (h1 : step (.claim who) m = some m1)
    (h2 : step (.claim who) m1 = some m2) :
    False := by
  exact claim_exclusive m who who m1 m2 h1 h2
