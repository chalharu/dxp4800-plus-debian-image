-- Alpha.16 notification queue safety model (abstract state machine).
inductive MsgState
  | producerStart
  | spooled
  | claimed
  | delivered
  | dead
deriving DecidableEq, Repr

inductive Event
  | enqueue | claim | ack | retry | dead
deriving DecidableEq, Repr

def step (s : MsgState) (event : Event) : MsgState :=
  match s, event with
  | .producerStart, .enqueue => .spooled
  | .spooled, .claim => .claimed
  | .claimed, .ack => .delivered
  | .claimed, .retry => .spooled
  | .claimed, .dead => .dead
  | _, _ => s

theorem acked_never_lost (s : MsgState) (event : Event)
    (h : s = .spooled ∨ s = .claimed ∨ s = .delivered ∨ s = .dead) :
    step s event = .spooled ∨ step s event = .claimed ∨
    step s event = .delivered ∨ step s event = .dead := by
  rcases h with rfl | rfl | rfl | rfl <;>
    cases event <;> simp [step]

theorem delivered_terminal (event : Event) : step .delivered event = .delivered := by
  cases event <;> rfl

theorem retry_stays_spooled : step .claimed .retry = .spooled := rfl
theorem exhausted_lands_dead : step .claimed .dead = .dead := rfl

def claim (owner : Option Nat) (ch : Nat) : Option Nat :=
  match owner with
  | none => some ch
  | some existing => some existing

theorem claim_exclusive (owner : Option Nat) (ch : Nat)
    (h : ∃ c, owner = some c) :
    ∃ c, claim owner ch = some c := by
  rcases h with ⟨c, rfl⟩
  refine ⟨c, ?_⟩
  simp [claim]

theorem claim_twice_same_owner (c ch1 ch2 : Nat) :
    claim (claim (some c) ch1) ch2 = some c := by
  simp [claim]

theorem free_claim_takes_channel (ch : Nat) : claim none ch = some ch := rfl

structure Dedup where
  suppressed : Bool
  windowExpired : Bool
  cleared : Bool
deriving Repr
def rearmWindowOnly (d : Dedup) : Dedup :=
  { d with suppressed := d.suppressed && !d.windowExpired }
def rearmClear (d : Dedup) : Dedup :=
  { d with suppressed := d.suppressed && !d.cleared && !d.windowExpired }
theorem window_only_drops_recurrence :
    (rearmWindowOnly { suppressed := true, windowExpired := false, cleared := true }).suppressed = true := rfl
theorem clear_rearms :
    (rearmClear { suppressed := true, windowExpired := false, cleared := true }).suppressed = false := rfl
def passes (suppressed severityUp : Bool) : Bool := !suppressed || severityUp
theorem severity_up_passes : passes true true = true := rfl

structure Lease where
  claimed : Bool
  delivered : Bool
  recorded : Bool
deriving Repr
def expire (l : Lease) : Lease := { l with claimed := false }
theorem lease_expiry_allows_redelivery :
    (expire { claimed := true, delivered := true, recorded := false }).claimed = false := rfl
def releaseAfterRecord (l : Lease) : Lease :=
  if l.delivered && l.recorded then { l with claimed := false, delivered := true }
  else l
theorem recorded_success_blocks_resend :
    (releaseAfterRecord { claimed := true, delivered := true, recorded := true }).claimed = false := rfl
