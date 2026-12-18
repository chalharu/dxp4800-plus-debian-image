-- Alpha.16 Appendix G1-G5 models (from operator design appendix).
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

structure Ds where
  poolOk : Bool
  keyLoaded : Bool
  zvolInUse : Bool
  appRunning : Bool
deriving Repr
def canApply (d : Ds) : Bool := d.poolOk && d.keyLoaded
def canShrinkZvol (d : Ds) : Bool := !d.zvolInUse
def canRename (d : Ds) : Bool := !d.appRunning
theorem degraded_pool_blocks : canApply { poolOk := false, keyLoaded := true, zvolInUse := false, appRunning := false } = false := rfl
theorem missing_key_blocks : canApply { poolOk := true, keyLoaded := false, zvolInUse := false, appRunning := false } = false := rfl
theorem inuse_zvol_blocks_shrink : canShrinkZvol { poolOk := true, keyLoaded := true, zvolInUse := true, appRunning := false } = false := rfl
theorem running_app_blocks_rename : canRename { poolOk := true, keyLoaded := true, zvolInUse := false, appRunning := true } = false := rfl

inductive Gen | old | new deriving DecidableEq, Repr
structure Entry where
  points : Gen
  oldAlive : Bool
  newReady : Bool
deriving Repr
def switchSafe (e : Entry) : Entry :=
  if e.newReady then { e with points := .new } else e
def switchUnsafe (e : Entry) : Entry :=
  { e with points := .new, oldAlive := false }
def entryLive (e : Entry) : Bool :=
  match e.points with | .old => e.oldAlive | .new => e.newReady
theorem unsafe_switch_kills_entry :
    entryLive (switchUnsafe { points := .old, oldAlive := true, newReady := false }) = false := rfl
theorem safe_switch_keeps_entry :
    entryLive (switchSafe { points := .old, oldAlive := true, newReady := false }) = true := rfl
theorem safe_switch_moves_when_ready :
    (switchSafe { points := .old, oldAlive := true, newReady := true }).points = .new := rfl

structure Boot where
  debianFirst : Bool
  regenLast : Bool
deriving Repr
def repair (b : Boot) : Boot :=
  if b.debianFirst && b.regenLast then { b with debianFirst := false } else b
theorem repair_works_under_premise :
    (repair { debianFirst := true, regenLast := true }).debianFirst = false := rfl
theorem repair_noop_without_premise :
    (repair { debianFirst := true, regenLast := false }).debianFirst = true := rfl
