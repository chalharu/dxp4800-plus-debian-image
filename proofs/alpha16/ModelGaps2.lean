-- Alpha.16 Appendix G H1-H3 models.
structure Group where
  delivered : Nat
  folded : Nat
  maxSeverity : Nat
deriving Repr
def report (g : Group) (severity : Nat) (expanded : Bool) : Group :=
  if severity > g.maxSeverity || expanded then
    { g with delivered := g.delivered + 1, maxSeverity := max g.maxSeverity severity }
  else
    { g with folded := g.folded + 1 }
theorem report_counted (g : Group) (s : Nat) (e : Bool) :
    (report g s e).delivered + (report g s e).folded
      = g.delivered + g.folded + 1 := by
  unfold report; split <;> simp <;> omega
def reportBad (g : Group) (_severity : Nat) : Group :=
  { g with folded := g.folded + 1 }
theorem bad_folds_escalation :
    (reportBad { delivered := 1, folded := 0, maxSeverity := 1 } 3).delivered = 1 := rfl
theorem good_passes_escalation :
    (report { delivered := 1, folded := 0, maxSeverity := 1 } 3 false).delivered = 2 := rfl

structure Chan where
  oldest : Nat
  next : Nat
  deliveredOldest : Bool
deriving Repr
def claimAny (c : Chan) (id : Nat) : Chan :=
  if id = c.oldest then { c with deliveredOldest := true } else c
def claimable (c : Chan) (id : Nat) : Bool := id == c.oldest
theorem only_oldest_claimable (c : Chan) (id : Nat) (h : claimable c id = true) :
    id = c.oldest := by simp [claimable] at h; exact h

structure App where
  contractOk : Bool
  convergedGen : Nat
deriving Repr
structure Conv where
  declGen : Nat
  a : App
  b : App
deriving Repr
def convergeApp (gen : Nat) (app : App) : App :=
  if app.contractOk then { app with convergedGen := gen } else app
def converge (c : Conv) : Conv :=
  { c with a := convergeApp c.declGen c.a, b := convergeApp c.declGen c.b }
def doneStrict (c : Conv) : Bool :=
  c.a.convergedGen == c.declGen && c.b.convergedGen == c.declGen
def doneLax (c : Conv) : Bool :=
  c.a.convergedGen == c.declGen
theorem lax_done_silent_success :
    doneLax (converge { declGen := 2, a := { contractOk := true, convergedGen := 1 }, b := { contractOk := false, convergedGen := 1 } }) = true := rfl
theorem strict_done_blocked :
    doneStrict (converge { declGen := 2, a := { contractOk := true, convergedGen := 1 }, b := { contractOk := false, convergedGen := 1 } }) = false := rfl
theorem strict_done_reachable :
    doneStrict (converge { declGen := 2, a := { contractOk := true, convergedGen := 1 }, b := { contractOk := true, convergedGen := 1 } }) = true := rfl
theorem partial_progress :
    (converge { declGen := 2, a := { contractOk := true, convergedGen := 1 }, b := { contractOk := false, convergedGen := 1 } }).a.convergedGen = 2 := rfl
