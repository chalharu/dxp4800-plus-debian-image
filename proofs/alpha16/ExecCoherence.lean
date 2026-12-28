-- Exec coherence: why write → chmod → exec of a fresh script fails
-- ETXTBSY nondeterministically (NAS-38 CI flakes in
-- `bridge_dns_readback_parses_live_flag`).
--
-- Empirical evidence (observed, NOT proved here):
--   E1. strace of the failing test process (single thread, unique path):
--         openat(path, O_WRONLY|O_CREAT|O_TRUNC) = 19
--         close(19) = 0              -- write side fully complete
--         chmod(path, 0755) = 0
--         openat(/dev/null) = 19     -- fd reuse proves the close completed
--         clone3(CLONE_VM|CLONE_VFORK) = child   -- posix_spawn
--         child: execve(path) = ETXTBSY (Text file busy)
--       Same-thread program order, unique path, no other writer, yet the
--       exec-time check observes "busy".
--   E2. Discriminating experiments (flake reproduced in ALL of these):
--       tmpfs, overlayfs, xfs; with/without file cleanup; per-thread
--       dirs with rm/recreate; fsync before close; 5ms sleep before exec.
--       Pre-existing /bin/true never fails in 4000+ execs.
--   E3. Hit rate scales with machine contention (CI runners fail it
--       deterministically; quiet machines pass), never with anything the
--       test controls (path uniqueness, ordering, fsync, sleeps).
--
-- What IS proved here: IF the kernel-side exec check can observe a stale
-- "writer present" state after userspace close is complete — modelled as
-- a hidden kernel step `kDrain` that userspace can neither observe nor
-- schedule — THEN the identical userspace trace admits both verdicts,
-- and NO userspace-only trace discipline rules the failure out. The
-- strace (E1) is the witness that the no-drain schedule is realizable,
-- not a modelling artifact; E2 shows why candidate "fixes" (fsync,
-- sleeps, unique paths) cannot work. The model deliberately does NOT
-- name the kernel-internal mechanism: the nondeterminism result is
-- independent of it.
-- Consequence used by the product fix: only traces containing a
-- userspace write can observe `busy` (proved below), so tests that never
-- exec a freshly-written file (pure parse checks + pre-existing
-- binaries) are deterministic by construction.

inductive UAction
  | write
  | close
  | chmod
  | exec
deriving DecidableEq, Repr

inductive Verdict
  | ok
  | busy
deriving DecidableEq, Repr

-- `closed`: userspace has closed the writer.
-- `busy`: kernel-visible writer state consulted by the exec check.
-- Only the hidden kernel step clears `busy`, and only once closed.
structure State where
  closed : Bool
  busy : Bool
deriving DecidableEq, Repr

def init : State := { closed := false, busy := false }

inductive Action
  | u : UAction → Action
  | kDrain : Action
deriving DecidableEq, Repr

-- `none` = transition not enabled (a drain before close is meaningless).
def step : Action → State → Option (State × Option Verdict)
  | .u .write, _ => some ({ closed := false, busy := true }, none)
  | .u .close, s => some ({ s with closed := true }, none)
  | .u .chmod, s => some (s, none)
  | .kDrain, s => if s.closed then some ({ s with busy := false }, none) else none
  | .u .exec, s => some (s, some (if s.busy then .busy else .ok))

def runState : List Action → State → Option State
  | [], s => some s
  | a :: rest, s =>
    match step a s with
    | none => none
    | some (s', _) => runState rest s'

-- The run verdict is the verdict of the LAST step (none unless the run
-- ends in an exec, which is the only verdict-producing step).
def run : List Action → State → Option (State × Option Verdict)
  | [], s => some (s, none)
  | a :: rest, s =>
    match step a s with
    | none => none
    | some (s', v) =>
      match run rest s' with
      | none => none
      | some (s'', v') =>
        some (s'', match v' with | some _ => v' | none => v)

def erase : List Action → List UAction
  | [] => []
  | .u u :: rest => u :: erase rest
  | .kDrain :: rest => erase rest

-- Boolean write-membership with clean equations (avoids `decide`/`∈`
-- simp friction in the inductions below).
def hasWrite : List Action → Bool
  | [] => false
  | .u .write :: _ => true
  | _ :: rest => hasWrite rest

-- Nondeterminism, part 1: the same userspace trace admits both
-- verdicts. Run A drains before exec (the usual case); run B has no
-- drain scheduled (the E1 flake). Both project to the identical
-- userspace trace.
example : erase [.u .write, .u .close, .u .chmod, .kDrain, .u .exec]
    = [.write, .close, .chmod, .exec] := rfl

example : erase [.u .write, .u .close, .u .chmod, .u .exec]
    = [.write, .close, .chmod, .exec] := rfl

example : (run [.u .write, .u .close, .u .chmod, .kDrain, .u .exec] init).map
    (fun p => p.2) = some (some .ok) := rfl

example : (run [.u .write, .u .close, .u .chmod, .u .exec] init).map
    (fun p => p.2) = some (some .busy) := rfl

-- Core lemma: without a kernel drain, the final busy bit is exactly
-- "a userspace write occurred". Userspace steps alone can never clear
-- it, which is why E2's disciplines (ordering, fsync, sleeps, unique
-- paths — all userspace-side) cannot rule the failure out.
theorem runStateBusy : ∀ (r : List Action) (s : State),
    (∀ a ∈ r, a ≠ Action.kDrain) →
    (runState r s).map (fun p => p.busy) = some (hasWrite r || s.busy) := by
  intro r
  induction r with
  | nil => intro s _; rfl
  | cons a rest ih =>
    intro s h
    have hrest : ∀ x ∈ rest, x ≠ Action.kDrain :=
      fun x hx => h x (List.mem_cons_of_mem _ hx)
    cases a with
    | u u =>
      cases u with
      | write =>
        show (runState rest { closed := false, busy := true }).map _ = _
        rw [ih _ hrest]
        simp [hasWrite]
      | close =>
        show (runState rest { s with closed := true }).map _ = _
        rw [ih _ hrest]
        simp [hasWrite]
      | chmod =>
        show (runState rest s).map _ = _
        rw [ih _ hrest]
        simp [hasWrite]
      | exec =>
        show (runState rest s).map _ = _
        rw [ih _ hrest]
        simp [hasWrite]
    | kDrain => exact absurd rfl (h _ List.mem_cons_self)

-- One-step unfolding equations, used to drive the inductions below.
theorem runCons : ∀ (a : Action) (rest : List Action) (s : State),
    run (a :: rest) s = match step a s with
      | none => none
      | some (s1, v) =>
        match run rest s1 with
        | none => none
        | some (s2, v2) => some (s2, match v2 with | some _ => v2 | none => v) :=
  fun _ _ _ => rfl

theorem stateCons : ∀ (a : Action) (rest : List Action) (s : State),
    runState (a :: rest) s = match step a s with
      | none => none
      | some (s1, _) => runState rest s1 :=
  fun _ _ _ => rfl

-- The verdict of a run ending in `exec` is decided by the state built
-- by the prefix: the final step only reads the busy bit.
theorem runAppendExec : ∀ (pre : List Action) (s s' : State),
    runState pre s = some s' →
    (run (pre ++ [.u .exec]) s).map (fun p => p.2)
      = some (some (if s'.busy then .busy else .ok)) := by
  intro pre
  induction pre with
  | nil =>
    intro s s' h
    simp only [runState] at h
    cases h
    show (run [Action.u UAction.exec] s).map _ = _
    rw [runCons]
    simp [run, step]
  | cons a rest ih =>
    intro s s' h
    rw [stateCons] at h
    cases hstep : step a s with
    | none => simp [hstep] at h
    | some p =>
      obtain ⟨s1, v⟩ := p
      simp only [hstep] at h
      rw [show (a :: rest) ++ [.u .exec] = a :: (rest ++ [.u .exec]) from rfl]
      rw [runCons, hstep]
      have ihr := ih s1 s' h
      cases hrun : run (rest ++ [.u .exec]) s1 with
      | none => simp [hrun] at ihr
      | some q =>
        obtain ⟨s2, v2⟩ := q
        cases v2 with
        | some w =>
          simp only [hrun] at ihr ⊢
          exact ihr
        | none =>
          simp [hrun] at ihr ⊢

-- Membership implies the boolean scan: a separate induction so the
-- main theorems stay clean.
theorem hasWrite_of_mem : ∀ (r : List Action),
    (.u .write ∈ r) → hasWrite r = true := by
  intro r hw
  induction r with
  | nil => simp at hw
  | cons a rest ih =>
    cases a with
    | u u =>
      cases u with
      | write => rfl
      | close => simp only [hasWrite]; apply ih; simpa using hw
      | chmod => simp only [hasWrite]; apply ih; simpa using hw
      | exec => simp only [hasWrite]; apply ih; simpa using hw
    | kDrain => simp only [hasWrite]; apply ih; simpa using hw

-- Nondeterminism, part 2: userspace cannot rule the failure out. For
-- ANY drain-free userspace prefix containing a write, the schedule
-- with no kernel drain (always admissible — kernel scheduling is not
-- userspace's to command) ends busy. In particular, no userspace-only
-- discipline — ordering, unique paths, fsync, sleeps — changes this:
-- none of them can schedule (or forbid the absence of) `kDrain`.
theorem failureAdmissible : ∀ (pre : List Action),
    (∀ a ∈ pre, a ≠ Action.kDrain) →
    (.u .write ∈ pre) →
    (run (pre ++ [.u .exec]) init).map (fun p => p.2) = some (some .busy) := by
  intro pre hnd hw
  have hst : (runState pre init).map (fun p => p.busy) = some true := by
    have hbs := runStateBusy pre init hnd
    rw [hasWrite_of_mem pre hw] at hbs
    simpa using hbs
  -- The prefix builds a busy state; the trailing exec only reads it.
  cases hmid : runState pre init with
  | none => simp [hmid] at hst
  | some s' =>
    have happ := runAppendExec pre init s' hmid
    simp only [hmid] at hst
    simp at hst
    rw [hst] at happ
    simpa using happ

-- Non-writing, non-draining steps preserve the busy bit. Proved once,
-- reused in every case below.
theorem stepBusyKept : ∀ (a : Action) (s s1 : State) (w : Option Verdict),
    a ≠ .u .write → a ≠ .kDrain →
    step a s = some (s1, w) → s1.busy = s.busy := by
  intro a s s1 w hnw hnd h
  cases a with
  | u u =>
    cases u with
    | write => exact absurd rfl hnw
    | close =>
      simp only [step] at h
      have hfst := congrArg Prod.fst (Option.some_inj.mp h)
      dsimp only at hfst
      rw [← hfst]
    | chmod =>
      simp only [step] at h
      have hfst := congrArg Prod.fst (Option.some_inj.mp h)
      dsimp only at hfst
      rw [← hfst]
    | exec =>
      simp only [step] at h
      have hfst := congrArg Prod.fst (Option.some_inj.mp h)
      dsimp only at hfst
      rw [← hfst]
  | kDrain => exact absurd rfl hnd

-- Soundness of the fix direction: a `busy` verdict is only possible if
-- a userspace write is in the trace (or the start state was already
-- busy). Contrapositive: traces that never write — e.g. exec of a
-- pre-existing binary such as /bin/true — can never observe `busy`,
-- under any kernel schedule. This is why the product tests were
-- restructured to pure parse checks plus pre-existing binaries.
theorem busyNeedsWrite : ∀ (r : List Action) (s s' : State) (v : Option Verdict),
    run r s = some (s', v) → v = some .busy →
    (.u .write ∈ r) ∨ s.busy = true := by
  intro r
  induction r with
  | nil =>
    intro s s' v h hv
    simp only [run] at h
    obtain ⟨rfl, rfl⟩ := h
    simp at hv
  | cons a rest ih =>
    intro s s' v h hv
    rw [runCons] at h
    revert h
    cases hstep : step a s with
    | none =>
      intro h
      dsimp only at h
      cases h
    | some p =>
      obtain ⟨s1, w⟩ := p
      intro h
      dsimp only at h
      revert h
      cases hrun : run rest s1 with
      | none =>
        intro h
        dsimp only at h
        cases h
      | some q =>
        obtain ⟨s2, v2⟩ := q
        intro h
        simp at h
        obtain ⟨hS, hM⟩ := h
        subst hS
        cases v2 with
        | some w2 =>
          -- The verdict is the tail's: apply the IH to `rest`.
          simp only at hM
          have hv2 : (some w2 : Option Verdict) = some .busy := hM.trans hv
          cases a with
          | u u =>
            cases u with
            | write => exact Or.inl List.mem_cons_self
            | close =>
              have hrest := ih s1 s2 (some w2) hrun hv2
              cases hrest with
              | inl hm => exact Or.inl (List.mem_cons_of_mem _ hm)
              | inr hb =>
                have hkeep : s1.busy = s.busy :=
                  stepBusyKept (.u .close) s s1 w (by decide) (by decide) hstep
                rw [hkeep] at hb
                exact Or.inr hb
            | chmod =>
              have hrest := ih s1 s2 (some w2) hrun hv2
              cases hrest with
              | inl hm => exact Or.inl (List.mem_cons_of_mem _ hm)
              | inr hb =>
                have hkeep : s1.busy = s.busy :=
                  stepBusyKept (.u .chmod) s s1 w (by decide) (by decide) hstep
                rw [hkeep] at hb
                exact Or.inr hb
            | exec =>
              have hrest := ih s1 s2 (some w2) hrun hv2
              cases hrest with
              | inl hm => exact Or.inl (List.mem_cons_of_mem _ hm)
              | inr hb =>
                have hkeep : s1.busy = s.busy :=
                  stepBusyKept (.u .exec) s s1 w (by decide) (by decide) hstep
                rw [hkeep] at hb
                exact Or.inr hb
          | kDrain =>
            have hrest := ih s1 s2 (some w2) hrun hv2
            cases hrest with
            | inl hm => exact Or.inl (List.mem_cons_of_mem _ hm)
            | inr hb =>
              -- A drain clears busy; `hb` contradicts the cleared bit.
              have hclear : s1.busy = false := by
                have h2 := hstep
                simp only [step] at h2
                split at h2
                · next hc =>
                  have hfst := congrArg Prod.fst (Option.some_inj.mp h2)
                  dsimp only at hfst
                  rw [← hfst]
                · next hc => simp at h2
              rw [hclear] at hb
              simp at hb
        | none =>
          -- The verdict is the head step's own: only `exec` on a busy
          -- state produces `some .busy`.
          simp only at hM
          have hvw : w = some .busy := hM.trans hv
          cases a with
          | u u =>
            cases u with
            | write => exact Or.inl List.mem_cons_self
            | close => simp [step] at hstep; simp_all
            | chmod => simp [step] at hstep; simp_all
            | exec =>
              simp only [step] at hstep
              have hw2 : (some (if s.busy then Verdict.busy else Verdict.ok)) = w :=
                congrArg Prod.snd (Option.some_inj.mp hstep)
              rw [hvw] at hw2
              simp at hw2
              exact Or.inr hw2
          | kDrain => simp [step] at hstep; simp_all
