import Aeneas
/-! External types used by queue.rs and wire.rs. The signatures come from the Aeneas template, the definitions are written by hand.
`opaque` types carry no information. -/
open Aeneas Aeneas.Std Result ControlFlow Error
set_option linter.dupNamespace false
set_option linter.hashCommand false
set_option linter.unusedVariables false
set_option linter.style.whitespace false
set_option linter.style.setOption false
set_option linter.style.longLine false
set_option linter.internalConstructors false

set_option maxHeartbeats 1000000

set_option maxRecDepth 2048

/-- `core::ptr::non_null::NonNull` -/
opaque core.ptr.non_null.NonNull (T : Type _) : Type

/-- `alloc::rcs::arc::Arc` -/
@[reducible] def alloc.rcs.arc.Arc (T : Type _) : Type _ := T

/-- `blake2b_simd::Params` -/
structure blake2b_simd.Params where
  len : Std.Usize
  pers : List Std.U8

/-- `blake2b_simd::State` -/
structure blake2b_simd.State where
  params : blake2b_simd.Params
  data : List Std.U8

/-- `blake2b_simd::Hash` -/
@[reducible] def blake2b_simd.Hash : Type := Slice Std.U8

/-- `foldhash::fast::FoldHasher` -/
opaque foldhash.fast.FoldHasher : Type

/-- `foldhash::fast::RandomState` -/
opaque foldhash.fast.RandomState : Type

/-- `hashbrown::raw::alloc::inner::Global` -/
opaque hashbrown.raw.alloc.inner.Global : Type

/-- `hashbrown::set::HashSet` -/
@[reducible] def hashbrown.set.HashSet (T : Type _) (S : Type _) (A : Type _) : Type _ := List T

/-- `kaspa_hashes::Hash` -/
@[reducible] def kaspa_hashes.Hash : Type := Array Std.U8 32#usize

/-- `kaspa_hashes::hashers::QuHashRoot`: the bytes written so far -/
@[reducible] def kaspa_hashes.hashers.QuHashRoot : Type := List Std.U8

/-- `zerocopy::byteorder::Order` -/
opaque zerocopy.byteorder.Order : Type

/-- `zerocopy::byteorder::LittleEndian` -/
opaque zerocopy.byteorder.LittleEndian : Type

/-- `zerocopy::byteorder::U64`: the integer it holds. Its eight bytes are part of the contracts in `FunsExternal.lean`. -/
@[reducible] def zerocopy.byteorder.U64 (O : Type _) : Type := Std.U64

