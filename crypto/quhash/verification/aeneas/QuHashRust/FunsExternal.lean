import Aeneas
import QuHashRust.Types
/-! External functions used by queue.rs and wire.rs. The signatures come from the Aeneas template, the definitions are written by hand.
`opaque` functions carry no information. -/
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
open kaspa_quhash

/-- BLAKE2b with an output length and a personalization: an arbitrary function. -/
opaque blake2b (len : Std.Usize) (personal data : List Std.U8) : { s : Slice Std.U8 // s.val.length = len.val } :=
  ⟨Slice.from (List.replicate len.val 0#u8) (by simp; scalar_tac), by simp⟩

/-- `Vec::retain`: keep the elements on which the closure returns true, in order. -/
def retainList {T F : Type _} (inst : core.ops.function.FnMut F T Bool) : List T → F → Result (List T)
  | [], _ => ok []
  | x :: l, f => do
    let (b, f) ← inst.call_mut f x
    let r ← retainList inst l f
    ok (if b then x :: r else r)

/-- Is there an element equal to `x`, with the equality of the Rust type? -/
def elemM {T : Type _} (eq : T → T → Result Bool) (x : T) : List T → Result Bool
  | [] => ok false
  | y :: l => do
    let b ← eq x y
    if b then ok true else elemM eq x l

/-- Remove the element equal to `x`, if any. -/
def removeM {Q T : Type _} (eq : Q → T → Result Bool) (x : Q) : List T → Result (Bool × List T)
  | [] => ok (false, [])
  | y :: l => do
    let e ← eq x y
    if e then ok (true, l) else do
      let (b, r) ← removeM eq x l
      ok (b, y :: r)

instance {α : Type _} : Inhabited (Result α) := ⟨.div⟩

/-- `core::array::{impl core::hash::Hash for [T; N]}::hash` -/
opaque Array.Insts.CoreHashHash.hash
  {T : Type _} {H : Type _} {N : Std.Usize} (hashHashInst : core.hash.Hash T)
  (hashHasherInst : core.hash.Hasher H) :
  Array T N → H → Result H

/-- `core::hash::impls::{impl core::hash::Hash for u8}::hash` -/
opaque U8.Insts.CoreHashHash.hash
  {H : Type _} (HasherInst : core.hash.Hasher H) : Std.U8 → H → Result H

/-- `core::iter::traits::iterator::Iterator::map` -/
opaque core.iter.traits.iterator.Iterator.map.default
  {Self : Type _} {B : Type _} {F : Type _} {Clause0_Item : Type _}
  (IteratorInst : core.iter.traits.iterator.Iterator Self Clause0_Item)
  (opsfunctionFnMutFTupleClause0_ItemBInst : core.ops.function.FnMut F
  Clause0_Item B) :
  Self → F → Result (core.iter.adapters.map.Map Self F)

/-- `core::iter::adapters::map::{impl core::iter::traits::iterator::Iterator<B> for core::iter::adapters::map::Map<I, F>}::next` -/
opaque core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator.next
  {B : Type _} {I : Type _} {F : Type _} {Clause0_Item : Type _}
  (traitsiteratorIteratorInst : core.iter.traits.iterator.Iterator I
  Clause0_Item) (opsfunctionFnMutFTupleClause0_ItemBInst :
  core.ops.function.FnMut F Clause0_Item B) :
  core.iter.adapters.map.Map I F → Result ((Option B) ×
    (core.iter.adapters.map.Map I F))

/-- `core::num::{u64}::strict_add` -/
def core.num.U64.strict_add
  (x y : Std.U64) : Result Std.U64 :=
  x + y

/-- `core::num::{u64}::strict_sub` -/
def core.num.U64.strict_sub
  (x y : Std.U64) : Result Std.U64 :=
  x - y

/-- `core::num::{usize}::next_power_of_two` -/
def core.num.Usize.next_power_of_two
  (n : Std.Usize) : Result Std.Usize :=
  UScalar.tryMk .Usize (if n.val ≤ 1 then 1 else 2 ^ (Nat.log2 (n.val - 1) + 1))

/-- `core::option::{core::option::Option<T>}::insert` -/
def core.option.Option.insert
  {T : Type _} (_ : Option T) (x : T) : Result (T × (T → Option T)) :=
  ok (x, some)

/-- `core::option::{impl core::ops::try_trait::Try for core::option::Option<T>}::branch` -/
def core.option.Option.Insts.CoreOpsTry_traitTry.branch
  {T : Type _} (o : Option T) : Result (core.ops.control_flow.ControlFlow (Option Never) T) :=
  match o with
  | some v => ok (.Continue v)
  | none => ok (.Break none)

/-- `core::option::{impl core::ops::try_trait::FromResidual<core::option::Option<!>> for core::option::Option<T>}::from_residual` -/
def core.option.Option.Insts.CoreOpsTry_traitFromResidualOptionNever.from_residual
  (T : Type _) (_ : Option Never) : Result (Option T) :=
  ok none

/-- `alloc::rcs::arc::{impl core::ops::deref::Deref<T> for alloc::rcs::arc::Arc<T>}::deref` -/
def alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref
  {T : Type _} (A : Type _) (x : alloc.rcs.arc.Arc T) : Result T :=
  ok x

/-- `alloc::vec::{alloc::vec::Vec<T>}::retain` -/
def alloc.vec.Vec.retain
  {T : Type _} (A : Type _) {F : Type _} (inst : core.ops.function.FnMut F T Bool) (v : alloc.vec.Vec T) (f : F) : Result (alloc.vec.Vec T) :=
  do
  let l ← retainList inst v.val f
  if h : l.length ≤ Usize.max then ok (.from l h) else fail .panic

/-- `alloc::vec::{impl core::default::Default for alloc::vec::Vec<T>}::default` -/
def alloc.vec.Vec.Insts.CoreDefaultDefault.default
  (T : Type _) : Result (alloc.vec.Vec T) :=
  ok (alloc.vec.Vec.new T)

/-- `blake2b_simd::{blake2b_simd::Params}::new` -/
def blake2b_simd.Params.new
  : Result blake2b_simd.Params :=
  ok ⟨64#usize, []⟩

/-- `blake2b_simd::{blake2b_simd::Params}::to_state` -/
def blake2b_simd.Params.to_state
  (p : blake2b_simd.Params) : Result blake2b_simd.State :=
  ok ⟨p, []⟩

/-- `blake2b_simd::{blake2b_simd::Params}::hash_length` -/
def blake2b_simd.Params.hash_length
  (p : blake2b_simd.Params) (n : Std.Usize) : Result (blake2b_simd.Params × (blake2b_simd.Params → blake2b_simd.Params)) :=
  if 1 ≤ n.val ∧ n.val ≤ 64 then ok ({ p with len := n }, id) else fail .panic

/-- `blake2b_simd::{blake2b_simd::Params}::personal` -/
def blake2b_simd.Params.personal
  (p : blake2b_simd.Params) (s : Slice Std.U8) : Result (blake2b_simd.Params × (blake2b_simd.Params → blake2b_simd.Params)) :=
  if s.val.length ≤ 16 then ok ({ p with pers := s.val }, id) else fail .panic

/-- `blake2b_simd::{blake2b_simd::State}::update` -/
def blake2b_simd.State.update
  (st : blake2b_simd.State) (s : Slice Std.U8) : Result (blake2b_simd.State × (blake2b_simd.State → blake2b_simd.State)) :=
  ok ({ st with data := st.data ++ s.val }, id)

/-- `blake2b_simd::{blake2b_simd::State}::finalize` -/
def blake2b_simd.State.finalize
  (st : blake2b_simd.State) : Result blake2b_simd.Hash :=
  ok (blake2b st.params.len st.params.pers st.data).1

/-- `blake2b_simd::{blake2b_simd::Hash}::as_bytes` -/
def blake2b_simd.Hash.as_bytes
  (h : blake2b_simd.Hash) : Result (Slice Std.U8) :=
  ok h

/-- `foldhash::fast::{impl core::hash::Hasher for foldhash::fast::FoldHasher}::finish` -/
opaque foldhash.fast.FoldHasher.Insts.CoreHashHasher.finish
  : foldhash.fast.FoldHasher → Result Std.U64

/-- `foldhash::fast::{impl core::hash::Hasher for foldhash::fast::FoldHasher}::write` -/
opaque foldhash.fast.FoldHasher.Insts.CoreHashHasher.write
  :
  foldhash.fast.FoldHasher → Slice Std.U8 → Result foldhash.fast.FoldHasher

/-- `foldhash::fast::{impl core::default::Default for foldhash::fast::RandomState}::default` -/
opaque foldhash.fast.RandomState.Insts.CoreDefaultDefault.default
  : Result foldhash.fast.RandomState

/-- `foldhash::fast::{impl core::hash::BuildHasher<foldhash::fast::FoldHasher> for foldhash::fast::RandomState}::build_hasher` -/
opaque foldhash.fast.RandomState.Insts.CoreHashBuildHasherFoldHasher.build_hasher
  : foldhash.fast.RandomState → Result foldhash.fast.FoldHasher

/-- `hashbrown::{impl hashbrown::Equivalent<K> for Q}::equivalent` -/
def hashbrown.Equivalent.Blanket.equivalent
  {Q : Type _} {K : Type _} (corecmpEqInst : core.cmp.Eq Q) (coreborrowBorrowInst : core.borrow.Borrow K Q) (q : Q) (k : K) : Result Bool :=
  do
  let b ← coreborrowBorrowInst.borrow k
  corecmpEqInst.partialEqInst.eq q b

/-- `hashbrown::raw::alloc::inner::{impl hashbrown::raw::alloc::inner::Allocator for hashbrown::raw::alloc::inner::Global}::deallocate` -/
opaque hashbrown.raw.alloc.inner.Global.Insts.HashbrownRawAllocInnerAllocator.deallocate
  :
  hashbrown.raw.alloc.inner.Global → core.ptr.non_null.NonNull Std.U8 →
    core.alloc.layout.Layout → Result Unit

/-- `hashbrown::raw::alloc::inner::{impl hashbrown::raw::alloc::inner::Allocator for hashbrown::raw::alloc::inner::Global}::allocate` -/
opaque hashbrown.raw.alloc.inner.Global.Insts.HashbrownRawAllocInnerAllocator.allocate
  :
  hashbrown.raw.alloc.inner.Global → core.alloc.layout.Layout → Result
    (core.result.Result (core.ptr.non_null.NonNull Std.U8) Unit)

/-- `hashbrown::raw::alloc::inner::{impl core::default::Default for hashbrown::raw::alloc::inner::Global}::default` -/
opaque hashbrown.raw.alloc.inner.Global.Insts.CoreDefaultDefault.default
  : Result hashbrown.raw.alloc.inner.Global

/-- `hashbrown::set::{hashbrown::set::HashSet<T, S, A>}::insert` -/
def hashbrown.set.HashSet.insert
  {T : Type _} {S : Type _} {A : Type _} {Clause2_Hasher : Type _}
  (corecmpEqInst : core.cmp.Eq T) (corehashHashInst : core.hash.Hash T)
  (corehashBuildHasherInst : core.hash.BuildHasher S Clause2_Hasher)
  (rawallocinnerAllocatorInst : hashbrown.raw.alloc.inner.Allocator A) (s : hashbrown.set.HashSet T S A) (x : T) : Result (Bool × (hashbrown.set.HashSet T S A)) :=
  do
  let b ← elemM corecmpEqInst.partialEqInst.eq x s
  if b then ok (false, s) else ok (true, x :: s)

/-- `hashbrown::set::{hashbrown::set::HashSet<T, S, A>}::remove` -/
def hashbrown.set.HashSet.remove
  {T : Type _} {S : Type _} {A : Type _} {Q : Type _} {Clause2_Hasher : Type _}
  (corecmpEqInst : core.cmp.Eq T) (corehashHashInst : core.hash.Hash T)
  (corehashBuildHasherInst : core.hash.BuildHasher S Clause2_Hasher)
  (rawallocinnerAllocatorInst : hashbrown.raw.alloc.inner.Allocator A)
  (corehashHashInst1 : core.hash.Hash Q) (EquivalentInst : hashbrown.Equivalent
  Q T) (s : hashbrown.set.HashSet T S A) (x : Q) : Result (Bool × (hashbrown.set.HashSet T S A)) :=
  removeM EquivalentInst.equivalent x s

/-- `hashbrown::set::{impl core::default::Default for hashbrown::set::HashSet<T, S, A>}::default` -/
def hashbrown.set.HashSet.Insts.CoreDefaultDefault.default
  (T : Type _) {S : Type _} {A : Type _} (coredefaultDefaultInst : core.default.Default S) (coredefaultDefaultInst1 : core.default.Default A) (rawallocinnerAllocatorInst : hashbrown.raw.alloc.inner.Allocator A) : Result (hashbrown.set.HashSet T S A) :=
  ok []

/-- `kaspa_hashes::{kaspa_hashes::Hash}::as_bytes` -/
opaque kaspa_hashes.Hash.as_bytes
  : kaspa_hashes.Hash → Result (Array Std.U8 32#usize)

/-- `zerocopy::impls::_#1::{impl zerocopy::Immutable for u8}::only_derive_is_allowed_to_implement_this_trait` -/
opaque U8.Insts.ZerocopyImmutable.only_derive_is_allowed_to_implement_this_trait
  : Result Unit

/-- `zerocopy::IntoBytes::as_bytes` -/
opaque zerocopy.IntoBytes.as_bytes.default
  {Self : Type _} (IntoBytesInst : zerocopy.IntoBytes Self) (ImmutableInst :
  zerocopy.Immutable Self) :
  Self → Result (Slice Std.U8)

/-- `zerocopy::impls::_#1::{impl zerocopy::IntoBytes for u8}::only_derive_is_allowed_to_implement_this_trait` -/
opaque U8.Insts.ZerocopyIntoBytes.only_derive_is_allowed_to_implement_this_trait
  : Result Unit

/-- `zerocopy::impls::_#23::{impl zerocopy::Immutable for [T; N]}::only_derive_is_allowed_to_implement_this_trait` -/
opaque Array.Insts.ZerocopyImmutable.only_derive_is_allowed_to_implement_this_trait
  {T : Type _} (N : Std.Usize) (ImmutableInst : zerocopy.Immutable T) :
  Result Unit

/-- `zerocopy::impls::_#23::{impl zerocopy::IntoBytes for [T; N]}::only_derive_is_allowed_to_implement_this_trait` -/
opaque Array.Insts.ZerocopyIntoBytes.only_derive_is_allowed_to_implement_this_trait
  {T : Type _} (N : Std.Usize) (IntoBytesInst : zerocopy.IntoBytes T) :
  Result Unit

/-- `zerocopy::impls::_#23::{impl zerocopy::Immutable for [T]}::only_derive_is_allowed_to_implement_this_trait` -/
opaque Slice.Insts.ZerocopyImmutable.only_derive_is_allowed_to_implement_this_trait
  {T : Type _} (ImmutableInst : zerocopy.Immutable T) : Result Unit

/-- `zerocopy::impls::_#23::{impl zerocopy::IntoBytes for [T]}::only_derive_is_allowed_to_implement_this_trait` -/
opaque Slice.Insts.ZerocopyIntoBytes.only_derive_is_allowed_to_implement_this_trait
  {T : Type _} (IntoBytesInst : zerocopy.IntoBytes T) : Result Unit

/-! ### Library calls of wire.rs -/

/-- `core::convert::{impl core::convert::AsRef<U> for &'_0 T}::as_ref` -/
def Shared0T.Insts.CoreConvertAsRef.as_ref
  {T : Type _} {U : Type _} (AsRefInst : core.convert.AsRef T U) (x : T) : Result U :=
  AsRefInst.as_ref x

/-- `core::convert::num::ptr_try_from_impls::{impl core::convert::TryFrom<u64, core::num::error::TryFromIntError> for usize}::try_from` -/
def Usize.Insts.CoreConvertTryFromU64TryFromIntError.try_from
  (x : Std.U64) : Result (core.result.Result Std.Usize core.num.error.TryFromIntError) :=
  core.num.tryFromUScalar .Usize x

/-- `core::mem::size_of`. The two sizes that wire.rs needs are the hypothesis `Bridge.Sizes`. -/
opaque core.mem.size_of (T : Type _) : Result Std.Usize

/-- `core::num::{usize}::strict_sub` -/
def core.num.Usize.strict_sub
  (x y : Std.Usize) : Result Std.Usize :=
  x - y

/-- `core::option::{core::option::Option<T>}::is_none_or` -/
def core.option.Option.is_none_or
  {T : Type _} {T1 : Type _} (inst : core.ops.function.FnOnce T1 T Bool) (o : Option T) (f : T1) : Result Bool :=
  match o with
  | some x => inst.call_once f x
  | none => ok true

/-- `core::option::{core::option::Option<T>}::as_ref` -/
def core.option.Option.as_ref {T : Type _} (o : Option T) : Result (Option T) :=
  ok o

/-- `core::option::{impl core::cmp::PartialEq<core::option::Option<T>> for core::option::Option<T>}::eq` -/
def core.option.Option.Insts.CoreCmpPartialEqOption.eq
  {T : Type _} (inst : core.cmp.PartialEq T T) (a b : Option T) : Result Bool :=
  match a, b with
  | some a, some b => inst.eq a b
  | none, none => ok true
  | _, _ => ok false

/-- `core::option::{impl core::default::Default for core::option::Option<T>}::default` -/
def core.option.Option.Insts.CoreDefaultDefault.default (T : Type _) : Result (Option T) :=
  ok none

/-- `core::result::{core::result::Result<T, E>}::ok` -/
def core.result.Result.ok
  {T : Type _} {E : Type _} (r : core.result.Result T E) : Result (Option T) :=
  match r with
  | .Ok x => .ok (some x)
  | .Err _ => .ok none

/-- `alloc::vec::{alloc::vec::Vec<T>}::clear` -/
def alloc.vec.Vec.clear
  {T : Type _} (A : Type _) (_ : alloc.vec.Vec T) : Result (alloc.vec.Vec T) :=
  ok (alloc.vec.Vec.new T)

/-- BLAKE2b with a 32-byte output and the key `QuHashRoot`: an arbitrary function. -/
opaque quHashRoot (data : List Std.U8) : Array Std.U8 32#usize := .from (List.replicate 32 0#u8) (by simp)

/-- `kaspa_hashes::hashers::{kaspa_hashes::hashers::QuHashRoot}::new` -/
def kaspa_hashes.hashers.QuHashRoot.new
  : Result kaspa_hashes.hashers.QuHashRoot :=
  ok []

/-- `kaspa_hashes::hashers::{kaspa_hashes::hashers::QuHashRoot}::finalize` -/
def kaspa_hashes.hashers.QuHashRoot.finalize
  (st : kaspa_hashes.hashers.QuHashRoot) : Result kaspa_hashes.Hash :=
  ok (quHashRoot st)

/-- `kaspa_hashes::hashers::{impl kaspa_hashes::hashers::HasherBase for kaspa_hashes::hashers::QuHashRoot}::update` -/
def kaspa_hashes.hashers.QuHashRoot.Insts.Kaspa_hashesHashersHasherBase.update
  {A : Type _} (inst : core.convert.AsRef A (Slice Std.U8)) (st : kaspa_hashes.hashers.QuHashRoot) (a : A) :
  Result (kaspa_hashes.hashers.QuHashRoot × (kaspa_hashes.hashers.QuHashRoot → kaspa_hashes.hashers.QuHashRoot)) := do
  let s ← inst.as_ref a
  ok (st ++ s.val, id)

/-- `kaspa_hashes::{impl core::cmp::PartialEq<kaspa_hashes::Hash> for kaspa_hashes::Hash}::eq` -/
def kaspa_hashes.Hash.Insts.CoreCmpPartialEqHash.eq
  (a b : kaspa_hashes.Hash) : Result Bool :=
  ok (decide (a.val = b.val))

/-- `zerocopy::byteorder::{impl core::clone::Clone for zerocopy::byteorder::LittleEndian}::clone` -/
opaque zerocopy.byteorder.LittleEndian.Insts.CoreCloneClone.clone
  : zerocopy.byteorder.LittleEndian → Result zerocopy.byteorder.LittleEndian

/-- `zerocopy::byteorder::{impl core::fmt::Debug for zerocopy::byteorder::LittleEndian}::fmt` -/
opaque zerocopy.byteorder.LittleEndian.Insts.CoreFmtDebug.fmt
  :
  zerocopy.byteorder.LittleEndian → core.fmt.Formatter → Result
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- `zerocopy::byteorder::{impl core::cmp::PartialEq<zerocopy::byteorder::LittleEndian> for zerocopy::byteorder::LittleEndian}::eq` -/
opaque zerocopy.byteorder.LittleEndian.Insts.CoreCmpPartialEqLittleEndian.eq
  :
  zerocopy.byteorder.LittleEndian → zerocopy.byteorder.LittleEndian →
    Result Bool

/-- `zerocopy::byteorder::{impl core::cmp::PartialOrd<zerocopy::byteorder::LittleEndian> for zerocopy::byteorder::LittleEndian}::partial_cmp` -/
opaque zerocopy.byteorder.LittleEndian.Insts.CoreCmpPartialOrdLittleEndian.partial_cmp
  :
  zerocopy.byteorder.LittleEndian → zerocopy.byteorder.LittleEndian →
    Result (Option Ordering)

/-- `zerocopy::byteorder::{impl core::cmp::Ord for zerocopy::byteorder::LittleEndian}::cmp` -/
opaque zerocopy.byteorder.LittleEndian.Insts.CoreCmpOrd.cmp
  :
  zerocopy.byteorder.LittleEndian → zerocopy.byteorder.LittleEndian →
    Result Ordering

/-- `zerocopy::byteorder::{impl core::hash::Hash for zerocopy::byteorder::LittleEndian}::hash` -/
opaque zerocopy.byteorder.LittleEndian.Insts.CoreHashHash.hash
  {__H : Type _} (corehashHasherInst : core.hash.Hasher __H) :
  zerocopy.byteorder.LittleEndian → __H → Result __H

/-- `zerocopy::byteorder::{impl core::fmt::Display for zerocopy::byteorder::LittleEndian}::fmt` -/
opaque zerocopy.byteorder.LittleEndian.Insts.CoreFmtDisplay.fmt
  :
  zerocopy.byteorder.LittleEndian → core.fmt.Formatter → Result
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- `zerocopy::byteorder::{impl zerocopy::byteorder::ByteOrder for zerocopy::byteorder::LittleEndian}::ORDER` -/
opaque zerocopy.byteorder.LittleEndian.Insts.ZerocopyByteorderByteOrder.ORDER
  : Result zerocopy.byteorder.Order

/-- `zerocopy::byteorder::{impl core::convert::From<u64> for zerocopy::byteorder::U64<O>}::from` -/
def zerocopy.byteorder.U64.Insts.CoreConvertFromU64.from
  {O : Type _} (_ : zerocopy.byteorder.ByteOrder O) (x : Std.U64) : Result (zerocopy.byteorder.U64 O) :=
  ok x

/-- `zerocopy::byteorder::{zerocopy::byteorder::U64<O>}::get` -/
def zerocopy.byteorder.U64.get
  {O : Type _} (_ : zerocopy.byteorder.ByteOrder O) (x : zerocopy.byteorder.U64 O) : Result Std.U64 :=
  ok x

/-! ### Contracts of the five zerocopy helpers in `wire-outline.patch`

Digests are 48 bytes, integers are 8 bytes, little-endian. Every other input length is refused. -/

/-- bytes `i..i+48` -/
def digestAt (b : List Std.U8) (i : Nat) (h : i + 48 ≤ b.length) : Hash384 :=
  .from ((b.drop i).take 48) (by simp; omega)

/-- bytes `i..i+8` as a little-endian integer -/
def u64At (b : List Std.U8) (i : Nat) (h : i + 8 ≤ b.length) : Std.U64 :=
  core.num.U64.from_le_bytes (.from ((b.drop i).take 8) (by simp; omega))

/-- head 0..48, tail 48..96, length 96..104, count 104..112, skip 112..120 -/
def kaspa_quhash.wire.metadata_bytes (m : wire.Metadata) : Result (Array Std.U8 120#usize) :=
  ok (.from (m.head.val ++ m.tail.val ++ (core.num.U64.to_le_bytes m.length).val ++ (core.num.U64.to_le_bytes m.count).val ++
    (core.num.U64.to_le_bytes m.skip).val) (by simp))

/-- The inverse of `metadata_bytes`, on exactly 120 bytes. -/
def kaspa_quhash.wire.read_metadata (s : Slice Std.U8) : Result (Option wire.Metadata) :=
  if h : s.val.length = 120 then
    ok (some ⟨digestAt s.val 0 (by omega), digestAt s.val 48 (by omega), u64At s.val 96 (by omega), u64At s.val 104 (by omega),
      u64At s.val 112 (by omega)⟩)
  else ok none

/-- prev_tail 0..48, count 48..56, root 56..104 -/
def kaspa_quhash.wire.link_bytes (l : wire.Link) : Result (Array Std.U8 104#usize) :=
  ok (.from (l.prev_tail.val ++ (core.num.U64.to_le_bytes l.count).val ++ l.root.val) (by simp))

/-- The inverse of `link_bytes`, on exactly 104 bytes. -/
def kaspa_quhash.wire.read_link (s : Slice Std.U8) : Result (Option wire.Link) :=
  if h : s.val.length = 104 then
    ok (some ⟨digestAt s.val 0 (by omega), u64At s.val 48 (by omega), digestAt s.val 56 (by omega)⟩)
  else ok none

/-- Events of 49 bytes each: tag, then digest. -/
def cutEvents (b : List Std.U8) : Option (List Event) :=
  match b with
  | [] => some []
  | t :: b => if h : 48 ≤ b.length then (cutEvents (b.drop 48)).map (⟨t, digestAt b 0 (by omega)⟩ :: ·) else none
termination_by b.length
decreasing_by simp

/-- Panics (the `unwrap`) unless the length is a multiple of 49. -/
def kaspa_quhash.wire.decoder.read_events (s : Slice Std.U8) : Result (Slice Event) :=
  match cutEvents s.val with
  | some l => if h : l.length ≤ Usize.max then ok (.from l h) else fail .panic
  | none => fail .panic
