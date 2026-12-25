"""The only change to the generated Funs.lean. Usage: patch_generated.py Funs.lean

zerocopy's `as_bytes` is a default method, and Aeneas fills it into five trait instances with a call that takes the
instance itself. Lean rejects these circular definitions. The extracted code calls the default function directly and
never reads the field, so the field becomes a failure.
"""
import re
import sys

path = sys.argv[1]
text = open(path).read()
text, count = re.subn(r"  as_bytes := fun \(Immutable\w+ : [^=]*?=>.*?\n\}", "  as_bytes := fun _ _ => fail .undef\n}", text, flags=re.S)
assert count == 5, count
open(path, "w").write(text)
