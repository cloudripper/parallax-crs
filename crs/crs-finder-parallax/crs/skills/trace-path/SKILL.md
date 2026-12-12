---
name: trace-path
description: Answer "how does harness input reach this function?", "who calls it?", "what does it call?" and "which copies, string calls or allocations are in this function or file?" with ready-made CodeQL queries (crs-trace), instead of grep chains or hand-written QL. Use before reading code to trace a path, and whenever you would otherwise write a .ql file for a call-graph question.
---

# Trace paths with crs-trace

`crs-trace` asks the target's CodeQL database the questions you would otherwise answer by
grepping call sites file by file, or by writing a `.ql` query by hand (many hand-written
queries fail to compile). Each answer comes back as a short list with `file:line`.

```bash
crs-trace path --to <function>              # how {harness}'s input reaches it: every function on a shortest call path, step by step
crs-trace path --to <function> --from <f>   # the same from another starting function
crs-trace callers <function> [--depth N]    # who calls it, up to N calls back (default 2)
crs-trace callees <function>                # what it calls
crs-trace sinks --in <function>             # memcpy/strcpy/printf-family/alloc/free... calls inside it
crs-trace sinks --file <path>               # ... inside one source file
```

How to use the answers:
- **Before crafting an input**, run `path --to` for the function you are aiming at. The steps
  are the functions your input must get through; read only those, at the lines given, for the
  checks that decide which branch is taken.
- **"No call path"** means the call graph (direct calls, functions whose address is taken,
  handler tables in global initializers) has no route. The function may still be reached through
  dispatch it misses, but treat it as a weak lead and say so in your notes.
- **`sinks`** gives the candidate sites in a function or file. Check each for the length,
  index or format it uses, then come back with `path --to` for the one that looks wrong.
- Queries take seconds to a few minutes on a large target. Run one at a time, and don't
  repeat a question you already have the answer to (keep answers in your notes).

For anything else (data flow, a custom predicate), `crs-codeql run <query.ql>` is still
there; start from `crs-codeql info`.
