// crs-trace: path. Names reach this query as external predicates (crs-trace --external).
// Precompiled into CodeQL's compile cache by the cull bundle
// (oss-crs/dockerfiles/cull-bundle.Dockerfile), which the runner image copies.
import cpp

// A global's initializer names another global (`&kex_method_x` in a table of
// methods): a function that reads the outer table reaches what the inner one
// holds. libssh2: libssh2_kex_methods[] -> kex_method_* -> *_key_exchange.
predicate tableRef(GlobalVariable g, GlobalVariable h) {
  exists(VariableAccess v | v.getTarget() = h and g.getInitializer().getExpr().getAChild*() = v)
}

// fa sits in g's initializer, or in that of a global g names (two levels:
// a table of methods, each a struct of function pointers).
predicate holdsFn(GlobalVariable g, FunctionAccess fa) {
  g.getInitializer().getExpr().getAChild*() = fa
}

predicate tableHolds(GlobalVariable g, FunctionAccess fa) {
  holdsFn(g, fa)
  or
  exists(GlobalVariable h | tableRef(g, h) and holdsFn(h, fa))
}

predicate edge(Function a, Function b) {
  exists(FunctionCall c | c.getEnclosingFunction() = a and c.getTarget() = b)
  or
  exists(FunctionAccess fa | fa.getEnclosingFunction() = a and fa.getTarget() = b)
  or
  exists(GlobalVariable g, FunctionAccess fa, VariableAccess va |
    fa.getTarget() = b and tableHolds(g, fa) and
    va.getTarget() = g and va.getEnclosingFunction() = a)
}

external predicate srcName(string s);
external predicate dstName(string s);
external predicate harnessStem(string s);
external predicate maxDepth(int d);

predicate isSrc(Function f) { exists(string n | srcName(n) and f.getName() = n and f.hasDefinition()) }
predicate isDst(Function f) { exists(string n | dstName(n) and f.getName() = n) }

// Every harness defines LLVMFuzzerTestOneInput with the same signature, and
// CodeQL merges those definitions into one Function spanning all their files.
// So the harness is told apart by where the first call is made: its own file.
File harnessFile() {
  exists(string h, Function s | harnessStem(h) and isSrc(s) and
    result = s.getADeclarationEntry().getFile() and result.getStem() = h)
}

predicate edgeIn(Function a, Function b, File file) {
  exists(FunctionCall c | c.getEnclosingFunction() = a and c.getTarget() = b and c.getFile() = file)
  or
  exists(FunctionAccess fa | fa.getEnclosingFunction() = a and fa.getTarget() = b and fa.getFile() = file)
  or
  exists(GlobalVariable g, FunctionAccess fa, VariableAccess va |
    fa.getTarget() = b and tableHolds(g, fa) and
    va.getTarget() = g and va.getEnclosingFunction() = a and va.getFile() = file)
}

predicate first(Function b) {
  exists(Function s | isSrc(s) and
    (edgeIn(s, b, harnessFile()) or (not exists(harnessFile()) and edge(s, b))))
}

predicate fwd(Function f, int d) {
  isSrc(f) and d = 0
  or
  first(f) and d = 1
  or
  exists(Function g, int m | fwd(g, d - 1) and d >= 2 and not isSrc(g) and edge(g, f) and
    maxDepth(m) and d <= m)
}

predicate back(Function f, int d) {
  isDst(f) and d = 0
  or
  exists(Function g, int m | back(g, d - 1) and edge(f, g) and maxDepth(m) and d <= m)
}

int total() { result = min(Function d, int z | isDst(d) and fwd(d, z) | z) }

predicate onPath(Function f, int ds) {
  isSrc(f) and ds = 0 and exists(total())
  or
  not isSrc(f) and ds = min(int x | fwd(f, x)) and ds + min(int y | back(f, y)) = total()
}

from Function f, int ds, File file, int line
where
  onPath(f, ds) and
  if isSrc(f) and exists(harnessFile())
  then file = harnessFile() and
    line = min(DeclarationEntry e | e = f.getADeclarationEntry() and e.getFile() = file |
      e.getLocation().getStartLine())
  else (file = f.getFile() and line = f.getLocation().getStartLine())
select ds, f.getName(), file.getRelativePath(), line
