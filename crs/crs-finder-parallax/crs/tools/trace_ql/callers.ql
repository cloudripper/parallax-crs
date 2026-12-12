// crs-trace: callers. Names reach this query as external predicates (crs-trace --external).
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

external predicate dstName(string s);
external predicate maxDepth(int d);

predicate isDst(Function f) { exists(string n | dstName(n) and f.getName() = n) }

predicate back(Function f, int d) {
  isDst(f) and d = 0
  or
  exists(Function g, int m | back(g, d - 1) and edge(f, g) and maxDepth(m) and d <= m)
}

from Function f, int d
where d = min(int y | back(f, y)) and d > 0
select d, f.getName(), f.getFile().getRelativePath(), f.getLocation().getStartLine()
