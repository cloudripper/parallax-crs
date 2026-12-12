// crs-trace: sinks. Names reach this query as external predicates (crs-trace --external).
// Precompiled into CodeQL's compile cache by the cull bundle
// (oss-crs/dockerfiles/cull-bundle.Dockerfile), which the runner image copies.
import cpp

external predicate inFunc(string s);
external predicate inFile(string s);

from FunctionCall call, Function encl
where
  call.getTarget().getName().regexpMatch("memcpy|memmove|memset|strcpy|strncpy|strcat|strncat|stpcpy|sprintf|snprintf|vsprintf|vsnprintf|printf|fprintf|vfprintf|syslog|gets|sscanf|strlen|strchr|strrchr|strstr|alloca|malloc|calloc|realloc|free") and
  encl = call.getEnclosingFunction() and
  (inFunc(encl.getName()) or exists(string p | inFile(p) and encl.getFile().getRelativePath().matches("%" + p)))
select call.getLocation().getStartLine(), call.getTarget().getName(), encl.getFile().getRelativePath(),
  encl.getName()
