"""Run-phase entrypoints, selected by entrypoint.sh via $CRS_ENTRYPOINT.

`run_crs` is the supported bug-finding strategy. The others (idle, draw_graph,
run_crs_subagents, run_crs_langgraph and the test_* probes) are for the
tutorial and for debugging, and need CRS_ENABLE_EXPERIMENTAL_ENTRYPOINTS=1.
Build-phase scripts live in the finder's builder/ directory.
"""
